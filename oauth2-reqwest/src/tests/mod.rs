//! These tests run on both native and WASM targets. Only the mock server has a separate
//! implementation for each since WASM can't listen on a socket.

use super::*;

use flate2::write::GzEncoder;
use flate2::Compression;

use std::io::Write;

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
use native::{new_reqwest_client, MockServer};
#[cfg(not(target_arch = "wasm32"))]
use tokio::test;

#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(target_arch = "wasm32")]
use wasm::{new_reqwest_client, MockServer};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

type GetResult = Result<HttpResponse, HttpClientError<reqwest::Error>>;

/// What the mock server does after sending a response.
enum AfterResponse {
    /// Close the connection.
    Close,
    /// Wait for the client to close the connection.
    Wait,
    /// Keep sending the specified bytes until the client closes the connection.
    Repeat(&'static [u8]),
}

#[derive(Clone, Copy, Debug)]
enum ClientKind {
    Async,
    #[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
    Blocking,
}

const CLIENT_KINDS: &[ClientKind] = &[
    ClientKind::Async,
    #[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
    ClientKind::Blocking,
];

impl ClientKind {
    /// Sends a request to a mock server that returns the specified raw HTTP response.
    async fn get(
        self,
        max_response_bytes: Option<usize>,
        response: Vec<u8>,
        after_response: AfterResponse,
    ) -> GetResult {
        let server = MockServer::start(response, after_response).await;
        let request = http::Request::get(server.url()).body(Vec::new()).unwrap();
        let result = match self {
            Self::Async => {
                let mut client = ReqwestClient::from(new_reqwest_client());
                if let Some(max_response_bytes) = max_response_bytes {
                    client = client.with_max_response_bytes(max_response_bytes);
                }
                client.call(request).await
            }
            #[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
            Self::Blocking => native::call_blocking(request, max_response_bytes).await,
        };
        server.wait_for_close().await;
        result
    }
}

/// Returns a raw HTTP response without a `Content-Length` unless it's included in `headers`.
fn raw_response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut response =
        format!("HTTP/1.1 {status}\r\nX-Test: abc\r\nConnection: close\r\n{headers}\r\n")
            .into_bytes();
    response.extend_from_slice(body);
    response
}

fn content_length(content_length_bytes: u64) -> String {
    format!("Content-Length: {content_length_bytes}\r\n")
}

fn assert_too_large(result: GetResult, max_response_bytes: usize) {
    match result {
        Err(HttpClientError::Other(message)) => assert_eq!(
            message,
            format!("response body exceeds the maximum size of {max_response_bytes} bytes")
        ),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
async fn test_max_response_bytes() {
    for client in CLIENT_KINDS {
        for (max_response_bytes, expected_max_bytes) in
            [(None, 1024 * 1024), (Some(10), 10), (Some(0), 0)]
        {
            // The limit is inclusive.
            let body = vec![b' '; expected_max_bytes];
            for has_content_length in [true, false] {
                let headers = if has_content_length {
                    content_length(expected_max_bytes as u64)
                } else {
                    String::new()
                };
                let response = client
                    .get(
                        max_response_bytes,
                        raw_response("200 OK", &headers, &body),
                        AfterResponse::Close,
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                assert_eq!(response.headers()["x-test"], "abc");
                assert_eq!(response.body(), &body);
                if has_content_length {
                    // The buffer should have been allocated once.
                    assert_eq!(response.body().capacity(), expected_max_bytes);
                }
            }

            // The limit also applies to error responses.
            let large_body = vec![b' '; expected_max_bytes + 1];
            for status in ["200 OK", "400 Bad Request"] {
                let result = client
                    .get(
                        max_response_bytes,
                        raw_response(status, "", &large_body),
                        AfterResponse::Close,
                    )
                    .await;
                assert_too_large(result, expected_max_bytes);
            }
        }
    }
}

#[test]
async fn test_max_response_bytes_disabled() {
    let body = vec![b' '; DEFAULT_MAX_RESPONSE_BYTES + 1];
    for client in CLIENT_KINDS {
        let response = client
            .get(
                Some(usize::MAX),
                raw_response("200 OK", "", &body),
                AfterResponse::Close,
            )
            .await
            .unwrap();
        assert_eq!(response.body(), &body);
    }
}

#[test]
async fn test_max_response_bytes_endless_body() {
    for client in CLIENT_KINDS {
        let result = client
            .get(
                None,
                raw_response("200 OK", "Transfer-Encoding: chunked\r\n", b""),
                AfterResponse::Repeat(b"8\r\n        \r\n"),
            )
            .await;
        assert_too_large(result, DEFAULT_MAX_RESPONSE_BYTES);
    }
}

/// The `Content-Length` is the compressed size, but the limit applies to the decompressed body.
#[test]
async fn test_max_response_bytes_compressed() {
    fn gzip_response(body: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(body).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() < body.len() / 100);

        let length = content_length(compressed.len() as u64);
        let headers = format!("Content-Encoding: gzip\r\n{length}");
        raw_response("200 OK", &headers, &compressed)
    }

    let body = vec![b' '; DEFAULT_MAX_RESPONSE_BYTES];
    let large_body = vec![b' '; DEFAULT_MAX_RESPONSE_BYTES + 1];
    for client in CLIENT_KINDS {
        let response = client
            .get(None, gzip_response(&body), AfterResponse::Close)
            .await
            .unwrap();
        assert_eq!(response.body(), &body);

        let result = client
            .get(None, gzip_response(&large_body), AfterResponse::Close)
            .await;
        assert_too_large(result, DEFAULT_MAX_RESPONSE_BYTES);
    }
}

/// The response should be rejected without waiting for the body, which the server never sends.
#[test]
async fn test_content_length_too_large() {
    let headers = content_length(DEFAULT_MAX_RESPONSE_BYTES as u64 + 1);
    for client in CLIENT_KINDS {
        let result = client
            .get(
                None,
                raw_response("200 OK", &headers, b""),
                AfterResponse::Wait,
            )
            .await;
        assert_too_large(result, DEFAULT_MAX_RESPONSE_BYTES);
    }
}

#[test]
async fn test_content_length_allocation_failure() {
    let headers = content_length(isize::MAX as u64 + 1);
    for client in CLIENT_KINDS {
        let result = client
            .get(
                Some(usize::MAX),
                raw_response("200 OK", &headers, b""),
                AfterResponse::Wait,
            )
            .await;
        match result {
            Err(HttpClientError::Other(message)) => {
                assert!(message.starts_with("failed to allocate"), "{message}")
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }
}

#[test]
async fn test_default_client() {
    assert_eq!(
        ReqwestClient::default().max_response_bytes,
        DEFAULT_MAX_RESPONSE_BYTES
    );
}
