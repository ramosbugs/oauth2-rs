#![warn(missing_docs)]
//! A [`ureq`] client for [`oauth2`].
//!
//! # Motivation
//!
//! This crate implements the [`oauth2`] synchronous HTTP client trait for `ureq`. It is separate
//! from `oauth2` so that new versions of `ureq` can be supported without needing a new SemVer major
//! version number for `oauth2` (which would otherwise be required due to breaking changes to that
//! crate's public API).
//!
//! # Usage
//!
//! To get started, add the following dependencies to your crate's `Cargo.toml`:
//! ```toml
//! oauth2 = "6.0.0-alpha.1"
//!
//! # Imports ureq without any feature flags enabled.
#![doc = concat!("oauth2-ureq = \"", env!("CARGO_PKG_VERSION"), "\"")]
//!
//! # Enables ureq's default features.
//! ureq = "3"
//! # Alternatively, specify the desired set of features:
//! # ureq = { version = "3", default-features = false, features = ["native-tls"] }
//! ```
//!
//! For flexibility, this crate disables all of `ureq`'s Cargo feature flags by default. To
//! enable specific `ureq` features (including its default `rustls` feature), separately import
//! `ureq` in your crate's `Cargo.toml` and specify the
//! [desired features](https://docs.rs/crate/ureq/latest/features). This approach leverages Cargo
//! [feature unification](https://doc.rust-lang.org/cargo/reference/features.html#feature-unification).
//! While this approach requires a separate import, it provides maximum flexibility and reduces the
//! need for future breaking changes to this crate.
//!
//! **NOTE:** HTTPS requires a `ureq` TLS feature such as `rustls` or `native-tls` to be enabled.
//! Without one, this crate will still compile, but requests to `https://` URLs will fail at runtime.
//! `ureq`'s default features enable TLS via `rustls`, but `oauth2-ureq`'s default features do not.
//!
//! `ureq` only supports synchronous (blocking) requests. For an asynchronous client, consider the
//! [`oauth2-reqwest`](https://docs.rs/oauth2-reqwest/latest) crate.
//!
//! ## Synchronous Client
//!
//! Simply wrap the `ureq` [`Agent`](ureq::Agent) with this crate's [`UreqClient`] and pass the
//! `UreqClient` to the desired `request` method:
//!
//! ```rust,no_run
//! use oauth2_ureq::UreqClient;
//!
//! # fn err_wrapper() -> Result<(), anyhow::Error> {
//! # let client = oauth2::basic::BasicClient::new(oauth2::ClientId::new("client_id".to_string()))
//! #     .set_token_uri(oauth2::TokenUrl::new("http://token".to_string())?);
//! let ureq_agent = ureq::Agent::config_builder()
//!     // Following redirects opens the client up to SSRF vulnerabilities.
//!     .max_redirects(0)
//!     .build()
//!     .new_agent();
//! let http_client = UreqClient::from(ureq_agent);
//!
//! # let code = oauth2::AuthorizationCode::new("code".to_string());
//! // This code assumes `client` is a previously constructed `oauth2::Client` and `code` is an
//! // `oauth2::AuthorizationCode`.
//! let token_result = client
//!     .exchange_code(code)
//!     .request(&http_client)?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Response Size Limit
//!
//! To prevent a malicious server from exhausting the client's memory, response bodies larger than
//! [`DEFAULT_MAX_RESPONSE_BYTES`] (1 MiB) are rejected with an error. Use
//! [`UreqClient::with_max_response_bytes`] to change this limit.

use oauth2::{http, HttpClientError, HttpRequest, HttpResponse, SyncHttpClient};
use std::io::Read;

/// Default maximum size of an HTTP response body, in bytes (1 MiB).
///
/// See [`UreqClient::with_max_response_bytes`].
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Synchronous `ureq` [`Agent`](ureq::Agent) wrapper.
///
/// The agent's
/// [`http_status_as_error`](ureq::config::ConfigBuilder::http_status_as_error) setting is ignored.
/// Responses with 4xx and 5xx status codes are always returned to `oauth2`, which needs the response
/// body to parse the error returned by the server.
///
/// See the [crate-level documentation](crate) for usage instructions.
#[derive(Clone, Debug)]
pub struct UreqClient {
    inner: ureq::Agent,
    max_response_bytes: usize,
}

impl From<ureq::Agent> for UreqClient {
    fn from(inner: ureq::Agent) -> Self {
        Self {
            inner,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl UreqClient {
    /// Sets the maximum size of an HTTP response body, in bytes.
    ///
    /// Requests fail with [`HttpClientError::Other`] if the response body exceeds this size. If the
    /// response is compressed, the limit applies to the decompressed body. Defaults to
    /// [`DEFAULT_MAX_RESPONSE_BYTES`]. Use [`usize::MAX`] to effectively disable the limit.
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    fn run(
        &self,
        request: http::Request<impl ureq::AsSendBody>,
    ) -> Result<http::Response<ureq::Body>, Box<ureq::Error>> {
        let request = self
            .inner
            .configure_request(request)
            .http_status_as_error(false)
            .build();

        self.inner.run(request).map_err(Box::new)
    }
}

fn response_too_large(max_response_bytes: usize) -> HttpClientError<ureq::Error> {
    HttpClientError::Other(format!(
        "response body exceeds the maximum size of {max_response_bytes} bytes"
    ))
}

/// Returns an empty buffer with enough capacity for the response body if its `Content-Length` is
/// known, or an error if the `Content-Length` exceeds the maximum size.
fn new_body_buffer(
    content_length_bytes: Option<u64>,
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpClientError<ureq::Error>> {
    let Some(body_bytes) = content_length_bytes else {
        return Ok(Vec::new());
    };

    let capacity_bytes = usize::try_from(body_bytes)
        .ok()
        .filter(|capacity_bytes| *capacity_bytes <= max_response_bytes)
        .ok_or_else(|| response_too_large(max_response_bytes))?;

    let mut body = Vec::new();
    // The server controls this value, so return an error instead of panicking if it's too large to
    // allocate. This can only happen if the caller set a very large limit.
    body.try_reserve_exact(capacity_bytes).map_err(|err| {
        HttpClientError::Other(format!(
            "failed to allocate {capacity_bytes} bytes for response body: {err}"
        ))
    })?;
    Ok(body)
}

impl SyncHttpClient for UreqClient {
    type Error = HttpClientError<ureq::Error>;

    fn call(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        let response = if request.method() == http::Method::GET && request.body().is_empty() {
            // `ureq` treats even an empty `Vec` as a request body, which GET requests shouldn't have.
            self.run(request.map(|_| ()))?
        } else {
            self.run(request)?
        };

        let mut builder = http::Response::builder()
            .status(response.status())
            .version(response.version());

        for (name, value) in response.headers().iter() {
            builder = builder.header(name, value);
        }

        let mut body = new_body_buffer(response.body().content_length(), self.max_response_bytes)?;
        // Read up to one extra byte to detect whether the body exceeds the limit.
        response
            .into_body()
            .into_reader()
            .take((self.max_response_bytes as u64).saturating_add(1))
            .read_to_end(&mut body)?;
        if body.len() > self.max_response_bytes {
            return Err(response_too_large(self.max_response_bytes));
        }

        builder.body(body).map_err(HttpClientError::Http)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use oauth2::basic::{BasicClient, BasicErrorResponseType};
    use oauth2::{AuthorizationCode, ClientId, RequestTokenError, TokenResponse, TokenUrl};

    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;
    use std::time::Duration;

    /// Serves a single canned response, returning the server's URL and the received request.
    fn serve(status: &str, headers: &str, body: impl AsRef<[u8]>) -> (String, JoinHandle<String>) {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n{headers}\r\n",
            body.as_ref().len(),
        )
        .into_bytes();
        response.extend_from_slice(body.as_ref());
        serve_raw(response)
    }

    /// Serves a single response without a `Content-Length` header.
    fn serve_without_length(status: &str, body_bytes: usize) -> (String, JoinHandle<String>) {
        let mut response = format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").into_bytes();
        response.resize(response.len() + body_bytes, b' ');
        serve_raw(response)
    }

    /// Serves a single response consisting of the specified bytes.
    fn serve_raw(response: Vec<u8>) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut request).unwrap(), 0);
            }
            request.make_ascii_lowercase();

            let body_len = request
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |len| len.parse().unwrap());
            let mut body = vec![0; body_len];
            reader.read_exact(&mut body).unwrap();
            request.push_str(std::str::from_utf8(&body).unwrap());

            stream.write_all(&response).unwrap();
            request
        });

        (url, server)
    }

    fn http_client() -> UreqClient {
        ureq::Agent::config_builder()
            .max_redirects(0)
            // Ignore any proxy configured in the environment.
            .proxy(None)
            .build()
            .new_agent()
            .into()
    }

    #[test]
    fn test_exchange_code() {
        let (url, server) = serve(
            "200 OK",
            "",
            r#"{"access_token": "12/34", "token_type": "bearer"}"#,
        );

        let token = BasicClient::new(ClientId::new("aaa".to_string()))
            .set_token_uri(TokenUrl::new(url).unwrap())
            .exchange_code(AuthorizationCode::new("ccc".to_string()))
            .request(&http_client())
            .unwrap();
        assert_eq!(token.access_token().secret(), "12/34");

        let request = server.join().unwrap();
        assert!(request.starts_with("post /token http/1.1\r\n"), "{request}");
        assert!(
            request.contains("content-type: application/x-www-form-urlencoded\r\n"),
            "{request}"
        );
        assert!(
            request.ends_with("\r\n\r\ngrant_type=authorization_code&code=ccc&client_id=aaa"),
            "{request}"
        );
    }

    #[test]
    fn test_error_response_body() {
        let (url, server) = serve(
            "400 Bad Request",
            "",
            r#"{"error": "invalid_grant", "error_description": "expired code"}"#,
        );

        let err = BasicClient::new(ClientId::new("aaa".to_string()))
            .set_token_uri(TokenUrl::new(url).unwrap())
            .exchange_code(AuthorizationCode::new("ccc".to_string()))
            .request(&http_client())
            .unwrap_err();
        server.join().unwrap();

        match err {
            RequestTokenError::ServerResponse(response) => {
                assert_eq!(response.error(), &BasicErrorResponseType::InvalidGrant);
                assert_eq!(
                    response.error_description().map(String::as_str),
                    Some("expired code")
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn test_get_without_body() {
        let (url, server) = serve("200 OK", "X-Test: abc\r\n", "{}");

        let request = http::Request::get(url).body(Vec::new()).unwrap();
        let response = http_client().call(request).unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()["x-test"], "abc");
        assert_eq!(response.body(), b"{}");

        let request = server.join().unwrap();
        assert!(request.starts_with("get /token http/1.1\r\n"), "{request}");
        assert!(!request.contains("content-length"), "{request}");
        assert!(!request.contains("transfer-encoding"), "{request}");
    }

    #[test]
    fn test_redirect_not_followed() {
        let (url, server) = serve("302 Found", "Location: http://127.0.0.1:1/\r\n", "");

        let request = http::Request::get(url).body(Vec::new()).unwrap();
        let response = http_client().call(request).unwrap();
        server.join().unwrap();
        assert_eq!(response.status(), http::StatusCode::FOUND);
    }

    fn get(client: &UreqClient, url: String) -> Result<HttpResponse, HttpClientError<ureq::Error>> {
        client.call(http::Request::get(url).body(Vec::new()).unwrap())
    }

    fn assert_too_large(
        result: Result<HttpResponse, HttpClientError<ureq::Error>>,
        max_response_bytes: usize,
    ) {
        match result {
            Err(HttpClientError::Other(message)) => assert_eq!(
                message,
                format!("response body exceeds the maximum size of {max_response_bytes} bytes")
            ),
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn test_max_response_bytes() {
        let default_client = http_client();
        let small_client = http_client().with_max_response_bytes(10);
        let empty_client = http_client().with_max_response_bytes(0);

        for (client, max_response_bytes) in [
            (&default_client, 1024 * 1024),
            (&small_client, 10),
            (&empty_client, 0),
        ] {
            // The limit is inclusive.
            {
                let (url, server) = serve("200 OK", "", vec![b' '; max_response_bytes]);
                let response = get(client, url).unwrap();
                server.join().unwrap();
                assert_eq!(response.body().len(), max_response_bytes);
                // The buffer should have been allocated once, based on the `Content-Length`.
                assert_eq!(response.body().capacity(), max_response_bytes);
            }
            {
                let (url, server) = serve_without_length("200 OK", max_response_bytes);
                let response = get(client, url).unwrap();
                server.join().unwrap();
                assert_eq!(response.body().len(), max_response_bytes);
            }

            // The limit also applies to error responses.
            for status in ["200 OK", "400 Bad Request"] {
                let (url, server) = serve_without_length(status, max_response_bytes + 1);
                let result = get(client, url);
                server.join().unwrap();
                assert_too_large(result, max_response_bytes);
            }
        }
    }

    #[test]
    fn test_max_response_bytes_disabled() {
        let client = http_client().with_max_response_bytes(usize::MAX);
        let (url, server) = serve("200 OK", "", vec![b' '; DEFAULT_MAX_RESPONSE_BYTES + 1]);
        let response = get(&client, url).unwrap();
        server.join().unwrap();
        assert_eq!(response.body().len(), DEFAULT_MAX_RESPONSE_BYTES + 1);
    }

    /// Serves response headers with the specified `Content-Length`, but never sends the body.
    fn serve_length_only(content_length_bytes: u64) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {content_length_bytes}\r\n\r\n"
            )
            .unwrap();
            // Wait for the client to close the connection. If it waits for the body instead, close
            // the connection after a timeout so that the test fails instead of hanging.
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let _ = stream.read_to_end(&mut Vec::new());
        });
        (url, server)
    }

    #[test]
    fn test_content_length_too_large() {
        let (url, server) = serve_length_only(DEFAULT_MAX_RESPONSE_BYTES as u64 + 1);
        assert_too_large(get(&http_client(), url), DEFAULT_MAX_RESPONSE_BYTES);
        server.join().unwrap();
    }

    #[test]
    fn test_content_length_allocation_failure() {
        let client = http_client().with_max_response_bytes(usize::MAX);
        let (url, server) = serve_length_only(isize::MAX as u64 + 1);
        match get(&client, url) {
            Err(HttpClientError::Other(message)) => {
                assert!(message.starts_with("failed to allocate"), "{message}")
            }
            other => panic!("unexpected result: {other:?}"),
        }
        server.join().unwrap();
    }

    #[test]
    fn test_max_response_bytes_endless_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap();
            // Keep sending chunks until the client closes the connection.
            while stream.write_all(b"8\r\n        \r\n").is_ok() {}
        });

        assert_too_large(get(&http_client(), url), DEFAULT_MAX_RESPONSE_BYTES);
        server.join().unwrap();
    }

    #[test]
    fn test_max_response_bytes_compressed() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&vec![b' '; DEFAULT_MAX_RESPONSE_BYTES + 1])
            .unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() < DEFAULT_MAX_RESPONSE_BYTES / 100);

        let (url, server) = serve("200 OK", "Content-Encoding: gzip\r\n", compressed);
        let result = get(&http_client(), url);
        server.join().unwrap();
        assert_too_large(result, DEFAULT_MAX_RESPONSE_BYTES);
    }

    #[test]
    fn test_send_sync_impl() {
        fn is_sync_and_send<T: Sync + Send>() {}
        is_sync_and_send::<UreqClient>();
        is_sync_and_send::<HttpClientError<ureq::Error>>();
    }
}
