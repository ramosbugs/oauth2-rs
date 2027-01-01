//! Test support for native targets.

use super::AfterResponse;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::Duration;

/// HTTP server that accepts a single request and returns a canned response.
pub(super) struct MockServer {
    url: String,
    thread: JoinHandle<()>,
}

impl MockServer {
    pub(super) async fn start(response: Vec<u8>, after_response: AfterResponse) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // If the client never closes the connection, fail the test instead of hanging.
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut request).unwrap(), 0);
            }

            // Ignore errors since the client may close the connection early.
            let _ = stream.write_all(&response);
            match after_response {
                AfterResponse::Close => {}
                AfterResponse::Wait => {
                    let _ = reader.read_to_end(&mut Vec::new());
                }
                AfterResponse::Repeat(chunk) => while stream.write_all(chunk).is_ok() {},
            }
        });
        Self { url, thread }
    }

    pub(super) fn url(&self) -> &str {
        &self.url
    }

    /// Waits for the connection to be closed.
    pub(super) async fn wait_for_close(self) {
        // Don't block the runtime since it may need to close the client's end of the connection.
        tokio::task::spawn_blocking(|| self.thread.join().unwrap())
            .await
            .unwrap();
    }
}

pub(super) fn new_reqwest_client() -> reqwest::Client {
    // Ignore any proxy configured in the environment.
    reqwest::Client::builder().no_proxy().build().unwrap()
}

#[cfg(feature = "blocking")]
pub(super) async fn call_blocking(
    request: oauth2::HttpRequest,
    max_response_bytes: Option<usize>,
) -> super::GetResult {
    use crate::ReqwestBlockingClient;
    use oauth2::SyncHttpClient;

    // The blocking client panics if it's used directly within an async task.
    tokio::task::spawn_blocking(move || {
        let inner = reqwest::blocking::Client::builder()
            .no_proxy()
            .build()
            .unwrap();
        let mut client = ReqwestBlockingClient::from(inner);
        if let Some(max_response_bytes) = max_response_bytes {
            client = client.with_max_response_bytes(max_response_bytes);
        }
        client.call(request)
    })
    .await
    .unwrap()
}
