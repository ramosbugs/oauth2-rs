//! Test support for WASM targets, which requires Node.js.

use super::AfterResponse;

use js_sys::{Array, Function, Promise, Uint8Array};
use wasm_bindgen_futures::JsFuture;

/// Body of a JavaScript function that starts the server.
///
/// Returns a promise that resolves to the server's URL, along with a promise that resolves once the
/// connection is closed.
const START_SERVER_JS: &str = r#"
    const server = process.getBuiltinModule("node:net").createServer();
    const closed = new Promise((resolve) => {
        server.once("connection", (socket) => {
            server.close();
            socket.on("close", () => resolve());
            // Ignore errors since the client may close the connection early.
            socket.on("error", () => {});
            // If the client never closes the connection, fail the test instead of hanging.
            socket.setTimeout(10000, () => socket.destroy());

            let request = "";
            socket.on("data", (data) => {
                request += data;
                if (!request.endsWith("\r\n\r\n")) {
                    return;
                }
                socket.write(response);
                if (close) {
                    socket.end();
                } else if (repeat) {
                    const send = () => {
                        while (!socket.destroyed && socket.write(repeat)) {}
                    };
                    socket.on("drain", send);
                    send();
                }
            });
        });
    });
    const url = new Promise((resolve, reject) => {
        server.on("error", reject);
        server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}/`));
    });
    return [url, closed];
"#;

/// HTTP server that accepts a single request and returns a canned response.
///
/// WASM can't listen on a socket, so this uses Node.js to do so.
pub(super) struct MockServer {
    url: String,
    closed: Promise,
}

impl MockServer {
    pub(super) async fn start(response: Vec<u8>, after_response: AfterResponse) -> Self {
        let (close, repeat) = match after_response {
            AfterResponse::Close => (true, None),
            AfterResponse::Wait => (false, None),
            AfterResponse::Repeat(chunk) => (false, Some(Uint8Array::from(chunk))),
        };
        let promises: Array = Function::new_with_args("response, close, repeat", START_SERVER_JS)
            .call3(
                &js_sys::global(),
                &Uint8Array::from(response.as_slice()),
                &close.into(),
                &repeat.into(),
            )
            .unwrap()
            .into();
        let url = JsFuture::from(Promise::from(promises.get(0)))
            .await
            .unwrap();
        Self {
            url: url.as_string().unwrap(),
            closed: promises.get(1).into(),
        }
    }

    pub(super) fn url(&self) -> &str {
        &self.url
    }

    /// Waits for the connection to be closed.
    pub(super) async fn wait_for_close(self) {
        JsFuture::from(self.closed).await.unwrap();
    }
}

pub(super) fn new_reqwest_client() -> reqwest::Client {
    reqwest::Client::new()
}
