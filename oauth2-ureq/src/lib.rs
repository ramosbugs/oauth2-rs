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

use oauth2::{http, HttpClientError, HttpRequest, HttpResponse, SyncHttpClient};
use std::io::Read;

/// Synchronous `ureq` [`Agent`](ureq::Agent) wrapper.
///
/// The agent's
/// [`http_status_as_error`](ureq::config::ConfigBuilder::http_status_as_error) setting is ignored.
/// Responses with 4xx and 5xx status codes are always returned to `oauth2`, which needs the response
/// body to parse the error returned by the server.
///
/// See the [crate-level documentation](crate) for usage instructions.
#[derive(Clone, Debug)]
pub struct UreqClient(ureq::Agent);

impl From<ureq::Agent> for UreqClient {
    fn from(inner: ureq::Agent) -> Self {
        Self(inner)
    }
}

impl UreqClient {
    fn run(
        &self,
        request: http::Request<impl ureq::AsSendBody>,
    ) -> Result<http::Response<ureq::Body>, Box<ureq::Error>> {
        let request = self
            .0
            .configure_request(request)
            .http_status_as_error(false)
            .build();

        self.0.run(request).map_err(Box::new)
    }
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

        let mut body = Vec::new();
        response.into_body().into_reader().read_to_end(&mut body)?;

        builder.body(body).map_err(HttpClientError::Http)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use oauth2::basic::{BasicClient, BasicErrorResponseType};
    use oauth2::{AuthorizationCode, ClientId, RequestTokenError, TokenResponse, TokenUrl};

    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    /// Serves a single canned response, returning the server's URL and the received request.
    fn serve(status: &str, headers: &str, body: &str) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n{headers}\r\n{body}",
            body.len(),
        );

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

            stream.write_all(response.as_bytes()).unwrap();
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

    #[test]
    fn test_send_sync_impl() {
        fn is_sync_and_send<T: Sync + Send>() {}
        is_sync_and_send::<UreqClient>();
        is_sync_and_send::<HttpClientError<ureq::Error>>();
    }
}
