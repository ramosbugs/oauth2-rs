#![warn(missing_docs)]
//! A [`reqwest`] client for [`oauth2`].
//!
//! # Motivation
//!
//! This crate implements the [`oauth2`] HTTP client traits for `reqwest`. It is separate from
//! `oauth2` so that new versions of `reqwest` can be supported without needing a new SemVer major
//! version number for `oauth2` (which would otherwise be required due to breaking changes to that
//! crate's public API).
//!
//! # Usage
//!
//! To get started, add the following dependencies to your crate's `Cargo.toml`:
//! ```toml
//! oauth2 = "6.0.0-alpha.1"
//!
//! # Imports reqwest without any feature flags enabled.
#![doc = concat!("oauth2-reqwest = \"", env!("CARGO_PKG_VERSION"), "\"")]
//!
//! # Enables reqwest's default features.
//! reqwest = "0.13"
//! # Alternatively, specify the desired set of features:
//! # reqwest = { version = "0.13", default-features = false, features = ["native-tls"] }
//! ```
//!
//! For flexibility, this crate disables all of `reqwest`'s Cargo feature flags by default. To
//! enable specific `reqwest` features (including its default `rustls` feature), separately import
//! `reqwest` in your crate's `Cargo.toml` and specify the
//! [desired features](https://docs.rs/crate/reqwest/latest/features). This approach leverages Cargo
//! [feature unification](https://doc.rust-lang.org/cargo/reference/features.html#feature-unification).
//! While this approach requires a separate import, it provides maximum flexibility and reduces the
//! need for future breaking changes to this crate.
//!
//! **NOTE:** HTTPS requires a `reqwest` TLS feature such as `rustls` or `native-tls` to be enabled.
//! Without one, this crate will still compile, but requests to `https://` URLs will fail at runtime.
//! `reqwest`'s default features enable TLS via `rustls`, but `oauth2-reqwest`'s default features do
//! not.
//!
//! ## Asynchronous Client
//!
//! To use the async `reqwest` client, simply wrap the `reqwest` [`Client`](reqwest::Client) with
//! this crate's [`ReqwestClient`] and pass the `ReqwestClient` to the desired `request_async`
//! method:
//!
//! ```rust,no_run
//! use oauth2_reqwest::ReqwestClient;
//!
//! # async fn err_wrapper() -> Result<(), anyhow::Error> {
//! # let client = oauth2::basic::BasicClient::new(oauth2::ClientId::new("client_id".to_string()))
//! #     .set_token_uri(oauth2::TokenUrl::new("http://token".to_string())?);
//! let reqwest_client = reqwest::ClientBuilder::new()
//!     // Following redirects opens the client up to SSRF vulnerabilities.
//!     .redirect(reqwest::redirect::Policy::none())
//!     .build()
//!     .expect("Client should build");
//! let http_client = ReqwestClient::from(reqwest_client);
//!
//! # let code = oauth2::AuthorizationCode::new("code".to_string());
//! // This code assumes `client` is a previously constructed `oauth2::Client` and `code` is an
//! // `oauth2::AuthorizationCode`.
//! let token_result = client
//!     .exchange_code(code)
//!     .request_async(&http_client)
//!     .await?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Synchronous Client
//!
//! To use the blocking `reqwest` client, first enable the `blocking` feature in `Cargo.toml`:
//! ```toml
#![doc = concat!("oauth2-reqwest = { version = \"", env!("CARGO_PKG_VERSION"), "\", features = [\"blocking\"] }")]
//! ```
//!
//! Then, simply wrap the `reqwest` blocking [`Client`](reqwest::blocking::Client) with
//! this crate's [`ReqwestBlockingClient`] and pass the `ReqwestBlockingClient` to the desired
//! `request` method:
//!
//! ```rust,no_run
//! # #[cfg(feature = "blocking")]
//! use oauth2_reqwest::ReqwestBlockingClient;
//!
//! # #[cfg(feature = "blocking")]
//! # fn err_wrapper() -> Result<(), anyhow::Error> {
//! # let client = oauth2::basic::BasicClient::new(oauth2::ClientId::new("client_id".to_string()))
//! #     .set_token_uri(oauth2::TokenUrl::new("http://token".to_string())?);
//! let reqwest_client = reqwest::blocking::ClientBuilder::new()
//!     // Following redirects opens the client up to SSRF vulnerabilities.
//!     .redirect(reqwest::redirect::Policy::none())
//!     .build()
//!     .expect("Client should build");
//! let http_client = ReqwestBlockingClient::from(reqwest_client);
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
//! [`ReqwestClient::with_max_response_bytes`] or `ReqwestBlockingClient::with_max_response_bytes`
//! to change this limit.
use futures_core::Stream;
use oauth2::{http, AsyncHttpClient, HttpClientError, HttpRequest, HttpResponse};
use std::future::{poll_fn, Future};
use std::pin::{pin, Pin};

/// Default maximum size of an HTTP response body, in bytes (1 MiB).
///
/// See [`ReqwestClient::with_max_response_bytes`].
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Asynchronous `reqwest` [`Client`](reqwest::Client) wrapper.
///
/// See the [crate-level documentation](crate) for usage instructions.
#[derive(Clone, Debug)]
pub struct ReqwestClient {
    inner: reqwest::Client,
    max_response_bytes: usize,
}

impl ReqwestClient {
    /// Sets the maximum size of an HTTP response body, in bytes.
    ///
    /// Requests fail with [`HttpClientError::Other`] if the response body exceeds this size. If the
    /// response is compressed, the limit applies to the decompressed body. Defaults to
    /// [`DEFAULT_MAX_RESPONSE_BYTES`]. Use [`usize::MAX`] to effectively disable the limit.
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }
}

impl Default for ReqwestClient {
    fn default() -> Self {
        reqwest::Client::default().into()
    }
}

impl From<reqwest::Client> for ReqwestClient {
    fn from(inner: reqwest::Client) -> Self {
        Self {
            inner,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

fn response_too_large(max_response_bytes: usize) -> HttpClientError<reqwest::Error> {
    HttpClientError::Other(format!(
        "response body exceeds the maximum size of {max_response_bytes} bytes"
    ))
}

/// Returns an empty buffer with enough capacity for the response body if its `Content-Length` is
/// known, or an error if the `Content-Length` exceeds the maximum size.
fn new_body_buffer(
    content_length_bytes: Option<u64>,
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpClientError<reqwest::Error>> {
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

/// Reads the response body, unless it exceeds the maximum size.
///
/// This uses `bytes_stream()` instead of `chunk()` since `reqwest` doesn't support the latter on
/// WASM.
async fn read_body(
    response: reqwest::Response,
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpClientError<reqwest::Error>> {
    // Browsers may return the length of the compressed body, in which case the buffer can still
    // grow.
    let mut body = new_body_buffer(response.content_length(), max_response_bytes)?;
    let mut stream = pin!(response.bytes_stream());
    while let Some(chunk) = poll_fn(|cx| stream.as_mut().poll_next(cx))
        .await
        .transpose()
        .map_err(Box::new)?
    {
        if chunk.len() > max_response_bytes - body.len() {
            return Err(response_too_large(max_response_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl<'c> AsyncHttpClient<'c> for ReqwestClient {
    type Error = HttpClientError<reqwest::Error>;

    #[cfg(target_arch = "wasm32")]
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + 'c>>;
    #[cfg(not(target_arch = "wasm32"))]
    type Future =
        Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + Sync + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let response = self
                .inner
                .execute(request.try_into().map_err(Box::new)?)
                .await
                .map_err(Box::new)?;

            let mut builder = http::Response::builder().status(response.status());

            #[cfg(not(target_arch = "wasm32"))]
            {
                builder = builder.version(response.version());
            }

            for (name, value) in response.headers().iter() {
                builder = builder.header(name, value);
            }

            builder
                .body(read_body(response, self.max_response_bytes).await?)
                .map_err(HttpClientError::Http)
        })
    }
}

#[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
pub use blocking::ReqwestBlockingClient;

#[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
mod blocking {
    use crate::{new_body_buffer, response_too_large, DEFAULT_MAX_RESPONSE_BYTES};

    use oauth2::{http, HttpClientError, HttpRequest, HttpResponse};
    use std::io::Read;

    /// Synchronous `reqwest` blocking [`Client`](reqwest::blocking::Client) wrapper.
    ///
    /// See the [crate-level documentation](crate) for usage instructions.
    #[derive(Clone, Debug)]
    pub struct ReqwestBlockingClient {
        inner: reqwest::blocking::Client,
        max_response_bytes: usize,
    }

    impl ReqwestBlockingClient {
        /// Sets the maximum size of an HTTP response body, in bytes.
        ///
        /// Requests fail with [`HttpClientError::Other`] if the response body exceeds this size. If
        /// the response is compressed, the limit applies to the decompressed body. Defaults to
        /// [`DEFAULT_MAX_RESPONSE_BYTES`]. Use [`usize::MAX`] to effectively disable the limit.
        pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
            self.max_response_bytes = max_response_bytes;
            self
        }
    }

    impl Default for ReqwestBlockingClient {
        fn default() -> Self {
            reqwest::blocking::Client::default().into()
        }
    }

    impl oauth2::SyncHttpClient for ReqwestBlockingClient {
        type Error = HttpClientError<reqwest::Error>;

        fn call(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
            let response = self
                .inner
                .execute(request.try_into().map_err(Box::new)?)
                .map_err(Box::new)?;

            let mut builder = http::Response::builder()
                .status(response.status())
                .version(response.version());

            for (name, value) in response.headers().iter() {
                builder = builder.header(name, value);
            }

            let mut body = new_body_buffer(response.content_length(), self.max_response_bytes)?;
            // Read up to one extra byte to detect whether the body exceeds the limit.
            response
                .take((self.max_response_bytes as u64).saturating_add(1))
                .read_to_end(&mut body)?;
            if body.len() > self.max_response_bytes {
                return Err(response_too_large(self.max_response_bytes));
            }

            builder.body(body).map_err(HttpClientError::Http)
        }
    }

    impl From<reqwest::blocking::Client> for ReqwestBlockingClient {
        fn from(inner: reqwest::blocking::Client) -> Self {
            Self {
                inner,
                max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
