use crate::basic::BasicErrorResponseType;
use crate::endpoint::{deserialize_json, endpoint_request, endpoint_response};
use crate::types::VerificationUriComplete;
use crate::{
    AsyncHttpClient, AuthType, Client, ClientId, ClientSecret, DeviceAuthorizationUrl, DeviceCode,
    EndUserVerificationUrl, EndpointState, ErrorResponse, ErrorResponseType, HttpRequest,
    HttpResponse, RequestTokenError, RevocableToken, Scope, StandardErrorResponse, SyncHttpClient,
    TokenIntrospectionResponse, TokenResponse, TokenUrl, UserCode,
};

use jiff::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};

use std::borrow::Cow;
use std::error::Error;
use std::fmt::Error as FormatterError;
use std::fmt::{Debug, Display, Formatter};
use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

impl<
        TE,
        TR,
        TIR,
        RT,
        TRE,
        HasAuthUrl,
        HasDeviceAuthUrl,
        HasIntrospectionUrl,
        HasRevocationUrl,
        HasTokenUrl,
    >
    Client<
        TE,
        TR,
        TIR,
        RT,
        TRE,
        HasAuthUrl,
        HasDeviceAuthUrl,
        HasIntrospectionUrl,
        HasRevocationUrl,
        HasTokenUrl,
    >
where
    TE: ErrorResponse + 'static,
    TR: TokenResponse,
    TIR: TokenIntrospectionResponse,
    RT: RevocableToken,
    TRE: ErrorResponse + 'static,
    HasAuthUrl: EndpointState,
    HasDeviceAuthUrl: EndpointState,
    HasIntrospectionUrl: EndpointState,
    HasRevocationUrl: EndpointState,
    HasTokenUrl: EndpointState,
{
    pub(crate) fn exchange_device_code_impl<'a>(
        &'a self,
        device_authorization_url: &'a DeviceAuthorizationUrl,
    ) -> DeviceAuthorizationRequest<'a, TE> {
        DeviceAuthorizationRequest {
            parameters: DeviceAuthorizationRequestParameters {
                auth_type: &self.auth_type,
                client_id: &self.client_id,
                client_secret: self.client_secret.as_ref(),
                extra_params: Vec::new(),
                scopes: Vec::new(),
                device_authorization_url,
            },
            time_fn: Arc::new(Timestamp::now),
            _phantom: PhantomData,
        }
    }

    pub(crate) fn exchange_device_access_token_impl<'a, EF>(
        &'a self,
        token_url: &'a TokenUrl,
        auth_response: &'a DeviceAuthorizationResponse<EF>,
    ) -> DeviceAccessTokenRequest<'a, TR, EF>
    where
        EF: ExtraDeviceAuthorizationFields,
    {
        DeviceAccessTokenRequest {
            auth_type: &self.auth_type,
            client_id: &self.client_id,
            client_secret: self.client_secret.as_ref(),
            extra_params: Vec::new(),
            token_url,
            dev_auth_resp: auth_response,
            time_fn: Arc::new(Timestamp::now),
            max_backoff_interval: None,
            _phantom: PhantomData,
        }
    }
}

/// Parameters used to construct a device authorization request.
struct DeviceAuthorizationRequestParameters<'a> {
    auth_type: &'a AuthType,
    client_id: &'a ClientId,
    client_secret: Option<&'a ClientSecret>,
    extra_params: Vec<(Cow<'a, str>, Cow<'a, str>)>,
    scopes: Vec<Cow<'a, Scope>>,
    device_authorization_url: &'a DeviceAuthorizationUrl,
}

/// The request for a set of verification codes from the authorization server.
///
/// See <https://tools.ietf.org/html/rfc8628#section-3.1>.
pub struct DeviceAuthorizationRequest<'a, TE>
where
    TE: ErrorResponse,
{
    parameters: DeviceAuthorizationRequestParameters<'a>,
    time_fn: Arc<dyn Fn() -> Timestamp + Send + Sync + 'a>,
    _phantom: PhantomData<TE>,
}

impl<TE> Debug for DeviceAuthorizationRequest<'_, TE>
where
    TE: ErrorResponse,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), FormatterError> {
        // Destructure the parameters so that any new fields must be handled here.
        let DeviceAuthorizationRequestParameters {
            auth_type,
            client_id,
            client_secret,
            extra_params,
            scopes,
            device_authorization_url,
        } = &self.parameters;

        // `time_fn` doesn't implement `Debug`.
        f.debug_struct("DeviceAuthorizationRequest")
            .field("auth_type", auth_type)
            .field("client_id", client_id)
            .field("client_secret", client_secret)
            .field("extra_params", extra_params)
            .field("scopes", scopes)
            .field("device_authorization_url", device_authorization_url)
            .finish_non_exhaustive()
    }
}

impl<'a, TE> DeviceAuthorizationRequest<'a, TE>
where
    TE: ErrorResponse + 'static,
{
    /// Appends an extra param to the token request.
    ///
    /// This method allows extensions to be used without direct support from
    /// this crate. If `name` conflicts with a parameter managed by this crate, the
    /// behavior is undefined. In particular, do not set parameters defined by
    /// [RFC 6749](https://tools.ietf.org/html/rfc6749) or
    /// [RFC 7636](https://tools.ietf.org/html/rfc7636).
    ///
    /// # Security Warning
    ///
    /// Callers should follow the security recommendations for any OAuth2 extensions used with
    /// this function, which are beyond the scope of
    /// [RFC 6749](https://tools.ietf.org/html/rfc6749).
    pub fn add_extra_param<N, V>(mut self, name: N, value: V) -> Self
    where
        N: Into<Cow<'a, str>>,
        V: Into<Cow<'a, str>>,
    {
        self.parameters
            .extra_params
            .push((name.into(), value.into()));
        self
    }

    /// Appends a new scope to the token request.
    pub fn add_scope(mut self, scope: Scope) -> Self {
        self.parameters.scopes.push(Cow::Owned(scope));
        self
    }

    /// Appends a collection of scopes to the token request.
    pub fn add_scopes<I>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = Scope>,
    {
        self.parameters
            .scopes
            .extend(scopes.into_iter().map(Cow::Owned));
        self
    }

    /// Specifies a function for returning the current time.
    ///
    /// This function is used to record when the device authorization response is received, which
    /// determines when the device code expires. It should use the same clock as the function passed
    /// to [`DeviceAccessTokenRequest::set_time_fn`], if any.
    pub fn set_time_fn<T>(mut self, time_fn: T) -> Self
    where
        T: Fn() -> Timestamp + Send + Sync + 'a,
    {
        self.time_fn = Arc::new(time_fn);
        self
    }

    fn prepare_request<RE>(&self) -> Result<HttpRequest, RequestTokenError<RE, TE>>
    where
        RE: Error + 'static,
    {
        endpoint_request(
            self.parameters.auth_type,
            self.parameters.client_id,
            self.parameters.client_secret,
            &self.parameters.extra_params,
            None,
            Some(&self.parameters.scopes),
            self.parameters.device_authorization_url.url(),
            vec![],
        )
        .map_err(|err| RequestTokenError::Other(format!("failed to prepare request: {err}")))
    }

    /// Synchronously sends the request to the authorization server and awaits a response.
    pub fn request<C, EF>(
        self,
        http_client: &C,
    ) -> Result<DeviceAuthorizationResponse<EF>, RequestTokenError<<C as SyncHttpClient>::Error, TE>>
    where
        C: SyncHttpClient,
        EF: ExtraDeviceAuthorizationFields,
    {
        Ok(DeviceAuthorizationResponse {
            parameters: endpoint_response(http_client.call(self.prepare_request()?)?)?,
            received_at: (*self.time_fn)(),
        })
    }

    /// Asynchronously sends the request to the authorization server and returns a Future.
    pub fn request_async<'c, C, EF>(
        self,
        http_client: &'c C,
    ) -> impl Future<
        Output = Result<
            DeviceAuthorizationResponse<EF>,
            RequestTokenError<<C as AsyncHttpClient<'c>>::Error, TE>,
        >,
    > + 'c
    where
        Self: 'c,
        C: AsyncHttpClient<'c>,
        EF: ExtraDeviceAuthorizationFields,
    {
        Box::pin(async move {
            Ok(DeviceAuthorizationResponse {
                parameters: endpoint_response(http_client.call(self.prepare_request()?).await?)?,
                received_at: (*self.time_fn)(),
            })
        })
    }
}

/// The request for a device access token from the authorization server.
///
/// See <https://tools.ietf.org/html/rfc8628#section-3.4>.
#[derive(Clone)]
pub struct DeviceAccessTokenRequest<'a, TR, EF>
where
    TR: TokenResponse,
    EF: ExtraDeviceAuthorizationFields,
{
    pub(crate) auth_type: &'a AuthType,
    pub(crate) client_id: &'a ClientId,
    pub(crate) client_secret: Option<&'a ClientSecret>,
    pub(crate) extra_params: Vec<(Cow<'a, str>, Cow<'a, str>)>,
    pub(crate) token_url: &'a TokenUrl,
    pub(crate) dev_auth_resp: &'a DeviceAuthorizationResponse<EF>,
    pub(crate) time_fn: Arc<dyn Fn() -> Timestamp + Send + Sync + 'a>,
    pub(crate) max_backoff_interval: Option<Duration>,
    pub(crate) _phantom: PhantomData<(TR, EF)>,
}

impl<'a, TR, EF> DeviceAccessTokenRequest<'a, TR, EF>
where
    TR: TokenResponse,
    EF: ExtraDeviceAuthorizationFields,
{
    /// Appends an extra param to the token request.
    ///
    /// This method allows extensions to be used without direct support from
    /// this crate. If `name` conflicts with a parameter managed by this crate, the
    /// behavior is undefined. In particular, do not set parameters defined by
    /// [RFC 6749](https://tools.ietf.org/html/rfc6749) or
    /// [RFC 7636](https://tools.ietf.org/html/rfc7636).
    ///
    /// # Security Warning
    ///
    /// Callers should follow the security recommendations for any OAuth2 extensions used with
    /// this function, which are beyond the scope of
    /// [RFC 6749](https://tools.ietf.org/html/rfc6749).
    pub fn add_extra_param<N, V>(mut self, name: N, value: V) -> Self
    where
        N: Into<Cow<'a, str>>,
        V: Into<Cow<'a, str>>,
    {
        self.extra_params.push((name.into(), value.into()));
        self
    }

    /// Specifies a function for returning the current time.
    ///
    /// This function is used while polling the authorization server. It should use the same clock
    /// as the function passed to [`DeviceAuthorizationRequest::set_time_fn`], if any.
    pub fn set_time_fn<T>(mut self, time_fn: T) -> Self
    where
        T: Fn() -> Timestamp + Send + Sync + 'a,
    {
        self.time_fn = Arc::new(time_fn);
        self
    }

    /// Sets the upper limit of the sleep interval to use for polling the token endpoint when the
    /// HTTP client returns an error (e.g., in case of connection timeout).
    pub fn set_max_backoff_interval(mut self, interval: Duration) -> Self {
        self.max_backoff_interval = Some(interval);
        self
    }

    /// Synchronously polls the authorization server for a response, waiting
    /// using a user defined sleep function.
    ///
    /// Polling continues until the device code expires, as determined by
    /// [`DeviceAuthorizationResponse::expires_in`] and the time at which that response was
    /// received. If `timeout` is specified, polling stops earlier if that amount of time has
    /// elapsed since polling started.
    pub fn request<C, S>(
        self,
        http_client: &C,
        sleep_fn: S,
        timeout: Option<Duration>,
    ) -> Result<TR, RequestTokenError<<C as SyncHttpClient>::Error, DeviceCodeErrorResponse>>
    where
        C: SyncHttpClient,
        S: Fn(Duration),
    {
        // Get the request timeout and starting interval
        let timeout_dt = self.compute_timeout(timeout);
        let mut interval = self.dev_auth_resp.interval();

        // Loop while requesting a token.
        loop {
            let now = (*self.time_fn)();
            if now > timeout_dt {
                break Err(RequestTokenError::ServerResponse(
                    DeviceCodeErrorResponse::new(
                        DeviceCodeErrorResponseType::ExpiredToken,
                        Some(String::from("This device code has expired.")),
                        None,
                    ),
                ));
            }

            match self.process_response(http_client.call(self.prepare_request()?), interval) {
                DeviceAccessTokenPollResult::ContinueWithNewPollInterval(new_interval) => {
                    interval = new_interval
                }
                DeviceAccessTokenPollResult::Done(res) => break res,
            }

            // Sleep here using the provided sleep function.
            sleep_fn(interval);
        }
    }

    /// Asynchronously polls the authorization server for a response, waiting
    /// using a user defined sleep function.
    ///
    /// Polling continues until the device code expires, as determined by
    /// [`DeviceAuthorizationResponse::expires_in`] and the time at which that response was
    /// received. If `timeout` is specified, polling stops earlier if that amount of time has
    /// elapsed since polling started.
    pub fn request_async<'c, C, S, SF>(
        self,
        http_client: &'c C,
        sleep_fn: S,
        timeout: Option<Duration>,
    ) -> impl Future<
        Output = Result<
            TR,
            RequestTokenError<<C as AsyncHttpClient<'c>>::Error, DeviceCodeErrorResponse>,
        >,
    > + 'c
    where
        Self: 'c,
        C: AsyncHttpClient<'c>,
        S: Fn(Duration) -> SF + 'c,
        SF: Future<Output = ()>,
    {
        Box::pin(async move {
            // Get the request timeout and starting interval
            let timeout_dt = self.compute_timeout(timeout);
            let mut interval = self.dev_auth_resp.interval();

            // Loop while requesting a token.
            loop {
                let now = (*self.time_fn)();
                if now > timeout_dt {
                    break Err(RequestTokenError::ServerResponse(
                        DeviceCodeErrorResponse::new(
                            DeviceCodeErrorResponseType::ExpiredToken,
                            Some(String::from("This device code has expired.")),
                            None,
                        ),
                    ));
                }

                match self
                    .process_response(http_client.call(self.prepare_request()?).await, interval)
                {
                    DeviceAccessTokenPollResult::ContinueWithNewPollInterval(new_interval) => {
                        interval = new_interval
                    }
                    DeviceAccessTokenPollResult::Done(res) => break res,
                }

                // Sleep here using the provided sleep function.
                sleep_fn(interval).await;
            }
        })
    }

    fn prepare_request<RE, TE>(&self) -> Result<HttpRequest, RequestTokenError<RE, TE>>
    where
        RE: Error + 'static,
        TE: ErrorResponse + 'static,
    {
        endpoint_request(
            self.auth_type,
            self.client_id,
            self.client_secret,
            &self.extra_params,
            None,
            None,
            self.token_url.url(),
            vec![
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", self.dev_auth_resp.device_code().secret()),
            ],
        )
        .map_err(|err| RequestTokenError::Other(format!("failed to prepare request: {err}")))
    }

    fn process_response<RE>(
        &self,
        res: Result<HttpResponse, RE>,
        current_interval: Duration,
    ) -> DeviceAccessTokenPollResult<TR, RE, DeviceCodeErrorResponse>
    where
        RE: Error + 'static,
    {
        let http_response = match res {
            Ok(inner) => inner,
            Err(_) => {
                // RFC 8628 requires a backoff in cases of connection timeout, but we can't
                // distinguish between connection timeouts and other HTTP client request errors
                // here. Set a maximum backoff so that the client doesn't effectively backoff
                // infinitely when there are network issues unrelated to server load.
                const DEFAULT_MAX_BACKOFF_INTERVAL: Duration = Duration::from_secs(10);
                let new_interval = std::cmp::min(
                    current_interval.checked_mul(2).unwrap_or(current_interval),
                    self.max_backoff_interval
                        .unwrap_or(DEFAULT_MAX_BACKOFF_INTERVAL),
                );
                return DeviceAccessTokenPollResult::ContinueWithNewPollInterval(new_interval);
            }
        };

        // Explicitly process the response with a DeviceCodeErrorResponse
        let res = endpoint_response::<RE, DeviceCodeErrorResponse, TR>(http_response);
        match res {
            // On a ServerResponse error, the error needs inspecting as a DeviceCodeErrorResponse
            // to work out whether a retry needs to happen.
            Err(RequestTokenError::ServerResponse(dcer)) => {
                match dcer.error() {
                    // On AuthorizationPending, a retry needs to happen with the same poll interval.
                    DeviceCodeErrorResponseType::AuthorizationPending => {
                        DeviceAccessTokenPollResult::ContinueWithNewPollInterval(current_interval)
                    }
                    // On SlowDown, a retry needs to happen with a larger poll interval.
                    DeviceCodeErrorResponseType::SlowDown => {
                        DeviceAccessTokenPollResult::ContinueWithNewPollInterval(
                            current_interval + Duration::from_secs(5),
                        )
                    }

                    // On any other error, just return the error.
                    _ => DeviceAccessTokenPollResult::Done(Err(RequestTokenError::ServerResponse(
                        dcer,
                    ))),
                }
            }

            // On any other success or failure, return the failure.
            res => DeviceAccessTokenPollResult::Done(res),
        }
    }

    fn compute_timeout(&self, timeout: Option<Duration>) -> Timestamp {
        // RFC 8628 doesn't limit `expires_in`, so use the latest supported time if the result is
        // too large to represent.
        fn add(start: Timestamp, dur: Duration) -> Timestamp {
            jiff::SignedDuration::try_from(dur)
                .and_then(|dur| start.checked_add(dur))
                .unwrap_or(Timestamp::MAX)
        }

        // The device code's lifetime starts when the response was issued (see RFC 8628, Section
        // 3.2), which we approximate as the time it was received.
        let expires_at = add(
            self.dev_auth_resp.received_at,
            self.dev_auth_resp.expires_in(),
        );

        // If the user specified a timeout, it starts now. There's no point in polling after the
        // device code has expired, so use whichever comes first.
        match timeout {
            Some(timeout) => expires_at.min(add((*self.time_fn)(), timeout)),
            None => expires_at,
        }
    }
}

/// The minimum amount of time in seconds that the client SHOULD wait
/// between polling requests to the token endpoint.  If no value is
/// provided, clients MUST use 5 as the default.
fn default_devicecode_interval() -> u64 {
    5
}

fn deserialize_devicecode_interval<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    struct NumOrNull;

    impl serde::de::Visitor<'_> for NumOrNull {
        type Value = u64;

        fn expecting(&self, formatter: &mut Formatter) -> std::fmt::Result {
            formatter.write_str("non-negative integer or null")
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: Error,
        {
            Ok(v)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(default_devicecode_interval())
        }
    }

    deserializer.deserialize_any(NumOrNull)
}

/// Trait for adding extra fields to the `DeviceAuthorizationResponse`.
pub trait ExtraDeviceAuthorizationFields: DeserializeOwned + Debug + Serialize {}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// Empty (default) extra token fields.
pub struct EmptyExtraDeviceAuthorizationFields {}
impl ExtraDeviceAuthorizationFields for EmptyExtraDeviceAuthorizationFields {}

/// Parameters returned by the server in a device authorization response.
///
/// See <https://tools.ietf.org/html/rfc8628#section-3.2>.
#[derive(Clone, Deserialize, Serialize)]
struct DeviceAuthorizationResponseParameters<EF>
where
    EF: ExtraDeviceAuthorizationFields,
{
    /// The device verification code.
    device_code: DeviceCode,

    /// The end-user verification code.
    user_code: UserCode,

    /// The end-user verification URI on the authorization The URI should be
    /// short and easy to remember as end users will be asked to manually type
    /// it into their user agent.
    ///
    /// The `verification_url` alias here is a deviation from the RFC, as
    /// implementations of device authorization flow predate RFC 8628.
    #[serde(alias = "verification_url")]
    verification_uri: EndUserVerificationUrl,

    /// A verification URI that includes the "user_code" (or other information
    /// with the same function as the "user_code"), which is designed for
    /// non-textual transmission.
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_uri_complete: Option<VerificationUriComplete>,

    /// The lifetime in seconds of the "device_code" and "user_code".
    expires_in: u64,

    /// The minimum amount of time in seconds that the client SHOULD wait
    /// between polling requests to the token endpoint.  If no value is
    /// provided, clients MUST use 5 as the default.
    #[serde(
        default = "default_devicecode_interval",
        deserialize_with = "deserialize_devicecode_interval"
    )]
    interval: u64,

    #[serde(bound = "EF: ExtraDeviceAuthorizationFields", flatten)]
    extra_fields: EF,
}

/// Standard OAuth2 device authorization response.
///
/// This type serializes to the format returned by the server, which doesn't include the time at
/// which the response was received. Since that time is needed to determine when the device code
/// expires, this type doesn't implement [`Deserialize`]. To save a response and restore it later,
/// store [`received_at`](Self::received_at) alongside the serialized response, and pass both to
/// [`from_json`](Self::from_json).
#[derive(Clone)]
pub struct DeviceAuthorizationResponse<EF>
where
    EF: ExtraDeviceAuthorizationFields,
{
    /// The parameters returned by the server.
    parameters: DeviceAuthorizationResponseParameters<EF>,

    /// The time at which this response was received, from which `expires_in` is measured.
    received_at: Timestamp,
}

impl<EF> Debug for DeviceAuthorizationResponse<EF>
where
    EF: ExtraDeviceAuthorizationFields,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), FormatterError> {
        // Destructure the response so that any new fields must be handled here.
        let Self {
            parameters:
                DeviceAuthorizationResponseParameters {
                    device_code,
                    user_code,
                    verification_uri,
                    verification_uri_complete,
                    expires_in,
                    interval,
                    extra_fields,
                },
            received_at,
        } = self;

        f.debug_struct("DeviceAuthorizationResponse")
            .field("device_code", device_code)
            .field("user_code", user_code)
            .field("verification_uri", verification_uri)
            .field("verification_uri_complete", verification_uri_complete)
            .field("expires_in", expires_in)
            .field("interval", interval)
            .field("extra_fields", extra_fields)
            .field("received_at", received_at)
            .finish()
    }
}

impl<EF> Serialize for DeviceAuthorizationResponse<EF>
where
    EF: ExtraDeviceAuthorizationFields,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.parameters.serialize(serializer)
    }
}

impl<EF> DeviceAuthorizationResponse<EF>
where
    EF: ExtraDeviceAuthorizationFields,
{
    /// Instantiate a new OAuth2 device authorization response.
    ///
    /// The `expires_in` lifetime is measured from `received_at`, which servers should set to the
    /// current time.
    ///
    /// The `interval` field is initially set to 5 seconds, which is the default defined in
    /// [Section 3.2 of RFC 8628](https://tools.ietf.org/html/rfc8628#section-3.2).
    pub fn new(
        device_code: DeviceCode,
        user_code: UserCode,
        verification_uri: EndUserVerificationUrl,
        expires_in: Duration,
        received_at: Timestamp,
        extra_fields: EF,
    ) -> Self {
        Self {
            parameters: DeviceAuthorizationResponseParameters {
                device_code,
                user_code,
                verification_uri,
                verification_uri_complete: None,
                expires_in: expires_in.as_secs(),
                interval: default_devicecode_interval(),
                extra_fields,
            },
            received_at,
        }
    }

    /// Deserialize a device authorization response from the JSON format returned by the server.
    ///
    /// The `expires_in` lifetime is measured from `received_at`. When restoring a saved response,
    /// this should be its original [`received_at`](Self::received_at) time.
    pub fn from_json(
        json: &[u8],
        received_at: Timestamp,
    ) -> Result<Self, serde_path_to_error::Error<serde_json::Error>> {
        Ok(Self {
            parameters: deserialize_json(json)?,
            received_at,
        })
    }

    /// The device verification code.
    pub fn device_code(&self) -> &DeviceCode {
        &self.parameters.device_code
    }

    /// Set the `device_code` field.
    pub fn set_device_code(&mut self, device_code: DeviceCode) {
        self.parameters.device_code = device_code;
    }

    /// The end-user verification code.
    pub fn user_code(&self) -> &UserCode {
        &self.parameters.user_code
    }

    /// Set the `user_code` field.
    pub fn set_user_code(&mut self, user_code: UserCode) {
        self.parameters.user_code = user_code;
    }

    /// The end-user verification URI on the authorization The URI should be
    /// short and easy to remember as end users will be asked to manually type
    /// it into their user agent.
    pub fn verification_uri(&self) -> &EndUserVerificationUrl {
        &self.parameters.verification_uri
    }

    /// Set the `verification_uri` field.
    pub fn set_verification_uri(&mut self, verification_uri: EndUserVerificationUrl) {
        self.parameters.verification_uri = verification_uri;
    }

    /// A verification URI that includes the "user_code" (or other information
    /// with the same function as the "user_code"), which is designed for
    /// non-textual transmission.
    pub fn verification_uri_complete(&self) -> Option<&VerificationUriComplete> {
        self.parameters.verification_uri_complete.as_ref()
    }

    /// Set the `verification_uri_complete` field.
    pub fn set_verification_uri_complete(
        &mut self,
        verification_uri_complete: Option<VerificationUriComplete>,
    ) {
        self.parameters.verification_uri_complete = verification_uri_complete;
    }

    /// The lifetime in seconds of the "device_code" and "user_code".
    pub fn expires_in(&self) -> Duration {
        Duration::from_secs(self.parameters.expires_in)
    }

    /// Set the `expires_in` field.
    pub fn set_expires_in(&mut self, expires_in: Duration) {
        self.parameters.expires_in = expires_in.as_secs();
    }

    /// The minimum amount of time in seconds that the client SHOULD wait
    /// between polling requests to the token endpoint.  If no value is
    /// provided, clients MUST use 5 as the default.
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.parameters.interval)
    }

    /// Set the `interval` field.
    pub fn set_interval(&mut self, interval: Duration) {
        self.parameters.interval = interval.as_secs();
    }

    /// The time at which this response was received, from which
    /// [`expires_in`](Self::expires_in) is measured.
    ///
    /// This time is recorded by the client and isn't included in the serialized response.
    pub fn received_at(&self) -> Timestamp {
        self.received_at
    }

    /// Set the time at which this response was received.
    pub fn set_received_at(&mut self, received_at: Timestamp) {
        self.received_at = received_at;
    }

    /// Any extra fields returned on the response.
    pub fn extra_fields(&self) -> &EF {
        &self.parameters.extra_fields
    }

    /// Set the extra fields returned on the response.
    pub fn set_extra_fields(&mut self, extra_fields: EF) {
        self.parameters.extra_fields = extra_fields;
    }
}

/// Standard implementation of DeviceAuthorizationResponse which throws away
/// extra received response fields.
pub type StandardDeviceAuthorizationResponse =
    DeviceAuthorizationResponse<EmptyExtraDeviceAuthorizationFields>;

/// Basic access token error types.
///
/// These error types are defined in
/// [Section 5.2 of RFC 6749](https://tools.ietf.org/html/rfc6749#section-5.2) and
/// [Section 3.5 of RFC 6749](https://tools.ietf.org/html/rfc8628#section-3.5)
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceCodeErrorResponseType {
    /// The authorization request is still pending as the end user hasn't
    /// yet completed the user-interaction steps.  The client SHOULD repeat the
    /// access token request to the token endpoint.  Before each new request,
    /// the client MUST wait at least the number of seconds specified by the
    /// "interval" parameter of the device authorization response, or 5 seconds
    /// if none was provided, and respect any increase in the polling interval
    /// required by the "slow_down" error.
    AuthorizationPending,
    /// A variant of "authorization_pending", the authorization request is
    /// still pending and polling should continue, but the interval MUST be
    /// increased by 5 seconds for this and all subsequent requests.
    SlowDown,
    /// The authorization request was denied.
    AccessDenied,
    /// The "device_code" has expired, and the device authorization session has
    /// concluded.  The client MAY commence a new device authorization request
    /// but SHOULD wait for user interaction before restarting to avoid
    /// unnecessary polling.
    ExpiredToken,
    /// A Basic response type
    Basic(BasicErrorResponseType),
}
impl DeviceCodeErrorResponseType {
    fn from_str(s: &str) -> Self {
        match BasicErrorResponseType::from_str(s) {
            BasicErrorResponseType::Extension(ext) => match ext.as_str() {
                "authorization_pending" => DeviceCodeErrorResponseType::AuthorizationPending,
                "slow_down" => DeviceCodeErrorResponseType::SlowDown,
                "access_denied" => DeviceCodeErrorResponseType::AccessDenied,
                "expired_token" => DeviceCodeErrorResponseType::ExpiredToken,
                _ => DeviceCodeErrorResponseType::Basic(BasicErrorResponseType::Extension(ext)),
            },
            basic => DeviceCodeErrorResponseType::Basic(basic),
        }
    }
}
impl AsRef<str> for DeviceCodeErrorResponseType {
    fn as_ref(&self) -> &str {
        match self {
            DeviceCodeErrorResponseType::AuthorizationPending => "authorization_pending",
            DeviceCodeErrorResponseType::SlowDown => "slow_down",
            DeviceCodeErrorResponseType::AccessDenied => "access_denied",
            DeviceCodeErrorResponseType::ExpiredToken => "expired_token",
            DeviceCodeErrorResponseType::Basic(basic) => basic.as_ref(),
        }
    }
}
impl<'de> serde::Deserialize<'de> for DeviceCodeErrorResponseType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let variant_str = String::deserialize(deserializer)?;
        Ok(Self::from_str(&variant_str))
    }
}
impl serde::ser::Serialize for DeviceCodeErrorResponseType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        serializer.serialize_str(self.as_ref())
    }
}
impl ErrorResponseType for DeviceCodeErrorResponseType {}
impl Debug for DeviceCodeErrorResponseType {
    fn fmt(&self, f: &mut Formatter) -> Result<(), FormatterError> {
        Display::fmt(self, f)
    }
}

impl Display for DeviceCodeErrorResponseType {
    fn fmt(&self, f: &mut Formatter) -> Result<(), FormatterError> {
        write!(f, "{}", self.as_ref())
    }
}

/// Error response specialization for device code OAuth2 implementation.
pub type DeviceCodeErrorResponse = StandardErrorResponse<DeviceCodeErrorResponseType>;

pub(crate) enum DeviceAccessTokenPollResult<TR, RE, TE>
where
    TE: ErrorResponse + 'static,
    TR: TokenResponse,
    RE: Error + 'static,
{
    ContinueWithNewPollInterval(Duration),
    Done(Result<TR, RequestTokenError<RE, TE>>),
}

#[cfg(test)]
mod tests {
    use crate::basic::{BasicErrorResponse, BasicTokenResponse, BasicTokenType};
    use crate::devicecode::{default_devicecode_interval, DeviceAuthorizationResponseParameters};
    use crate::tests::{mock_http_client, mock_http_client_success_fail, new_client};
    use crate::{
        DeviceAccessTokenRequest, DeviceAuthorizationRequest, DeviceAuthorizationResponse,
        DeviceAuthorizationUrl, DeviceCode, DeviceCodeErrorResponse, DeviceCodeErrorResponseType,
        EmptyExtraDeviceAuthorizationFields, EndUserVerificationUrl,
        ExtraDeviceAuthorizationFields, HttpResponse, RequestTokenError, Scope,
        StandardDeviceAuthorizationResponse, TokenResponse, TokenUrl, UserCode,
        VerificationUriComplete,
    };

    use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
    use http::{HeaderValue, Response, StatusCode};
    use jiff::Timestamp;

    use std::sync::Mutex;
    use std::time::Duration;

    // WASM doesn't support the built-in `#[test]`, so use `wasm-bindgen-test` instead.
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    fn new_device_auth_details(expires_in: u32) -> StandardDeviceAuthorizationResponse {
        let body = format!(
            "{{\
        \"device_code\": \"12345\", \
        \"verification_uri\": \"https://verify/here\", \
        \"user_code\": \"abcde\", \
        \"verification_uri_complete\": \"https://verify/here?abcde\", \
        \"expires_in\": {expires_in}, \
        \"interval\": 1 \
        }}"
        );

        let device_auth_url =
            DeviceAuthorizationUrl::new("https://deviceauth/here".to_string()).unwrap();

        let client = new_client().set_device_authorization_url(device_auth_url.clone());
        client
            .exchange_device_code()
            .add_extra_param("foo", "bar")
            .add_scope(Scope::new("openid".to_string()))
            .set_time_fn(mock_time_fn())
            .request(&mock_http_client(
                vec![
                    (ACCEPT, "application/json"),
                    (CONTENT_TYPE, "application/x-www-form-urlencoded"),
                    (AUTHORIZATION, "Basic YWFhOmJiYg=="),
                ],
                "scope=openid&foo=bar",
                Some(device_auth_url.url().to_owned()),
                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body(body.into_bytes())
                    .unwrap(),
            ))
            .unwrap()
    }

    #[test]
    fn test_device_token_pending_then_success() {
        let details = new_device_auth_details(20);
        assert_eq!("12345", details.device_code().secret());
        assert_eq!("https://verify/here", details.verification_uri().as_str());
        assert_eq!("abcde", details.user_code().secret().as_str());
        assert_eq!(
            "https://verify/here?abcde",
            details
                .verification_uri_complete()
                .unwrap()
                .secret()
                .as_str()
        );
        assert_eq!(Duration::from_secs(20), details.expires_in());
        assert_eq!(Duration::from_secs(1), details.interval());

        let token = new_client()
          .exchange_device_access_token(&details)
          .set_time_fn(mock_time_fn())
          .request(
              &mock_http_client_success_fail(
                  None,
                  vec![
                      (ACCEPT, "application/json"),
                      (CONTENT_TYPE, "application/x-www-form-urlencoded"),
                      (AUTHORIZATION, "Basic YWFhOmJiYg=="),
                  ],
                  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=12345",
                  Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"error\": \"authorization_pending\", \
                    \"error_description\": \"Still waiting for user\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
                  5,
                  Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"access_token\": \"12/34\", \
                    \"token_type\": \"bearer\", \
                    \"scope\": \"openid\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
              ),
              mock_sleep_fn,
              None)
          .unwrap();

        assert_eq!("12/34", token.access_token().secret());
        assert_eq!(BasicTokenType::Bearer, *token.token_type());
        assert_eq!(
            Some(&vec![Scope::new("openid".to_string()),]),
            token.scopes()
        );
        assert_eq!(None, token.expires_in());
        assert!(token.refresh_token().is_none());
    }

    #[test]
    fn test_device_token_slowdown_then_success() {
        let details = new_device_auth_details(3600);
        assert_eq!("12345", details.device_code().secret());
        assert_eq!("https://verify/here", details.verification_uri().as_str());
        assert_eq!("abcde", details.user_code().secret().as_str());
        assert_eq!(
            "https://verify/here?abcde",
            details
                .verification_uri_complete()
                .unwrap()
                .secret()
                .as_str()
        );
        assert_eq!(Duration::from_secs(3600), details.expires_in());
        assert_eq!(Duration::from_secs(1), details.interval());

        let token = new_client()
          .exchange_device_access_token(&details)
          .set_time_fn(mock_time_fn())
          .request(
              &mock_http_client_success_fail(
                  None,
                  vec![
                      (ACCEPT, "application/json"),
                      (CONTENT_TYPE, "application/x-www-form-urlencoded"),
                      (AUTHORIZATION, "Basic YWFhOmJiYg=="),
                  ],
                  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=12345",
                  Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"error\": \"slow_down\", \
                    \"error_description\": \"Woah there partner\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
                  5,
                  Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"access_token\": \"12/34\", \
                    \"token_type\": \"bearer\", \
                    \"scope\": \"openid\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
              ),
              mock_sleep_fn,
              None)
          .unwrap();

        assert_eq!("12/34", token.access_token().secret());
        assert_eq!(BasicTokenType::Bearer, *token.token_type());
        assert_eq!(
            Some(&vec![Scope::new("openid".to_string()),]),
            token.scopes()
        );
        assert_eq!(None, token.expires_in());
        assert!(token.refresh_token().is_none());
    }

    #[test]
    fn test_device_token_large_timeout() {
        let client = new_client()
            .set_device_authorization_url(
                DeviceAuthorizationUrl::new("https://deviceauth/here".to_string()).unwrap(),
            )
            .set_token_uri(TokenUrl::new("https://token/here".to_string()).unwrap());

        // Include a start time before the Unix epoch.
        for now in [
            Timestamp::now(),
            Timestamp::new(-100, -500_000_000).unwrap(),
        ] {
            for (expires_in, expected) in [
                // The current time should be represented exactly, including fractional seconds.
                (0, now),
                (300, now + jiff::SignedDuration::from_secs(300)),
                // Too large for `Timestamp`.
                (253_402_300_799, Timestamp::MAX),
                // Too large for `SignedDuration`.
                (u64::MAX, Timestamp::MAX),
            ] {
                let details = StandardDeviceAuthorizationResponse {
                    parameters: serde_json::from_value(serde_json::json!({
                        "device_code": "12345",
                        "verification_uri": "https://verify/here",
                        "user_code": "abcde",
                        "expires_in": expires_in,
                    }))
                    .unwrap(),
                    received_at: now,
                };
                {
                    let request = client
                        .exchange_device_access_token(&details)
                        .set_time_fn(|| now);
                    assert_eq!(expected, request.compute_timeout(None));
                }

                {
                    // Explicit timeouts should be handled the same way.
                    let mut details = details.clone();
                    details.set_expires_in(Duration::MAX);
                    let request = client
                        .exchange_device_access_token(&details)
                        .set_time_fn(|| now);
                    assert_eq!(
                        expected,
                        request.compute_timeout(Some(Duration::from_secs(expires_in)))
                    );
                }
            }
        }
    }

    #[test]
    fn test_device_token_fractional_timeout() {
        let client =
            new_client().set_token_uri(TokenUrl::new("https://token/here".to_string()).unwrap());

        for (start, expected) in [
            (
                Timestamp::from_second(1_000_000).unwrap(),
                Timestamp::new(1_000_001, 500_000_000).unwrap(),
            ),
            // The timeout crosses the Unix epoch.
            (
                Timestamp::from_second(-1).unwrap(),
                Timestamp::new(0, 500_000_000).unwrap(),
            ),
        ] {
            let mut details = new_device_auth_details(20);
            details.set_received_at(start);
            let request = client
                .exchange_device_access_token(&details)
                .set_time_fn(|| start);
            assert_eq!(
                expected,
                request.compute_timeout(Some(Duration::from_millis(1500)))
            );
        }
    }

    #[test]
    fn test_device_token_timeout_starts_at_response() {
        fn at(secs: i64) -> Timestamp {
            Timestamp::from_second(secs).unwrap()
        }

        // The response is received at time 0.
        let details = new_device_auth_details(1200);
        let client =
            new_client().set_token_uri(TokenUrl::new("https://token/here".to_string()).unwrap());

        // Polling starts 5 minutes later.
        let request = client
            .exchange_device_access_token(&details)
            .set_time_fn(|| at(300));
        assert_eq!(at(1200), request.compute_timeout(None));
        // Explicit timeouts are relative to the start of polling, but don't extend past the device
        // code's expiration.
        for (timeout, expected) in [(60, 360), (899, 1199), (900, 1200), (901, 1200)] {
            assert_eq!(
                at(expected),
                request.compute_timeout(Some(Duration::from_secs(timeout))),
                "{timeout}"
            );
        }
        assert_eq!(at(1200), request.compute_timeout(Some(Duration::MAX)));
    }

    #[test]
    fn test_device_auth_response_new() {
        let received_at = Timestamp::from_second(42).unwrap();
        let mut response = StandardDeviceAuthorizationResponse::new(
            DeviceCode::new("12345".to_string()),
            UserCode::new("abcde".to_string()),
            EndUserVerificationUrl::new("https://verify/here".to_string()).unwrap(),
            Duration::from_secs(300),
            received_at,
            EmptyExtraDeviceAuthorizationFields {},
        );
        assert_eq!(received_at, response.received_at());
        assert_eq!(
            serde_json::json!({
                "device_code": "12345",
                "user_code": "abcde",
                "verification_uri": "https://verify/here",
                "expires_in": 300,
                "interval": 5,
            }),
            serde_json::to_value(&response).unwrap()
        );

        // The device code's expiration is measured from the specified time.
        let client =
            new_client().set_token_uri(TokenUrl::new("https://token/here".to_string()).unwrap());
        assert_eq!(
            Timestamp::from_second(342).unwrap(),
            client
                .exchange_device_access_token(&response)
                .set_time_fn(|| Timestamp::from_second(100).unwrap())
                .compute_timeout(None)
        );

        response.set_device_code(DeviceCode::new("67890".to_string()));
        response.set_user_code(UserCode::new("fghij".to_string()));
        response.set_verification_uri(
            EndUserVerificationUrl::new("https://verify/there".to_string()).unwrap(),
        );
        response.set_verification_uri_complete(Some(VerificationUriComplete::new(
            "https://verify/there?fghij".to_string(),
        )));
        response.set_expires_in(Duration::from_secs(600));
        response.set_interval(Duration::from_secs(10));
        response.set_received_at(Timestamp::UNIX_EPOCH);
        response.set_extra_fields(EmptyExtraDeviceAuthorizationFields {});
        assert_eq!(Timestamp::UNIX_EPOCH, response.received_at());
        assert_eq!(
            serde_json::json!({
                "device_code": "67890",
                "user_code": "fghij",
                "verification_uri": "https://verify/there",
                "verification_uri_complete": "https://verify/there?fghij",
                "expires_in": 600,
                "interval": 10,
            }),
            serde_json::to_value(&response).unwrap()
        );
    }

    #[test]
    fn test_device_auth_response_serialize() {
        #[derive(Debug, serde::Deserialize, serde::Serialize)]
        struct ExtraFields {
            foo: String,
        }
        impl ExtraDeviceAuthorizationFields for ExtraFields {}

        // The serialized form should match the server's format.
        for expected in [
            serde_json::json!({
                "device_code": "12345",
                "user_code": "abcde",
                "verification_uri": "https://verify/here",
                "verification_uri_complete": "https://verify/here?abcde",
                "expires_in": 300,
                "interval": 10,
                "foo": "bar",
            }),
            serde_json::json!({
                "device_code": "12345",
                "user_code": "abcde",
                "verification_uri": "https://verify/here",
                "expires_in": 300,
                "interval": 5,
                "foo": "bar",
            }),
        ] {
            let response = DeviceAuthorizationResponse::<ExtraFields> {
                parameters: serde_json::from_value(expected.clone()).unwrap(),
                received_at: Timestamp::UNIX_EPOCH,
            };
            assert_eq!(expected, serde_json::to_value(&response).unwrap());
        }
    }

    #[test]
    fn test_device_token_expired_before_polling() {
        let details = new_device_auth_details(1200);
        let client =
            new_client().set_token_uri(TokenUrl::new("https://token/here".to_string()).unwrap());

        for timeout in [None, Some(Duration::from_secs(60))] {
            let result = client
                .exchange_device_access_token(&details)
                .set_time_fn(|| Timestamp::from_second(1201).unwrap())
                .request(
                    &|_| -> Result<HttpResponse, std::io::Error> {
                        unreachable!("an expired device code shouldn't be sent to the server")
                    },
                    mock_sleep_fn,
                    timeout,
                );
            match result {
                Err(RequestTokenError::ServerResponse(err)) => {
                    assert_eq!(&DeviceCodeErrorResponseType::ExpiredToken, err.error())
                }
                other => unreachable!("unexpected result: {other:?}"),
            }
        }
    }

    #[test]
    fn test_device_auth_request_debug() {
        let client = new_client().set_device_authorization_url(
            DeviceAuthorizationUrl::new("https://deviceauth/here".to_string()).unwrap(),
        );
        let request = client
            .exchange_device_code()
            .add_extra_param("foo", "bar")
            .add_scope(Scope::new("read".to_string()));
        assert_eq!(
            "DeviceAuthorizationRequest { \
                auth_type: BasicAuth, \
                client_id: ClientId(\"aaa\"), \
                client_secret: Some(ClientSecret([redacted])), \
                extra_params: [(\"foo\", \"bar\")], \
                scopes: [Scope(\"read\")], \
                device_authorization_url: DeviceAuthorizationUrl(\"https://deviceauth/here\"), \
                .. }",
            format!("{request:?}")
        );
    }

    #[test]
    fn test_device_auth_response_from_json() {
        let received_at = Timestamp::from_second(42).unwrap();
        let from_json = |json: &str| {
            StandardDeviceAuthorizationResponse::from_json(json.as_bytes(), received_at)
        };

        let response = from_json(
            r#"{
                "device_code": "12345",
                "user_code": "abcde",
                "verification_url": "https://verify/here",
                "expires_in": 300
            }
            "#,
        )
        .unwrap();
        assert_eq!("12345", response.device_code().secret());
        assert_eq!("https://verify/here", response.verification_uri().as_str());
        assert_eq!(Duration::from_secs(5), response.interval());

        // Saved responses should have the same expiration once restored.
        let json = serde_json::to_string(&response).unwrap();
        let restored =
            StandardDeviceAuthorizationResponse::from_json(json.as_bytes(), response.received_at())
                .unwrap();
        assert_eq!(json, serde_json::to_string(&restored).unwrap());
        let client =
            new_client().set_token_uri(TokenUrl::new("https://token/here".to_string()).unwrap());
        assert_eq!(
            Timestamp::from_second(342).unwrap(),
            client
                .exchange_device_access_token(&restored)
                .set_time_fn(|| Timestamp::from_second(100).unwrap())
                .compute_timeout(None)
        );

        // Errors should include the path of the invalid field.
        let err = from_json(&json.replace("300", "true")).unwrap_err();
        assert_eq!("expires_in", err.path().to_string());
    }

    #[test]
    fn test_device_auth_response_debug() {
        let details = StandardDeviceAuthorizationResponse {
            parameters: serde_json::from_value(serde_json::json!({
                "device_code": "12345",
                "verification_uri": "https://verify/here",
                "verification_uri_complete": "https://verify/here?abcde",
                "user_code": "abcde",
                "expires_in": 300,
            }))
            .unwrap(),
            received_at: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(
            "DeviceAuthorizationResponse { \
                device_code: DeviceCode([redacted]), \
                user_code: UserCode([redacted]), \
                verification_uri: EndUserVerificationUrl(\"https://verify/here\"), \
                verification_uri_complete: Some(VerificationUriComplete([redacted])), \
                expires_in: 300, \
                interval: 5, \
                extra_fields: EmptyExtraDeviceAuthorizationFields, \
                received_at: 1970-01-01T00:00:00Z }",
            format!("{details:?}")
        );
    }

    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    #[cfg_attr(target_arch = "wasm32", test)]
    async fn test_device_auth_async_response_time() {
        let received_at = Timestamp::from_second(42).unwrap();
        let details: StandardDeviceAuthorizationResponse = new_client()
            .set_device_authorization_url(
                DeviceAuthorizationUrl::new("https://deviceauth/here".to_string()).unwrap(),
            )
            .exchange_device_code()
            .set_time_fn(|| received_at)
            .request_async(&|_| async {
                let body = r#"{
                    "device_code": "12345",
                    "verification_uri": "https://verify/here",
                    "user_code": "abcde",
                    "expires_in": 300
                }"#;
                Ok::<_, std::io::Error>(Response::new(body.as_bytes().to_vec()))
            })
            .await
            .unwrap();
        assert_eq!(received_at, details.received_at);
    }

    // The following tests ensure that the clock doesn't need to live as long as the `Client`. Each
    // helper function receives a request whose lifetime necessarily outlives the function's local
    // variables, so these tests only compile if that lifetime can be shortened to the clock's.

    #[test]
    fn test_device_auth_request_short_lived_clock() {
        fn send(
            request: DeviceAuthorizationRequest<'_, BasicErrorResponse>,
        ) -> StandardDeviceAuthorizationResponse {
            let clock = Mutex::new(IncreasingTime::new());
            request
                .set_time_fn(|| clock.lock().unwrap().next())
                .request(&|_| -> Result<HttpResponse, std::io::Error> {
                    let body = r#"{
                        "device_code": "12345",
                        "verification_uri": "https://verify/here",
                        "user_code": "abcde",
                        "expires_in": 300
                    }"#;
                    Ok(Response::new(body.as_bytes().to_vec()))
                })
                .unwrap()
        }

        let client = new_client().set_device_authorization_url(
            DeviceAuthorizationUrl::new("https://deviceauth/here".to_string()).unwrap(),
        );
        let details = send(client.exchange_device_code());
        assert_eq!(Timestamp::UNIX_EPOCH, details.received_at());
    }

    #[test]
    fn test_device_token_request_short_lived_clock() {
        fn compute_timeout(
            request: DeviceAccessTokenRequest<
                '_,
                BasicTokenResponse,
                EmptyExtraDeviceAuthorizationFields,
            >,
        ) -> Timestamp {
            let clock = Mutex::new(IncreasingTime::new());
            let request_with_clock = request.set_time_fn(|| clock.lock().unwrap().next());
            request_with_clock.compute_timeout(Some(Duration::from_secs(60)))
        }

        let client =
            new_client().set_token_uri(TokenUrl::new("https://token/here".to_string()).unwrap());
        let details = new_device_auth_details(1200);
        assert_eq!(
            Timestamp::from_second(60).unwrap(),
            compute_timeout(client.exchange_device_access_token(&details))
        );
    }

    struct IncreasingTime {
        times: std::ops::RangeFrom<i64>,
    }

    impl IncreasingTime {
        fn new() -> Self {
            Self { times: (0..) }
        }
        fn next(&mut self) -> Timestamp {
            let next_value = self.times.next().unwrap();
            Timestamp::from_second(next_value).unwrap()
        }
    }

    /// Creates a time function that increments by one second each time.
    fn mock_time_fn() -> impl Fn() -> Timestamp + Send + Sync {
        let timer = Mutex::new(IncreasingTime::new());
        move || timer.lock().unwrap().next()
    }

    /// Mock sleep function that doesn't actually sleep.
    fn mock_sleep_fn(_: Duration) {}

    #[test]
    fn test_exchange_device_code_and_token() {
        let details = new_device_auth_details(3600);
        assert_eq!("12345", details.device_code().secret());
        assert_eq!("https://verify/here", details.verification_uri().as_str());
        assert_eq!("abcde", details.user_code().secret().as_str());
        assert_eq!(
            "https://verify/here?abcde",
            details
                .verification_uri_complete()
                .unwrap()
                .secret()
                .as_str()
        );
        assert_eq!(Duration::from_secs(3600), details.expires_in());
        assert_eq!(Duration::from_secs(1), details.interval());

        let token = new_client()
          .exchange_device_access_token(&details)
          .set_time_fn(mock_time_fn())
          .request(
              &mock_http_client(
                  vec![
                      (ACCEPT, "application/json"),
                      (CONTENT_TYPE, "application/x-www-form-urlencoded"),
                      (AUTHORIZATION, "Basic YWFhOmJiYg=="),
                  ],
                  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=12345",
                  None,
                  Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"access_token\": \"12/34\", \
                    \"token_type\": \"bearer\", \
                    \"scope\": \"openid\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
              ),
              mock_sleep_fn,
              None)
          .unwrap();

        assert_eq!("12/34", token.access_token().secret());
        assert_eq!(BasicTokenType::Bearer, *token.token_type());
        assert_eq!(
            Some(&vec![Scope::new("openid".to_string()),]),
            token.scopes()
        );
        assert_eq!(None, token.expires_in());
        assert!(token.refresh_token().is_none());
    }

    #[test]
    fn test_device_token_authorization_timeout() {
        let details = new_device_auth_details(2);
        assert_eq!("12345", details.device_code().secret());
        assert_eq!("https://verify/here", details.verification_uri().as_str());
        assert_eq!("abcde", details.user_code().secret().as_str());
        assert_eq!(
            "https://verify/here?abcde",
            details
                .verification_uri_complete()
                .unwrap()
                .secret()
                .as_str()
        );
        assert_eq!(Duration::from_secs(2), details.expires_in());
        assert_eq!(Duration::from_secs(1), details.interval());

        let token = new_client()
          .exchange_device_access_token(&details)
          .set_time_fn(mock_time_fn())
          .request(
              &mock_http_client(
                  vec![
                      (ACCEPT, "application/json"),
                      (CONTENT_TYPE, "application/x-www-form-urlencoded"),
                      (AUTHORIZATION, "Basic YWFhOmJiYg=="),
                  ],
                  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=12345",
                  None,
                  Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"error\": \"authorization_pending\", \
                    \"error_description\": \"Still waiting for user\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
              ),
              mock_sleep_fn,
              None)
          .err()
          .unwrap();
        match token {
            RequestTokenError::ServerResponse(msg) => assert_eq!(
                msg,
                DeviceCodeErrorResponse::new(
                    DeviceCodeErrorResponseType::ExpiredToken,
                    Some(String::from("This device code has expired.")),
                    None,
                )
            ),
            _ => unreachable!("Error should be an expiry"),
        }
    }

    #[test]
    fn test_device_token_access_denied() {
        let details = new_device_auth_details(2);
        assert_eq!("12345", details.device_code().secret());
        assert_eq!("https://verify/here", details.verification_uri().as_str());
        assert_eq!("abcde", details.user_code().secret().as_str());
        assert_eq!(
            "https://verify/here?abcde",
            details
                .verification_uri_complete()
                .unwrap()
                .secret()
                .as_str()
        );
        assert_eq!(Duration::from_secs(2), details.expires_in());
        assert_eq!(Duration::from_secs(1), details.interval());

        let token = new_client()
          .exchange_device_access_token(&details)
          .set_time_fn(mock_time_fn())
          .request(
              &mock_http_client(
                  vec![
                      (ACCEPT, "application/json"),
                      (CONTENT_TYPE, "application/x-www-form-urlencoded"),
                      (AUTHORIZATION, "Basic YWFhOmJiYg=="),
                  ],
                  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=12345",
                  None,
                  Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"error\": \"access_denied\", \
                    \"error_description\": \"Access Denied\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
              ),
              mock_sleep_fn,
              None)
          .err()
          .unwrap();
        match token {
            RequestTokenError::ServerResponse(msg) => {
                assert_eq!(msg.error(), &DeviceCodeErrorResponseType::AccessDenied)
            }
            _ => unreachable!("Error should be Access Denied"),
        }
    }

    #[test]
    fn test_device_token_expired() {
        let details = new_device_auth_details(2);
        assert_eq!("12345", details.device_code().secret());
        assert_eq!("https://verify/here", details.verification_uri().as_str());
        assert_eq!("abcde", details.user_code().secret().as_str());
        assert_eq!(
            "https://verify/here?abcde",
            details
                .verification_uri_complete()
                .unwrap()
                .secret()
                .as_str()
        );
        assert_eq!(Duration::from_secs(2), details.expires_in());
        assert_eq!(Duration::from_secs(1), details.interval());

        let token = new_client()
          .exchange_device_access_token(&details)
          .set_time_fn(mock_time_fn())
          .request(
              &mock_http_client(
                  vec![
                      (ACCEPT, "application/json"),
                      (CONTENT_TYPE, "application/x-www-form-urlencoded"),
                      (AUTHORIZATION, "Basic YWFhOmJiYg=="),
                  ],
                  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=12345",
                  None,
                  Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(
                        CONTENT_TYPE,
                        HeaderValue::from_str("application/json").unwrap(),
                    )
                    .body("{\
                    \"error\": \"expired_token\", \
                    \"error_description\": \"Token has expired\"\
                    }"
                      .to_string()
                      .into_bytes())
                    .unwrap(),
              ),
              mock_sleep_fn,
              None)
          .err()
          .unwrap();
        match token {
            RequestTokenError::ServerResponse(msg) => {
                assert_eq!(msg.error(), &DeviceCodeErrorResponseType::ExpiredToken)
            }
            _ => unreachable!("Error should be ExpiredToken"),
        }
    }

    #[test]
    fn test_device_auth_response_default_interval() {
        let response: DeviceAuthorizationResponseParameters<EmptyExtraDeviceAuthorizationFields> =
            serde_json::from_str(
                r#"{
                    "device_code": "12345",
                    "verification_uri": "https://verify/here",
                    "user_code": "abcde",
                    "expires_in": 300
                }"#,
            )
            .unwrap();

        assert_eq!(response.interval, default_devicecode_interval());
    }

    #[test]
    fn test_device_auth_response_non_default_interval() {
        let response: DeviceAuthorizationResponseParameters<EmptyExtraDeviceAuthorizationFields> =
            serde_json::from_str(
                r#"{
                    "device_code": "12345",
                    "verification_uri": "https://verify/here",
                    "user_code": "abcde",
                    "expires_in": 300,
                    "interval": 10
                }"#,
            )
            .unwrap();

        assert_eq!(response.interval, 10);
    }

    #[test]
    fn test_device_auth_response_null_interval() {
        let response: DeviceAuthorizationResponseParameters<EmptyExtraDeviceAuthorizationFields> =
            serde_json::from_str(
                r#"{
                    "device_code": "12345",
                    "verification_uri": "https://verify/here",
                    "user_code": "abcde",
                    "expires_in": 300,
                    "interval": null
                }"#,
            )
            .unwrap();

        assert_eq!(response.interval, default_devicecode_interval());
    }
}
