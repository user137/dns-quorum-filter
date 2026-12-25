//! T-305 batch 5b: the server edition's request gate, run on every request
//! its two TCP listeners accept, before anything else (the event stream
//! included).
//!
//! - The `DoH` listener ([`ServerChannel::Dns`]) answers `/dns-query` and
//!   `/health` only: whatever later listens beyond loopback (batch 6) never
//!   carries `/admin/*` with it.
//! - The admin listener ([`ServerChannel::Admin`], `127.0.0.1:[admin] port`)
//!   serves the admin routes minus the desktop-only ones, plus sign-in. In
//!   this order: the route ([`classify`], closed by default) → a loopback
//!   `Host` ([`local_authority`]; `ssh -L` keeps it, any port) → for a write,
//!   an `Origin` that is absent or this very origin → a live session from
//!   `Authorization: Bearer` (only a write extends it). A refused `Origin` so
//!   never extends a session.
//!
//! Sessions, the password and the wait after failed sign-ins live in
//! [`AdminAuth`]; the same instance backs the local admin socket, so a
//! password or setup link set there applies here at once.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::uri::Authority;
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::admin_auth::{
    AdminAuth, LoginOutcome, PasswordProblem, SessionKey, SetOutcome, SignInUnavailable,
    SESSION_IDLE, SESSION_MAX,
};
use crate::dispatch::{
    self, content_type_is_json, json_response, status_response, AppState, ADMIN_INSTALL_CERT_PATH,
    ADMIN_REQUEST_REMOVE_ALL_PATH, ADMIN_SHUTDOWN_PATH, ADMIN_UI_PATH, DNS_QUERY_PATH, HEALTH_PATH,
    I18N_ROUTES, MAX_ADMIN_BODY_SIZE, ROUTES,
};
use crate::events::{serve_streaming_guarded, EventBody, StreamGuard};
use crate::log_throttle::WarnThrottle;
use crate::upstream::DohClient;

/// Sign in with the password; answers a session token.
pub(crate) const ADMIN_LOGIN_PATH: &str = "/admin/login";
/// Set the password with a setup link's token; answers a session token.
pub(crate) const ADMIN_SETUP_PATH: &str = "/admin/setup";
/// End this session.
pub(crate) const ADMIN_LOGOUT_PATH: &str = "/admin/logout";
/// Change the password (the current one is required); answers a new token.
pub(crate) const ADMIN_PASSWORD_PATH: &str = "/admin/password";
/// "Stay signed in": a write, so it extends the session.
pub(crate) const ADMIN_SESSION_EXTEND_PATH: &str = "/admin/session/extend";

const AUTH_PATHS: [&str; 5] = [
    ADMIN_LOGIN_PATH,
    ADMIN_SETUP_PATH,
    ADMIN_LOGOUT_PATH,
    ADMIN_PASSWORD_PATH,
    ADMIN_SESSION_EXTEND_PATH,
];

/// `Host` names accepted on the admin listener, compared case-insensitively.
const LOCAL_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Which server listener a request came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServerChannel {
    /// The `DoH` port.
    Dns,
    /// The signed-in admin port.
    Admin,
}

/// What a path needs on a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// Answered 404, before any other check.
    NotServed,
    /// No session needed (static UI files, signing in).
    Public,
    /// A live session needed.
    Session,
}

/// Desktop-only routes: the trust store, the tray's "remove everything" and
/// stopping the service are the desktop app's, not a supervised service's.
pub(crate) fn desktop_only(path: &str) -> bool {
    matches!(
        path,
        ADMIN_INSTALL_CERT_PATH | ADMIN_REQUEST_REMOVE_ALL_PATH | ADMIN_SHUTDOWN_PATH
    )
}

fn is_ui_asset(path: &str) -> bool {
    path.starts_with(ADMIN_UI_PATH)
        && ROUTES
            .iter()
            .chain(I18N_ROUTES.iter())
            .any(|(route, _)| *route == path)
}

/// What `path` needs on `channel`. Anything not named is a session route on
/// the admin port (so an unknown path tells a signed-out client nothing) and
/// not served on the `DoH` port.
pub(crate) fn classify(channel: ServerChannel, path: &str) -> Access {
    match channel {
        ServerChannel::Dns => {
            if path == DNS_QUERY_PATH || path == HEALTH_PATH {
                Access::Public
            } else {
                Access::NotServed
            }
        }
        ServerChannel::Admin => {
            if desktop_only(path)
                || path == DNS_QUERY_PATH
                || path == HEALTH_PATH
                || path.starts_with("/admin/local/")
            {
                Access::NotServed
            } else if is_ui_asset(path) || path == ADMIN_LOGIN_PATH || path == ADMIN_SETUP_PATH {
                Access::Public
            } else {
                Access::Session
            }
        }
    }
}

/// The request's authority if it names this machine's loopback: the URI's
/// (HTTP/2 `:authority`) and the `Host` header's, which must agree when both
/// are sent; one `Host` header at most; no user info.
pub(crate) fn local_authority<B>(req: &Request<B>) -> Option<Authority> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let from_header = match hosts.next() {
        Some(value) => Some(value.to_str().ok()?.parse::<Authority>().ok()?),
        None => None,
    };
    if hosts.next().is_some() {
        return None;
    }
    let authority = match (req.uri().authority(), from_header) {
        (Some(uri), Some(host)) => {
            if !uri.as_str().eq_ignore_ascii_case(host.as_str()) {
                return None;
            }
            host
        }
        (Some(uri), None) => uri.clone(),
        (None, Some(host)) => host,
        (None, None) => return None,
    };
    let local = !authority.as_str().contains('@')
        && LOCAL_HOSTS
            .iter()
            .any(|name| authority.host().eq_ignore_ascii_case(name));
    local.then_some(authority)
}

/// No `Origin`, or exactly `https://` + the request's own authority. `null`
/// and a second header are refused.
pub(crate) fn origin_allowed<B>(req: &Request<B>, authority: &Authority) -> bool {
    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        return false;
    }
    let Ok(text) = origin.to_str() else {
        return false;
    };
    match (text.get(..8), text.get(8..)) {
        (Some(scheme), Some(rest)) => {
            scheme.eq_ignore_ascii_case("https://") && rest.eq_ignore_ascii_case(authority.as_str())
        }
        _ => false,
    }
}

/// The bearer token of the one `Authorization` header, if any.
fn bearer<B>(req: &Request<B>) -> Option<&str> {
    let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

fn is_read(method: &Method) -> bool {
    method == Method::GET || method == Method::HEAD
}

/// Why the browser must sign in (the `401` body).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum SignInReason {
    /// No session, or it ended.
    LoginRequired,
    /// No password yet: `dnsqb-service admin setup-link` makes a link.
    NoPassword,
    /// `admin-auth` is not a hash this version accepts.
    PasswordFileInvalid,
    /// The password was wrong.
    WrongPassword,
    /// The setup link was wrong, used or expired.
    SetupLinkInvalid,
}

impl From<SignInUnavailable> for SignInReason {
    fn from(reason: SignInUnavailable) -> Self {
        match reason {
            SignInUnavailable::NoPassword => Self::NoPassword,
            SignInUnavailable::PasswordFileInvalid => Self::PasswordFileInvalid,
        }
    }
}

/// The `401` / `403` body of a refused sign-in.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct SignInRequired {
    pub(crate) reason: SignInReason,
    /// For the login form's `dnsqb@<hostname>` user name (password managers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hostname: Option<String>,
}

/// A new session.
#[derive(Serialize)]
struct SessionResponse<'a> {
    token: &'a str,
    idle_timeout_secs: u64,
    max_lifetime_secs: u64,
}

#[derive(Serialize)]
struct PasswordRejected {
    problem: PasswordProblem,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupRequest {
    token: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current: String,
    new: String,
}

/// The admin listener's shared state.
#[derive(Debug)]
pub(crate) struct AdminGate {
    auth: Arc<AdminAuth>,
    hostname: Option<String>,
    refusals: parking_lot::Mutex<WarnThrottle>,
}

impl AdminGate {
    pub(crate) fn new(auth: Arc<AdminAuth>) -> Self {
        Self {
            auth,
            hostname: system_hostname(),
            refusals: parking_lot::Mutex::new(WarnThrottle::default()),
        }
    }

    fn refuse(&self, status: StatusCode, why: &str) -> Response<Full<Bytes>> {
        if let Some(suppressed) = self.refusals.lock().admit(Instant::now()) {
            tracing::info!(
                "admin listener refused a request: {why} ({suppressed} more refusals suppressed)"
            );
        }
        status_response(status)
    }

    fn sign_in_required(&self, status: StatusCode, reason: SignInReason) -> Response<Full<Bytes>> {
        let mut response = json_response(&SignInRequired {
            reason,
            hostname: self.hostname.clone(),
        });
        *response.status_mut() = status;
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }

    fn login_required(&self) -> Response<Full<Bytes>> {
        let reason = self
            .auth
            .unavailable()
            .map_or(SignInReason::LoginRequired, SignInReason::from);
        self.sign_in_required(StatusCode::UNAUTHORIZED, reason)
    }
}

/// The machine's name for the login form, if it can be read without a new
/// dependency.
fn system_hostname() -> Option<String> {
    #[cfg(target_os = "linux")]
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(not(any(target_os = "linux", windows)))]
    let name: Option<String> = None;
    let name = name?.trim().to_ascii_lowercase();
    let plausible = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');
    plausible.then_some(name)
}

/// The `DoH` listener of the server edition.
///
/// # Errors
///
/// Never, as [`dispatch::serve`].
pub(crate) async fn serve_dns<C, B>(
    req: Request<B>,
    state: Arc<AppState<C>>,
) -> Result<Response<EventBody>, Infallible>
where
    C: DohClient + Sync + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if classify(ServerChannel::Dns, req.uri().path()) == Access::NotServed {
        return Ok(status_response(StatusCode::NOT_FOUND).map(BodyExt::boxed));
    }
    let response = dispatch::serve(req, state).await?;
    Ok(response.map(BodyExt::boxed))
}

/// The admin listener of the server edition (see the module docs for the
/// order of the checks).
///
/// # Errors
///
/// Never, as [`dispatch::serve`].
pub(crate) async fn serve_admin<C, B>(
    req: Request<B>,
    state: Arc<AppState<C>>,
    gate: Arc<AdminGate>,
) -> Result<Response<EventBody>, Infallible>
where
    C: DohClient + Sync + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let (mut response, session) = gated(req, state, &gate).await?;
    // Every answer here is the server's private state (the query log, the
    // settings): none may stay in the admin's browser cache.
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    if !is_read(&method) {
        // A known route's path only: an unknown one is caller-chosen text.
        let shown = if ROUTES
            .iter()
            .chain(I18N_ROUTES.iter())
            .any(|(route, _)| *route == path)
            || AUTH_PATHS.contains(&path.as_str())
        {
            path.as_str()
        } else {
            "<other>"
        };
        let who = session.map_or_else(
            || String::from("-"),
            |key| format!("session:{}", key.tag().as_str()),
        );
        // A known write method only: an extension method is caller-chosen text.
        let method = if [Method::POST, Method::PUT, Method::DELETE, Method::PATCH].contains(&method)
        {
            method.as_str()
        } else {
            "<other>"
        };
        let status = response.status();
        let refused = matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
        );
        // Refusals, and anything else a caller without a session can provoke
        // (404, 405, 400), share one throttle: a local account must not be
        // able to flood the journal. A sign-in that worked is not throttled.
        if !refused && (session.is_some() || status.is_success()) {
            tracing::info!("admin {method} {shown} -> {} ({who})", status.as_u16());
        } else if let Some(suppressed) = gate.refusals.lock().admit(Instant::now()) {
            tracing::info!(
                "admin {method} {shown} -> {} ({who}; {suppressed} more refusals suppressed)",
                status.as_u16()
            );
        }
    }
    Ok(response)
}

async fn gated<C, B>(
    req: Request<B>,
    state: Arc<AppState<C>>,
    gate: &Arc<AdminGate>,
) -> Result<(Response<EventBody>, Option<SessionKey>), Infallible>
where
    C: DohClient + Sync + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let boxed = |response: Response<Full<Bytes>>| Ok((response.map(BodyExt::boxed), None));
    let path = req.uri().path().to_owned();
    let access = classify(ServerChannel::Admin, &path);
    if access == Access::NotServed {
        return boxed(status_response(StatusCode::NOT_FOUND));
    }
    let Some(authority) = local_authority(&req) else {
        return boxed(gate.refuse(StatusCode::FORBIDDEN, "Host is not this machine's loopback"));
    };
    let write = !is_read(req.method());
    if write && !origin_allowed(&req, &authority) {
        return boxed(gate.refuse(StatusCode::FORBIDDEN, "Origin is another site"));
    }
    let session = match access {
        Access::Public | Access::NotServed => None,
        Access::Session => {
            let key = bearer(&req).and_then(|token| gate.auth.session(token, write));
            let Some(key) = key else {
                return boxed(gate.login_required());
            };
            Some(key)
        }
    };
    let response = match (path.as_str(), session) {
        (ADMIN_LOGIN_PATH, _) => only_post(req, |req| login(req, gate)).await,
        (ADMIN_SETUP_PATH, _) => only_post(req, |req| setup(req, gate)).await,
        (ADMIN_PASSWORD_PATH, Some(_)) => only_post(req, |req| change(req, gate)).await,
        (ADMIN_LOGOUT_PATH, Some(key)) => {
            only_post(req, |_| async move {
                gate.auth.logout(key);
                status_response(StatusCode::NO_CONTENT)
            })
            .await
        }
        (ADMIN_SESSION_EXTEND_PATH, Some(_)) => {
            only_post(req, |_| async { session_extended() }).await
        }
        _ => {
            let guard = session.map(|key| {
                let auth = Arc::clone(&gate.auth);
                Box::new(move || auth.alive(key)) as StreamGuard
            });
            return Ok((serve_streaming_guarded(req, state, guard).await?, session));
        }
    };
    Ok((response.map(BodyExt::boxed), session))
}

async fn only_post<B, F, Fut>(req: Request<B>, handler: F) -> Response<Full<Bytes>>
where
    F: FnOnce(Request<B>) -> Fut,
    Fut: std::future::Future<Output = Response<Full<Bytes>>>,
{
    if req.method() == Method::POST {
        handler(req).await
    } else {
        status_response(StatusCode::METHOD_NOT_ALLOWED)
    }
}

/// A JSON write body. The copy parsed here is wiped on drop; hyper's own
/// buffers and serde's are not, so a password still passes through memory
/// this code does not clear.
async fn json_body<B, T>(req: Request<B>) -> Result<T, StatusCode>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: for<'de> Deserialize<'de>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(collected) = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE)
        .collect()
        .await
    else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let bytes = Zeroizing::new(collected.to_bytes().to_vec());
    serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)
}

fn new_session(token: &str) -> Response<Full<Bytes>> {
    let mut response = json_response(&SessionResponse {
        token,
        idle_timeout_secs: SESSION_IDLE.as_secs(),
        max_lifetime_secs: SESSION_MAX.as_secs(),
    });
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn session_extended() -> Response<Full<Bytes>> {
    #[derive(Serialize)]
    struct Extended {
        idle_timeout_secs: u64,
    }
    json_response(&Extended {
        idle_timeout_secs: SESSION_IDLE.as_secs(),
    })
}

fn wait_response(wait: std::time::Duration) -> Response<Full<Bytes>> {
    let mut response = status_response(StatusCode::TOO_MANY_REQUESTS);
    let secs = wait.as_secs().max(1);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    response
}

fn password_rejected(problem: PasswordProblem) -> Response<Full<Bytes>> {
    let mut response = json_response(&PasswordRejected { problem });
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

fn failed(what: &str, err: &dyn std::fmt::Display) -> Response<Full<Bytes>> {
    tracing::error!("{what}: {err}");
    status_response(StatusCode::INTERNAL_SERVER_ERROR)
}

async fn login<B>(req: Request<B>, gate: &AdminGate) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let LoginRequest { password } = match json_body(req).await {
        Ok(body) => body,
        Err(status) => return status_response(status),
    };
    match gate.auth.login(Zeroizing::new(password)).await {
        LoginOutcome::SignedIn(token) => new_session(&token),
        LoginOutcome::WrongPassword => {
            gate.sign_in_required(StatusCode::UNAUTHORIZED, SignInReason::WrongPassword)
        }
        LoginOutcome::Wait(wait) => wait_response(wait),
        LoginOutcome::Unavailable(reason) => {
            gate.sign_in_required(StatusCode::UNAUTHORIZED, reason.into())
        }
        LoginOutcome::Failed(err) => failed("browser sign-in failed", &err),
    }
}

async fn setup<B>(req: Request<B>, gate: &AdminGate) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let SetupRequest { token, password } = match json_body(req).await {
        Ok(body) => body,
        Err(status) => return status_response(status),
    };
    let token = Zeroizing::new(token);
    match gate
        .auth
        .set_with_setup_token(&token, Zeroizing::new(password))
        .await
    {
        SetOutcome::Saved(Some(session)) => {
            tracing::info!("the browser password was set with a setup link");
            new_session(&session)
        }
        SetOutcome::Rejected(problem) => password_rejected(problem),
        SetOutcome::NotAuthorized => {
            gate.sign_in_required(StatusCode::UNAUTHORIZED, SignInReason::SetupLinkInvalid)
        }
        SetOutcome::Wait(wait) => wait_response(wait),
        SetOutcome::Failed(err) => failed("cannot set the browser password", &err),
        // A setup link always signs in, and never checks `--if-unset`.
        SetOutcome::Saved(None) | SetOutcome::AlreadySet => {
            status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

async fn change<B>(req: Request<B>, gate: &AdminGate) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let PasswordChange { current, new } = match json_body(req).await {
        Ok(body) => body,
        Err(status) => return status_response(status),
    };
    match gate
        .auth
        .change(Zeroizing::new(current), Zeroizing::new(new))
        .await
    {
        SetOutcome::Saved(Some(session)) => {
            tracing::info!("the browser password was changed; other sessions were signed out");
            new_session(&session)
        }
        SetOutcome::Rejected(problem) => password_rejected(problem),
        // 403, not 401: this session is fine, the current password was not.
        SetOutcome::NotAuthorized => {
            gate.sign_in_required(StatusCode::FORBIDDEN, SignInReason::WrongPassword)
        }
        SetOutcome::Wait(wait) => wait_response(wait),
        SetOutcome::Failed(err) => failed("cannot change the browser password", &err),
        SetOutcome::Saved(None) | SetOutcome::AlreadySet => {
            status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        classify, serve_admin, serve_dns, Access, AdminGate, ServerChannel, SignInReason,
        SignInRequired, ADMIN_LOGIN_PATH, ADMIN_LOGOUT_PATH, ADMIN_PASSWORD_PATH,
        ADMIN_SESSION_EXTEND_PATH, ADMIN_SETUP_PATH, AUTH_PATHS,
    };
    use crate::admin_auth::AdminAuth;
    use crate::dispatch::tests::{no_op_client, state_with};
    use crate::dispatch::{ADMIN_EVENTS_PATH, I18N_ROUTES, ROUTES};
    use bytes::Bytes;
    use http::{header, Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use std::sync::Arc;
    use zeroize::Zeroizing;

    const HOST: &str = "127.0.0.1:8444";
    const PASSWORD: &str = "violet kettle under the stairs";

    /// Not served on the admin port: the `DoH` routes, the desktop-only
    /// routes and the local socket's own. Hand-written, so a new route lands
    /// as a session route unless it is listed here on purpose.
    const NOT_SERVED_ON_ADMIN: [&str; 7] = [
        "/dns-query",
        "/health",
        "/admin/install-cert",
        "/admin/request-remove-all",
        "/admin/shutdown",
        "/admin/local/password",
        "/admin/local/setup-link",
    ];

    fn gate() -> (tempfile::TempDir, Arc<AdminGate>) {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let auth = Arc::new(AdminAuth::load(dir.path()));
        (dir, Arc::new(AdminGate::new(auth)))
    }

    fn request(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request<Full<Bytes>> {
        let post = method == Method::POST;
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let body = if post {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Full::new(Bytes::from_static(b"{}"))
        } else {
            Full::new(Bytes::new())
        };
        match builder.body(body) {
            Ok(req) => req,
            Err(err) => panic!("request: {err}"),
        }
    }

    fn json_post(
        uri: &str,
        body: &serde_json::Value,
        extra: &[(&str, &str)],
    ) -> Request<Full<Bytes>> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        match builder.body(Full::new(Bytes::from(body.to_string()))) {
            Ok(req) => req,
            Err(err) => panic!("request: {err}"),
        }
    }

    async fn status_of(req: Request<Full<Bytes>>, gate: &Arc<AdminGate>) -> StatusCode {
        let state = state_with(no_op_client());
        match serve_admin(req, state, Arc::clone(gate)).await {
            Ok(response) => response.status(),
            Err(never) => match never {},
        }
    }

    async fn body_json(response: http::Response<crate::events::EventBody>) -> serde_json::Value {
        let collected = match response.into_body().collect().await {
            Ok(collected) => collected,
            Err(never) => match never {},
        };
        serde_json::from_slice(&collected.to_bytes()).unwrap_or_default()
    }

    fn all_paths() -> Vec<&'static str> {
        ROUTES
            .iter()
            .chain(I18N_ROUTES.iter())
            .map(|(path, _)| *path)
            .chain(AUTH_PATHS)
            .chain([
                ADMIN_EVENTS_PATH,
                "/admin/local/password",
                "/admin/local/setup-link",
            ])
            .collect()
    }

    #[test]
    fn every_route_has_a_deliberate_access_on_each_server_port() {
        for path in all_paths() {
            let expected = if NOT_SERVED_ON_ADMIN.contains(&path) {
                Access::NotServed
            } else if path.starts_with("/admin/ui")
                || path == ADMIN_LOGIN_PATH
                || path == ADMIN_SETUP_PATH
            {
                Access::Public
            } else {
                Access::Session
            };
            assert_eq!(classify(ServerChannel::Admin, path), expected, "{path}");
            let dns = if path == "/dns-query" || path == "/health" {
                Access::Public
            } else {
                Access::NotServed
            };
            assert_eq!(classify(ServerChannel::Dns, path), dns, "{path}");
        }
        assert_eq!(
            classify(ServerChannel::Admin, "/admin/nope"),
            Access::Session
        );
        assert_eq!(
            classify(ServerChannel::Admin, "/admin/uiX"),
            Access::Session
        );
        assert_eq!(
            classify(ServerChannel::Dns, "/admin/status"),
            Access::NotServed
        );
    }

    #[tokio::test]
    async fn every_session_route_answers_401_without_a_session() {
        let (_dir, gate) = gate();
        for path in all_paths() {
            if classify(ServerChannel::Admin, path) != Access::Session {
                continue;
            }
            for method in [Method::GET, Method::POST] {
                let req = request(method.clone(), path, &[("host", HOST)]);
                assert_eq!(
                    status_of(req, &gate).await,
                    StatusCode::UNAUTHORIZED,
                    "{method} {path}"
                );
                let forged = request(
                    method.clone(),
                    path,
                    &[("host", HOST), ("authorization", "Bearer not-a-session")],
                );
                assert_eq!(
                    status_of(forged, &gate).await,
                    StatusCode::UNAUTHORIZED,
                    "{method} {path}"
                );
            }
        }
        let state = state_with(no_op_client());
        let req = request(Method::GET, "/admin/status", &[("host", HOST)]);
        let response = match serve_admin(req, state, Arc::clone(&gate)).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
        let body: SignInRequired =
            serde_json::from_value(body_json(response).await).unwrap_or(SignInRequired {
                reason: SignInReason::LoginRequired,
                hostname: None,
            });
        assert_eq!(body.reason, SignInReason::NoPassword);
    }

    #[tokio::test]
    async fn a_host_that_is_not_this_machines_loopback_is_refused() {
        let (_dir, gate) = gate();
        for host in [
            "evil.example",
            "evil.example:8444",
            "a@127.0.0.1:8444",
            "127.0.0.2:8444",
        ] {
            let req = request(Method::GET, "/admin/ui", &[("host", host)]);
            assert_eq!(status_of(req, &gate).await, StatusCode::FORBIDDEN, "{host}");
        }
        // HTTP/2: the authority is in the URI.
        let h2 = request(Method::GET, "https://evil.example/admin/ui", &[]);
        assert_eq!(status_of(h2, &gate).await, StatusCode::FORBIDDEN);
        let disagree = request(
            Method::GET,
            "https://localhost:8444/admin/ui",
            &[("host", "evil.example")],
        );
        assert_eq!(status_of(disagree, &gate).await, StatusCode::FORBIDDEN);
        let none = request(Method::GET, "/admin/ui", &[]);
        assert_eq!(status_of(none, &gate).await, StatusCode::FORBIDDEN);
        let two = request(Method::GET, "/admin/ui", &[("host", HOST), ("host", HOST)]);
        assert_eq!(status_of(two, &gate).await, StatusCode::FORBIDDEN);
        for host in [HOST, "localhost:1234", "LOCALHOST", "[::1]:8444"] {
            let req = request(Method::GET, "/admin/ui", &[("host", host)]);
            assert_eq!(status_of(req, &gate).await, StatusCode::OK, "{host}");
        }
        let h2 = request(Method::GET, "https://[::1]:8444/admin/ui", &[]);
        assert_eq!(status_of(h2, &gate).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_write_from_another_origin_is_refused_before_the_session() {
        let (_dir, gate) = gate();
        for origin in [
            "https://evil.example",
            "null",
            "http://127.0.0.1:8444",
            "https://127.0.0.1:9999",
        ] {
            let req = request(
                Method::POST,
                ADMIN_LOGIN_PATH,
                &[("host", HOST), ("origin", origin)],
            );
            assert_eq!(
                status_of(req, &gate).await,
                StatusCode::FORBIDDEN,
                "{origin}"
            );
        }
        let two = request(
            Method::POST,
            ADMIN_LOGIN_PATH,
            &[
                ("host", HOST),
                ("origin", "https://127.0.0.1:8444"),
                ("origin", "https://127.0.0.1:8444"),
            ],
        );
        assert_eq!(status_of(two, &gate).await, StatusCode::FORBIDDEN);
        // Same origin, or none: on to the next check (no password yet).
        for headers in [
            vec![("host", HOST), ("origin", "https://127.0.0.1:8444")],
            vec![("host", HOST)],
        ] {
            let req = json_post(
                ADMIN_LOGIN_PATH,
                &serde_json::json!({ "password": "x" }),
                &headers[1..],
            );
            assert_eq!(status_of(req, &gate).await, StatusCode::UNAUTHORIZED);
        }
        // A read needs no `Origin` check.
        let read = request(
            Method::GET,
            "/admin/ui",
            &[("host", HOST), ("origin", "https://evil.example")],
        );
        assert_eq!(status_of(read, &gate).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_dns_port_serves_no_admin_route_and_the_admin_port_no_dns() {
        let (_dir, gate) = gate();
        for path in [
            "/admin/status",
            "/admin/ui",
            ADMIN_LOGIN_PATH,
            ADMIN_EVENTS_PATH,
            "/admin/local/password",
        ] {
            let state = state_with(no_op_client());
            let req = request(Method::GET, path, &[("host", HOST)]);
            let status = match serve_dns(req, state).await {
                Ok(response) => response.status(),
                Err(never) => match never {},
            };
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
        for path in NOT_SERVED_ON_ADMIN {
            let req = request(Method::GET, path, &[("host", HOST)]);
            assert_eq!(status_of(req, &gate).await, StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn the_desktop_listener_has_no_sign_in_routes() {
        for path in AUTH_PATHS {
            let state = state_with(no_op_client());
            let req = request(Method::POST, path, &[("host", HOST)]);
            let status = match crate::dispatch::serve(req, state).await {
                Ok(response) => response.status(),
                Err(never) => match never {},
            };
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
    }

    async fn signed_in(gate: &Arc<AdminGate>) -> String {
        let state = state_with(no_op_client());
        let req = json_post(
            ADMIN_LOGIN_PATH,
            &serde_json::json!({ "password": PASSWORD }),
            &[],
        );
        let response = match serve_admin(req, state, Arc::clone(gate)).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        body["token"].as_str().unwrap_or_default().to_owned()
    }

    #[tokio::test]
    async fn sign_in_opens_the_admin_routes_and_sign_out_closes_them() {
        let (_dir, gate) = gate();
        assert!(matches!(
            gate.auth
                .set_local(Zeroizing::new(PASSWORD.to_owned()), false)
                .await,
            crate::admin_auth::SetOutcome::Saved(None)
        ));
        let wrong = json_post(
            ADMIN_LOGIN_PATH,
            &serde_json::json!({ "password": "wrong" }),
            &[],
        );
        assert_eq!(status_of(wrong, &gate).await, StatusCode::UNAUTHORIZED);
        let token = signed_in(&gate).await;
        assert_eq!(token.len(), 43);
        let bearer = format!("Bearer {token}");
        let status = request(
            Method::GET,
            "/admin/status",
            &[("host", HOST), ("authorization", &bearer)],
        );
        assert_eq!(status_of(status, &gate).await, StatusCode::OK);
        for path in ["/admin/install-cert", "/admin/shutdown"] {
            let req = request(
                Method::POST,
                path,
                &[("host", HOST), ("authorization", &bearer)],
            );
            assert_eq!(status_of(req, &gate).await, StatusCode::NOT_FOUND, "{path}");
        }
        let extend = request(
            Method::POST,
            ADMIN_SESSION_EXTEND_PATH,
            &[("host", HOST), ("authorization", &bearer)],
        );
        assert_eq!(status_of(extend, &gate).await, StatusCode::OK);
        let read_only = request(
            Method::GET,
            ADMIN_LOGOUT_PATH,
            &[("host", HOST), ("authorization", &bearer)],
        );
        assert_eq!(
            status_of(read_only, &gate).await,
            StatusCode::METHOD_NOT_ALLOWED
        );

        let wrong_current = json_post(
            ADMIN_PASSWORD_PATH,
            &serde_json::json!({ "current": "wrong", "new": "another long enough passphrase" }),
            &[("authorization", &bearer)],
        );
        assert_eq!(status_of(wrong_current, &gate).await, StatusCode::FORBIDDEN);

        let logout = request(
            Method::POST,
            ADMIN_LOGOUT_PATH,
            &[("host", HOST), ("authorization", &bearer)],
        );
        assert_eq!(status_of(logout, &gate).await, StatusCode::NO_CONTENT);
        let after = request(
            Method::GET,
            "/admin/status",
            &[("host", HOST), ("authorization", &bearer)],
        );
        assert_eq!(status_of(after, &gate).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_setup_link_sets_the_password_once_and_signs_in() {
        let (_dir, gate) = gate();
        let Ok(token) = gate.auth.issue_setup_token() else {
            panic!("setup token");
        };
        let short = json_post(
            ADMIN_SETUP_PATH,
            &serde_json::json!({ "token": token.as_str(), "password": "short" }),
            &[],
        );
        assert_eq!(status_of(short, &gate).await, StatusCode::BAD_REQUEST);
        let forged = json_post(
            ADMIN_SETUP_PATH,
            &serde_json::json!({ "token": "forged", "password": PASSWORD }),
            &[],
        );
        assert_eq!(status_of(forged, &gate).await, StatusCode::UNAUTHORIZED);
        let set = json_post(
            ADMIN_SETUP_PATH,
            &serde_json::json!({ "token": token.as_str(), "password": PASSWORD }),
            &[],
        );
        assert_eq!(status_of(set, &gate).await, StatusCode::OK);
        let again = json_post(
            ADMIN_SETUP_PATH,
            &serde_json::json!({ "token": token.as_str(), "password": PASSWORD }),
            &[],
        );
        assert_eq!(status_of(again, &gate).await, StatusCode::UNAUTHORIZED);
        assert!(!signed_in(&gate).await.is_empty());
    }

    #[tokio::test]
    async fn the_wait_after_failures_spares_the_setup_link() {
        let (_dir, gate) = gate();
        assert!(matches!(
            gate.auth
                .set_local(Zeroizing::new(PASSWORD.to_owned()), false)
                .await,
            crate::admin_auth::SetOutcome::Saved(None)
        ));
        for _ in 0..crate::admin_auth::FREE_FAILURES {
            let wrong = json_post(
                ADMIN_LOGIN_PATH,
                &serde_json::json!({ "password": "wrong" }),
                &[],
            );
            assert_eq!(status_of(wrong, &gate).await, StatusCode::UNAUTHORIZED);
        }
        let state = state_with(no_op_client());
        let right = json_post(
            ADMIN_LOGIN_PATH,
            &serde_json::json!({ "password": PASSWORD }),
            &[],
        );
        let response = match serve_admin(right, state, Arc::clone(&gate)).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        assert!(retry.is_some_and(|secs| secs >= 1), "{retry:?}");
        let Ok(token) = gate.auth.issue_setup_token() else {
            panic!("setup token");
        };
        let set = json_post(
            ADMIN_SETUP_PATH,
            &serde_json::json!({ "token": token.as_str(), "password": "another long enough passphrase" }),
            &[],
        );
        assert_eq!(status_of(set, &gate).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_password_change_keeps_only_the_new_session() {
        let (_dir, gate) = gate();
        assert!(matches!(
            gate.auth
                .set_local(Zeroizing::new(PASSWORD.to_owned()), false)
                .await,
            crate::admin_auth::SetOutcome::Saved(None)
        ));
        let mine = format!("Bearer {}", signed_in(&gate).await);
        let other = format!("Bearer {}", signed_in(&gate).await);
        let state = state_with(no_op_client());
        let change = json_post(
            ADMIN_PASSWORD_PATH,
            &serde_json::json!({ "current": PASSWORD, "new": "another long enough passphrase" }),
            &[("authorization", &mine)],
        );
        let response = match serve_admin(change, state, Arc::clone(&gate)).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let fresh = format!(
            "Bearer {}",
            body_json(response).await["token"]
                .as_str()
                .unwrap_or_default()
        );
        for (bearer, expected) in [
            (&fresh, StatusCode::OK),
            (&mine, StatusCode::UNAUTHORIZED),
            (&other, StatusCode::UNAUTHORIZED),
        ] {
            let req = request(
                Method::GET,
                "/admin/status",
                &[("host", HOST), ("authorization", bearer)],
            );
            assert_eq!(status_of(req, &gate).await, expected);
        }
    }

    #[tokio::test]
    async fn a_sign_in_body_that_is_too_big_or_not_the_shape_is_refused() {
        let (_dir, gate) = gate();
        let big = "x".repeat(crate::dispatch::MAX_ADMIN_BODY_SIZE + 1);
        let bodies = [
            serde_json::json!({ "password": big }),
            serde_json::json!({ "password": "x", "extra": 1 }),
            serde_json::json!({ "pass": "x" }),
            serde_json::json!("x"),
        ];
        for path in [ADMIN_LOGIN_PATH, ADMIN_SETUP_PATH] {
            for body in &bodies {
                let req = json_post(path, body, &[]);
                assert_eq!(
                    status_of(req, &gate).await,
                    StatusCode::BAD_REQUEST,
                    "{path} {body}"
                );
            }
            let mut text = request(Method::POST, path, &[("host", HOST)]);
            text.headers_mut().insert(
                header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain"),
            );
            assert_eq!(
                status_of(text, &gate).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn an_event_stream_ends_when_its_session_ends() {
        let (_dir, gate) = gate();
        assert!(matches!(
            gate.auth
                .set_local(Zeroizing::new(PASSWORD.to_owned()), false)
                .await,
            crate::admin_auth::SetOutcome::Saved(None)
        ));
        let token = signed_in(&gate).await;
        let bearer = format!("Bearer {token}");
        let state = state_with(no_op_client());
        let req = request(
            Method::GET,
            ADMIN_EVENTS_PATH,
            &[("host", HOST), ("authorization", &bearer)],
        );
        let response = match serve_admin(req, Arc::clone(&state), Arc::clone(&gate)).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        tokio::time::pause();
        // Alive: the first ping arrives.
        assert!(body.frame().await.is_some());
        let logout = request(
            Method::POST,
            ADMIN_LOGOUT_PATH,
            &[("host", HOST), ("authorization", &bearer)],
        );
        assert_eq!(status_of(logout, &gate).await, StatusCode::NO_CONTENT);
        // Signed out: the next frame (the next ping at the latest) ends it.
        assert!(body.frame().await.is_none());
    }
    // Any status a caller without a session can provoke shares the refusal
    // throttle, so it cannot flood the journal.
    #[tokio::test]
    async fn sessionless_404_405_and_400_lines_go_through_the_throttle() {
        for (method, uri) in [
            (Method::POST, "/admin/shutdown"),
            (Method::POST, "/admin/ui"),
            (Method::POST, ADMIN_LOGIN_PATH),
        ] {
            let (_dir, gate) = gate();
            let status = status_of(request(method, uri, &[("host", HOST)]), &gate).await;
            assert!(status.is_client_error(), "{uri}: {status}");
            assert_eq!(
                gate.refusals.lock().admit(std::time::Instant::now()),
                None,
                "{uri} must have used the throttle"
            );
        }
    }

    #[tokio::test]
    async fn every_admin_answer_is_no_store() {
        let (_dir, gate) = gate();
        assert!(matches!(
            gate.auth
                .set_local(Zeroizing::new(PASSWORD.to_owned()), false)
                .await,
            crate::admin_auth::SetOutcome::Saved(None)
        ));
        let token = signed_in(&gate).await;
        let bearer = format!("Bearer {token}");
        for path in ["/admin/status", "/admin/log", "/admin/ui"] {
            let req = request(
                Method::GET,
                path,
                &[("host", HOST), ("authorization", bearer.as_str())],
            );
            let state = state_with(no_op_client());
            let response = match serve_admin(req, state, Arc::clone(&gate)).await {
                Ok(response) => response,
                Err(never) => match never {},
            };
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store"),
                "{path}"
            );
        }
    }
}
