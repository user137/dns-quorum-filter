//! T-307: the desktop's `/admin/*` answers its owner only.
//!
//! Another Windows account on the same PC reaches `127.0.0.1` too; before
//! this it could read the query log (browsing history), switch filtering off
//! or stop the service. The desktop has no password, so the trust anchor is
//! the owner's own Windows account:
//!
//! - **The install token** — 32 random bytes in the owner's credential store
//!   (`key_store::admin_token_entry`, DPAPI-bound to that account; a file
//!   would not do: the app-data folder can inherit read access for other
//!   accounts). The service mints it; the tray and the watcher read it and
//!   send it as `Authorization: Bearer` (`AdminClient`).
//! - **The browser** never sees the install token. The tray asks for a
//!   one-time code ([`ADMIN_DESKTOP_LOGIN_CODE_PATH`], install token only),
//!   opens `/admin/ui#login=<code>`, and the page trades the code for a
//!   session ([`ADMIN_DESKTOP_LOGIN_PATH`]) kept in `sessionStorage`. A code
//!   lives [`CODE_LIFETIME`] and works once; a session lives
//!   [`SESSION_MAX`] from sign-in, with no idle limit (a settings tab may stay
//!   open for days) and ends with the service.
//!
//! `/dns-query` and `/health` stay open and unchecked, exactly as before: a
//! gate mistake must never become a DNS failure. Everything else first needs
//! a loopback `Host` and, for a write, a same-origin `Origin`
//! (`request_gate`); the embedded page files need nothing more.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Body;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::admin_session::{digest, new_token, SessionKey, TokenDigest};
use crate::dispatch::{json_response, status_response, AppState, DNS_QUERY_PATH, HEALTH_PATH};
use crate::events::{serve_streaming, serve_streaming_guarded, EventBody, StreamGuard};
use crate::log_throttle::WarnThrottle;
use crate::request_gate::{
    bearer, is_read, is_ui_asset, json_body, local_authority, origin_allowed,
};
use crate::upstream::DohClient;

/// The tray, with the install token: answers a one-time code for the page.
pub(crate) const ADMIN_DESKTOP_LOGIN_CODE_PATH: &str = "/admin/desktop/login-code";
/// The page, with a one-time code: answers a session.
pub(crate) const ADMIN_DESKTOP_LOGIN_PATH: &str = "/admin/desktop/login";
/// Every desktop-only sign-in path starts with this; the server edition
/// serves none of them.
pub(crate) const ADMIN_DESKTOP_PREFIX: &str = "/admin/desktop/";

/// Long enough for the browser to start; a certificate warning page first
/// can outlast it, and the page then says to open it from the tray again.
pub(crate) const CODE_LIFETIME: Duration = Duration::from_mins(1);
/// Codes not yet traded; the oldest goes first.
pub(crate) const MAX_CODES: usize = 4;
pub(crate) const SESSION_MAX: Duration = Duration::from_hours(12);
pub(crate) const MAX_SESSIONS: usize = 8;

/// The `401` body: the page shows "open the settings from the tray".
#[derive(Debug, Serialize)]
struct OpenFromTray {
    reason: &'static str,
}

const OPEN_FROM_TRAY: &str = "OPEN_FROM_TRAY";

#[derive(Serialize)]
struct CodeResponse<'a> {
    code: &'a str,
}

#[derive(Serialize)]
struct SessionResponse<'a> {
    token: &'a str,
    max_lifetime_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    code: String,
}

#[derive(Debug, Default)]
struct State {
    /// Digest → expiry. At most [`MAX_CODES`].
    codes: Vec<(TokenDigest, Instant)>,
    /// Digest → sign-in time. At most [`MAX_SESSIONS`].
    sessions: HashMap<TokenDigest, Instant>,
}

/// Who may use the desktop's `/admin/*`.
#[derive(Debug)]
pub(crate) struct DesktopAuth {
    /// `None`: the credential store failed, so nobody gets in (the log says
    /// why); `DoH` keeps working.
    install: Option<TokenDigest>,
    state: Mutex<State>,
    refusals: Mutex<WarnThrottle>,
}

impl DesktopAuth {
    /// Reads the install token, minting it on first run.
    pub(crate) fn load(app_data: Option<&Path>) -> Self {
        let Some(dir) = app_data else {
            tracing::error!(
                "no app-data directory: the settings page and the tray cannot reach the service"
            );
            return Self::with_install_token(None);
        };
        let token = match crate::key_store::load_or_create_admin_token(dir) {
            Ok(token) => Some(token),
            Err(err) => {
                tracing::error!(
                    "cannot read or create the admin token: {err}; the settings page and the \
                     tray cannot reach the service until it restarts"
                );
                None
            }
        };
        Self::with_install_token(token.as_deref().map(String::as_str))
    }

    pub(crate) fn with_install_token(token: Option<&str>) -> Self {
        Self {
            install: token.map(digest),
            state: Mutex::new(State::default()),
            refusals: Mutex::new(WarnThrottle::default()),
        }
    }

    fn is_install_token(&self, token: &str) -> bool {
        self.install.is_some_and(|install| install == digest(token))
    }

    /// A new one-time code.
    fn issue_code(&self) -> Result<Zeroizing<String>, getrandom::Error> {
        let code = new_token()?;
        let now = Instant::now();
        let mut state = self.state.lock();
        state.codes.retain(|(_, expires)| *expires > now);
        while state.codes.len() >= MAX_CODES {
            state.codes.remove(0);
        }
        state.codes.push((digest(&code), now + CODE_LIFETIME));
        Ok(code)
    }

    /// Trades a live code for a new session; the code is gone either way.
    /// `None`: no such live code.
    fn exchange(&self, code: &str) -> Option<Result<Zeroizing<String>, getrandom::Error>> {
        let wanted = digest(code);
        let now = Instant::now();
        let mut state = self.state.lock();
        let position = state.codes.iter().position(|(code, _)| *code == wanted)?;
        let (_, expires) = state.codes.remove(position);
        if expires <= now {
            return None;
        }
        let token = match new_token() {
            Ok(token) => token,
            Err(err) => return Some(Err(err)),
        };
        state
            .sessions
            .retain(|_, created| now.saturating_duration_since(*created) < SESSION_MAX);
        while state.sessions.len() >= MAX_SESSIONS {
            let Some(oldest) = state
                .sessions
                .iter()
                .min_by_key(|(_, created)| **created)
                .map(|(key, _)| *key)
            else {
                break;
            };
            state.sessions.remove(&oldest);
        }
        state.sessions.insert(digest(&token), now);
        Some(Ok(token))
    }

    fn session(&self, token: &str) -> Option<SessionKey> {
        let key = digest(token);
        self.alive_digest(&key)
            .then(|| SessionKey::from_digest(key))
    }

    fn alive(&self, key: SessionKey) -> bool {
        self.alive_digest(key.digest())
    }

    fn alive_digest(&self, key: &TokenDigest) -> bool {
        let now = Instant::now();
        let mut state = self.state.lock();
        let Some(created) = state.sessions.get(key).copied() else {
            return false;
        };
        if now.saturating_duration_since(created) >= SESSION_MAX {
            state.sessions.remove(key);
            return false;
        }
        true
    }

    fn refuse(&self, status: StatusCode, why: &str) -> Response<Full<Bytes>> {
        if let Some(suppressed) = self.refusals.lock().admit(std::time::Instant::now()) {
            tracing::info!(
                "settings listener refused a request: {why} ({suppressed} more refusals \
                 suppressed)"
            );
        }
        status_response(status)
    }

    fn open_from_tray(&self) -> Response<Full<Bytes>> {
        if let Some(suppressed) = self.refusals.lock().admit(std::time::Instant::now()) {
            tracing::info!(
                "settings listener refused a request without a valid token ({suppressed} more \
                 refusals suppressed)"
            );
        }
        let mut response = json_response(&OpenFromTray {
            reason: OPEN_FROM_TRAY,
        });
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        response
    }
}

/// The desktop listener (see the module docs).
///
/// # Errors
///
/// Never, as [`crate::dispatch::serve`].
pub(crate) async fn serve_desktop<C, B>(
    req: Request<B>,
    state: Arc<AppState<C>>,
    auth: Arc<DesktopAuth>,
) -> Result<Response<EventBody>, Infallible>
where
    C: DohClient + Sync + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let path = req.uri().path().to_owned();
    if path == DNS_QUERY_PATH || path == HEALTH_PATH {
        return serve_streaming(req, state).await;
    }
    let boxed = |response: Response<Full<Bytes>>| Ok(no_store(response.map(BodyExt::boxed)));
    let Some(authority) = local_authority(&req) else {
        return boxed(auth.refuse(StatusCode::FORBIDDEN, "Host is not this machine's loopback"));
    };
    if !is_read(req.method()) && !origin_allowed(&req, &authority) {
        return boxed(auth.refuse(StatusCode::FORBIDDEN, "Origin is another site"));
    }
    if is_ui_asset(&path) {
        return serve_streaming(req, state).await;
    }
    let token = bearer(&req).map(str::to_owned);
    match path.as_str() {
        ADMIN_DESKTOP_LOGIN_CODE_PATH => {
            if req.method() != Method::POST {
                return boxed(status_response(StatusCode::METHOD_NOT_ALLOWED));
            }
            if !token
                .as_deref()
                .is_some_and(|token| auth.is_install_token(token))
            {
                return boxed(auth.open_from_tray());
            }
            boxed(match auth.issue_code() {
                Ok(code) => json_response(&CodeResponse { code: &code }),
                Err(_) => failed("the system random number generator failed"),
            })
        }
        ADMIN_DESKTOP_LOGIN_PATH => {
            if req.method() != Method::POST {
                return boxed(status_response(StatusCode::METHOD_NOT_ALLOWED));
            }
            let LoginRequest { code } = match json_body(req).await {
                Ok(body) => body,
                Err(status) => return boxed(status_response(status)),
            };
            boxed(match auth.exchange(&code) {
                Some(Ok(session)) => json_response(&SessionResponse {
                    token: &session,
                    max_lifetime_secs: SESSION_MAX.as_secs(),
                }),
                Some(Err(_)) => failed("the system random number generator failed"),
                None => auth.open_from_tray(),
            })
        }
        _ if path.starts_with(ADMIN_DESKTOP_PREFIX) => {
            boxed(status_response(StatusCode::NOT_FOUND))
        }
        _ => {
            let token = token.as_deref();
            let guard = if token.is_some_and(|token| auth.is_install_token(token)) {
                None
            } else if let Some(key) = token.and_then(|token| auth.session(token)) {
                let auth = Arc::clone(&auth);
                Some(Box::new(move || auth.alive(key)) as StreamGuard)
            } else {
                return boxed(auth.open_from_tray());
            };
            let response = serve_streaming_guarded(req, state, guard).await?;
            Ok(no_store(response))
        }
    }
}

/// Every answer past the gate is the owner's private state (the query log,
/// the settings): none may stay in a browser cache.
fn no_store<B>(mut response: Response<B>) -> Response<B> {
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

fn failed(what: &str) -> Response<Full<Bytes>> {
    tracing::error!("{what}");
    status_response(StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
mod tests {
    use super::{
        serve_desktop, DesktopAuth, ADMIN_DESKTOP_LOGIN_CODE_PATH, ADMIN_DESKTOP_LOGIN_PATH,
        CODE_LIFETIME, MAX_CODES, MAX_SESSIONS, SESSION_MAX,
    };
    use crate::dispatch::tests::{no_op_client, state_with};
    use crate::dispatch::{ADMIN_EVENTS_PATH, I18N_ROUTES, ROUTES};
    use bytes::Bytes;
    use http::{header, Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use std::sync::Arc;

    const HOST: &str = "127.0.0.1:8443";
    const INSTALL: &str = "install-token-for-tests-only-0123456789abcd";

    fn auth() -> Arc<DesktopAuth> {
        Arc::new(DesktopAuth::with_install_token(Some(INSTALL)))
    }

    fn request(
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Request<Full<Bytes>> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        match builder.body(Full::new(Bytes::from(body.to_owned()))) {
            Ok(req) => req,
            Err(err) => panic!("request: {err}"),
        }
    }

    async fn send(
        req: Request<Full<Bytes>>,
        auth: &Arc<DesktopAuth>,
    ) -> (StatusCode, serde_json::Value, http::HeaderMap) {
        let state = state_with(no_op_client());
        let response = match serve_desktop(req, state, Arc::clone(auth)).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        let status = response.status();
        let headers = response.headers().clone();
        if headers
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"text/event-stream"))
        {
            return (status, serde_json::Value::Null, headers);
        }
        let bytes = match response.into_body().collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(never) => match never {},
        };
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or_default(),
            headers,
        )
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    async fn code(auth: &Arc<DesktopAuth>) -> String {
        let (status, body, _) = send(
            request(
                Method::POST,
                ADMIN_DESKTOP_LOGIN_CODE_PATH,
                &[("host", HOST), ("authorization", &bearer(INSTALL))],
                "{}",
            ),
            auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        body["code"].as_str().unwrap_or_default().to_owned()
    }

    async fn login(auth: &Arc<DesktopAuth>, code: &str) -> (StatusCode, serde_json::Value) {
        let (status, body, _) = send(
            request(
                Method::POST,
                ADMIN_DESKTOP_LOGIN_PATH,
                &[("host", HOST), ("origin", "https://127.0.0.1:8443")],
                &serde_json::json!({ "code": code }).to_string(),
            ),
            auth,
        )
        .await;
        (status, body)
    }

    /// Public on the desktop: the `DoH` routes and the page's own files.
    fn public(path: &str) -> bool {
        path == "/dns-query" || path == "/health" || crate::request_gate::is_ui_asset(path)
    }

    #[tokio::test]
    async fn every_admin_route_refuses_a_caller_without_the_token_or_a_session() {
        let auth = auth();
        let paths = ROUTES
            .iter()
            .chain(I18N_ROUTES.iter())
            .map(|(path, _)| *path)
            .chain([ADMIN_EVENTS_PATH, "/admin/nope"]);
        for path in paths {
            if public(path) {
                continue;
            }
            for method in [Method::GET, Method::POST] {
                for headers in [
                    vec![("host", HOST)],
                    vec![("host", HOST), ("authorization", "Bearer not-a-token")],
                ] {
                    let (status, body, response_headers) =
                        send(request(method.clone(), path, &headers, "{}"), &auth).await;
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
                    assert_eq!(body["reason"], "OPEN_FROM_TRAY", "{method} {path}");
                    assert!(response_headers.contains_key(header::WWW_AUTHENTICATE));
                }
            }
        }
    }

    #[tokio::test]
    async fn the_install_token_reaches_the_admin_routes_and_the_page_needs_nothing() {
        let auth = auth();
        let (status, body, headers) = send(
            request(
                Method::GET,
                "/admin/status",
                &[("host", HOST), ("authorization", &bearer(INSTALL))],
                "",
            ),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.get("schema_version").is_some());
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .map(http::HeaderValue::as_bytes),
            Some(&b"no-store"[..])
        );
        let (status, _, _) = send(
            request(Method::GET, "/admin/ui", &[("host", HOST)], ""),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = send(request(Method::GET, "/health", &[], ""), &auth).await;
        assert_eq!(status, StatusCode::OK, "DoH routes need no Host or token");
    }

    #[tokio::test]
    async fn a_code_signs_the_page_in_once() {
        let auth = auth();
        let code = code(&auth).await;
        let (status, body) = login(&auth, &code).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["max_lifetime_secs"], SESSION_MAX.as_secs());
        assert!(body.get("idle_timeout_secs").is_none());
        let session = body["token"].as_str().unwrap_or_default().to_owned();
        assert_eq!(session.len(), 43);
        assert!(
            !body.to_string().contains(INSTALL),
            "the install token never comes back"
        );
        let (status, _, _) = send(
            request(
                Method::GET,
                "/admin/status",
                &[("host", HOST), ("authorization", &bearer(&session))],
                "",
            ),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = send(
            request(
                Method::GET,
                ADMIN_EVENTS_PATH,
                &[("host", HOST), ("authorization", &bearer(&session))],
                "",
            ),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "the event stream takes a session");
        let (status, cleared, _) = send(
            request(
                Method::POST,
                "/admin/log/clear",
                &[
                    ("host", HOST),
                    ("origin", "https://127.0.0.1:8443"),
                    ("authorization", &bearer(&session)),
                ],
                "{}",
            ),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "a session may write");
        assert!(!cleared.to_string().contains(INSTALL));
        let (again, body) = login(&auth, &code).await;
        assert_eq!(again, StatusCode::UNAUTHORIZED, "a code works once");
        assert_eq!(body["reason"], "OPEN_FROM_TRAY");
        let (made_up, _) = login(&auth, "made-up").await;
        assert_eq!(made_up, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn only_the_install_token_gets_a_code() {
        let auth = auth();
        let code = code(&auth).await;
        let (_, body) = login(&auth, &code).await;
        let session = body["token"].as_str().unwrap_or_default().to_owned();
        for token in [session.as_str(), "not-a-token"] {
            let (status, _, _) = send(
                request(
                    Method::POST,
                    ADMIN_DESKTOP_LOGIN_CODE_PATH,
                    &[("host", HOST), ("authorization", &bearer(token))],
                    "{}",
                ),
                &auth,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, _, _) = send(
            request(
                Method::GET,
                ADMIN_DESKTOP_LOGIN_CODE_PATH,
                &[("host", HOST), ("authorization", &bearer(INSTALL))],
                "",
            ),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn no_install_token_means_nobody_gets_in_but_dns_still_answers() {
        let auth = Arc::new(DesktopAuth::with_install_token(None));
        let (status, _, _) = send(
            request(
                Method::POST,
                ADMIN_DESKTOP_LOGIN_CODE_PATH,
                &[("host", HOST), ("authorization", "Bearer anything")],
                "{}",
            ),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = send(request(Method::GET, "/health", &[], ""), &auth).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_foreign_host_or_origin_is_refused_before_any_token() {
        let auth = auth();
        for host in [
            "evil.example:8443",
            "127.0.0.1.evil.example",
            "user@127.0.0.1:8443",
        ] {
            let (status, _, _) = send(
                request(
                    Method::GET,
                    "/admin/status",
                    &[("host", host), ("authorization", &bearer(INSTALL))],
                    "",
                ),
                &auth,
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{host}");
        }
        let (status, _, _) = send(
            request(Method::GET, "/admin/ui", &[("host", "evil.example")], ""),
            &auth,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "rebinding to the page itself"
        );
        for origin in ["https://evil.example", "null", "http://127.0.0.1:8443"] {
            let (status, _, _) = send(
                request(
                    Method::POST,
                    "/admin/reset",
                    &[
                        ("host", HOST),
                        ("origin", origin),
                        ("authorization", &bearer(INSTALL)),
                    ],
                    "{}",
                ),
                &auth,
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{origin}");
        }
    }

    #[tokio::test]
    async fn two_trades_of_one_code_at_once_give_one_session() {
        let auth = auth();
        let code = code(&auth).await;
        let (a, b) = tokio::join!(login(&auth, &code), login(&auth, &code));
        let ok = [a.0, b.0]
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count();
        assert_eq!(ok, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_code_expires_and_the_oldest_goes_first() {
        let auth = auth();
        let stale = code(&auth).await;
        tokio::time::advance(CODE_LIFETIME).await;
        assert_eq!(login(&auth, &stale).await.0, StatusCode::UNAUTHORIZED);
        let first = code(&auth).await;
        for _ in 0..MAX_CODES {
            code(&auth).await;
        }
        assert_eq!(login(&auth, &first).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(auth.state.lock().codes.len(), MAX_CODES);
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_end_after_twelve_hours_and_are_capped() {
        let auth = auth();
        let code1 = code(&auth).await;
        let token = login(&auth, &code1).await.1["token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(auth.session(&token).is_some());
        tokio::time::advance(SESSION_MAX.saturating_sub(std::time::Duration::from_secs(1))).await;
        assert!(auth.session(&token).is_some(), "no idle limit");
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(auth.session(&token).is_none());

        let mut first = None;
        for _ in 0..=MAX_SESSIONS {
            let code = code(&auth).await;
            let token = login(&auth, &code).await.1["token"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            first.get_or_insert(token);
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(auth.state.lock().sessions.len(), MAX_SESSIONS);
        assert!(auth.session(first.as_deref().unwrap_or_default()).is_none());
    }

    #[tokio::test]
    async fn the_desktop_paths_are_not_served_by_the_server_edition() {
        // `admin_gate::classify` is server-only; here: no other desktop path.
        let auth = auth();
        let (status, _, _) = send(
            request(
                Method::POST,
                "/admin/desktop/other",
                &[("host", HOST), ("authorization", &bearer(INSTALL))],
                "{}",
            ),
            &auth,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// The real client against the real gate over TLS: what the tray and the
    /// watcher do.
    #[tokio::test]
    async fn the_admin_client_sends_the_install_token() {
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        // The client reads the real credential store (no entry for a temp
        // folder); serialised with every other store test.
        struct StoreGuard {
            _guard: parking_lot::MutexGuard<'static, ()>,
        }
        let _store = StoreGuard {
            _guard: crate::key_store::STORE_TEST_GUARD.lock(),
        };
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let Ok(certified) = crate::cert::generate_self_signed_cert() else {
            panic!("cert");
        };
        if let Err(err) = std::fs::write(dir.path().join("cert.pem"), certified.cert.pem()) {
            panic!("cert.pem: {err}");
        }
        let Ok(mut config) = crate::tls::server_config_from_certified_key(&certified) else {
            panic!("tls config");
        };
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind");
        };
        let Ok(port) = listener.local_addr().map(|addr| addr.port()) else {
            panic!("port");
        };
        let auth = auth();
        let state = state_with(no_op_client());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, state, auth) =
                    (acceptor.clone(), Arc::clone(&state), Arc::clone(&auth));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |req| {
                        serve_desktop(req, Arc::clone(&state), Arc::clone(&auth))
                    });
                    // A test connection ending early is not this test's concern.
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        let Ok(client) = crate::admin::AdminClient::new(dir.path(), port) else {
            panic!("client");
        };
        // No credential-store entry for a temp folder: no token, refused.
        assert!(client.status().await.is_err());
        assert!(client.health().await.is_ok(), "health needs no token");
        let client = client.with_fixed_token(INSTALL);
        assert!(client.status().await.is_ok());
        let code = match client.desktop_login_code().await {
            Ok(code) => code,
            Err(err) => panic!("login code: {err}"),
        };
        assert_eq!(code.len(), 43);
    }

    #[test]
    fn debug_shows_no_token() {
        let text = format!("{:?}", DesktopAuth::with_install_token(Some(INSTALL)));
        assert!(!text.contains(INSTALL));
    }
}
