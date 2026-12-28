//! Request checks shared by every listener that serves `/admin/*` (T-307:
//! the desktop's, T-305 batch 5b: the server's admin port). A browser on
//! this machine can be made to send requests to `127.0.0.1` by any web page
//! (DNS rebinding, a cross-site form): the `Host` must name loopback, and a
//! write's `Origin` must be absent or this very origin.

use bytes::Bytes;
use http::uri::Authority;
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Body;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::dispatch::{
    content_type_is_json, ADMIN_UI_PATH, I18N_ROUTES, MAX_ADMIN_BODY_SIZE, ROUTES,
};

/// `Host` names accepted on the admin listener, compared case-insensitively.
const LOCAL_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// One of the embedded `/admin/ui` files: served without a session.
pub(crate) fn is_ui_asset(path: &str) -> bool {
    path.starts_with(ADMIN_UI_PATH)
        && ROUTES
            .iter()
            .chain(I18N_ROUTES.iter())
            .any(|(route, _)| *route == path)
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
pub(crate) fn bearer<B>(req: &Request<B>) -> Option<&str> {
    let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

pub(crate) fn is_read(method: &Method) -> bool {
    method == Method::GET || method == Method::HEAD
}

/// A JSON write body. The copy parsed here is wiped on drop; hyper's own
/// buffers and serde's are not, so a password still passes through memory
/// this code does not clear.
pub(crate) async fn json_body<B, T>(req: Request<B>) -> Result<T, StatusCode>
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
