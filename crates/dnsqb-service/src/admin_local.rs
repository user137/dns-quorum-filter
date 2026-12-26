//! T-305 batch 5b / 7b: what both local admin channels serve — the Unix
//! socket (`admin_socket`) and the Windows named pipe (`admin_pipe`). Whoever
//! reaches either is an admin by OS identity (DECISIONS.md 2026-11-28): every
//! admin route the service has, plus the routes only a local channel may
//! reach (setting the password, a setup link). Those are matched here, before
//! the shared router, and are not in `dispatch::ROUTES`, so no TCP listener
//! can serve them.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Incoming};
use zeroize::Zeroizing;

use crate::admin::{
    LocalPasswordOutcome, LocalPasswordResponse, LocalPasswordUpdate, LocalSetupLinkResponse,
    ADMIN_LOCAL_PASSWORD_PATH, ADMIN_LOCAL_SETUP_LINK_PATH,
};
use crate::admin_auth::SETUP_TOKEN_LIFETIME;
use crate::admin_auth::{AdminAuth, SetOutcome};
use crate::dispatch::{
    content_type_is_json, json_response, status_response, AppState, MAX_ADMIN_BODY_SIZE,
};
use crate::events::{serve_streaming, EventBody};
use crate::upstream::DohClient;

/// Who is on the other end, for the audit line.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Peer {
    /// The Unix socket's peer uid, when the OS reports one.
    #[cfg_attr(not(unix), allow(dead_code))]
    Uid(Option<u32>),
    /// A named-pipe client: an administrator, SYSTEM or the service account.
    #[cfg_attr(not(windows), allow(dead_code))]
    Pipe,
}

/// What the socket's own routes need besides the sign-in state.
#[derive(Debug, Clone)]
pub(crate) struct SocketInfo {
    /// The admin listener's port, for a setup link.
    pub(crate) admin_port: u16,
    /// The served certificate, for its fingerprint.
    pub(crate) cert: PathBuf,
}

pub(crate) async fn route<C>(
    req: Request<Incoming>,
    state: Arc<AppState<C>>,
    auth: Arc<AdminAuth>,
    info: SocketInfo,
    peer: Peer,
) -> Result<Response<EventBody>, Infallible>
where
    C: DohClient + Sync + Send + 'static,
{
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let response = if path == ADMIN_LOCAL_PASSWORD_PATH {
        if method == Method::POST {
            set_password(req, &auth).await.map(BodyExt::boxed)
        } else {
            status_response(StatusCode::METHOD_NOT_ALLOWED).map(BodyExt::boxed)
        }
    } else if path == ADMIN_LOCAL_SETUP_LINK_PATH {
        if method == Method::POST {
            setup_link(&auth, &info).map(BodyExt::boxed)
        } else {
            status_response(StatusCode::METHOD_NOT_ALLOWED).map(BodyExt::boxed)
        }
    } else if crate::admin_gate::desktop_only(&path) {
        // Stopping the service and the desktop's trust-store routes stay off
        // here too (the Linux package may open the socket to a group).
        status_response(StatusCode::NOT_FOUND).map(BodyExt::boxed)
    } else {
        serve_streaming(req, state).await?
    };
    if method != Method::GET && method != Method::HEAD {
        // Writes only: the path names the route, never a domain or a body.
        let (channel, who) = match peer {
            Peer::Uid(uid) => (
                "admin socket",
                uid.map_or_else(|| String::from("uid:?"), |uid| format!("uid:{uid}")),
            ),
            Peer::Pipe => ("admin pipe", String::from("pipe")),
        };
        tracing::info!(
            "{channel} {method} {path} -> {} ({who})",
            response.status().as_u16()
        );
    }
    Ok(response)
}

async fn set_password<B>(req: Request<B>, auth: &AdminAuth) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(collected) = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE)
        .collect()
        .await
    else {
        return status_response(StatusCode::BAD_REQUEST);
    };
    let bytes = Zeroizing::new(collected.to_bytes().to_vec());
    let Ok(update) = serde_json::from_slice::<LocalPasswordUpdate>(&bytes) else {
        return status_response(StatusCode::BAD_REQUEST);
    };
    let LocalPasswordUpdate { password, if_unset } = update;
    let (outcome, problem) = match auth.set_local(Zeroizing::new(password), if_unset).await {
        SetOutcome::Saved(_) => {
            tracing::info!("the browser password was set over the local admin channel");
            (LocalPasswordOutcome::Saved, None)
        }
        SetOutcome::AlreadySet => (LocalPasswordOutcome::AlreadySet, None),
        SetOutcome::Rejected(problem) => (LocalPasswordOutcome::Rejected, Some(problem)),
        SetOutcome::Failed(err) => {
            tracing::error!("cannot set the browser password: {err}");
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        // `set_local` checks no current password and never waits.
        SetOutcome::NotAuthorized | SetOutcome::Wait(_) => {
            return status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    json_response(&LocalPasswordResponse { outcome, problem })
}

/// A new one-time setup link, replacing an earlier one. The token goes only
/// into this response, never into the log.
fn setup_link(auth: &AdminAuth, info: &SocketInfo) -> Response<Full<Bytes>> {
    let token = match auth.issue_setup_token() {
        Ok(token) => token,
        Err(err) => {
            tracing::error!("cannot make a setup link: {err}");
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let mut response = json_response(&LocalSetupLinkResponse {
        token: token.to_string(),
        admin_port: info.admin_port,
        expires_in_secs: SETUP_TOKEN_LIFETIME.as_secs(),
        cert_sha256: crate::cert::sha256_fingerprint(&info.cert),
    });
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}
