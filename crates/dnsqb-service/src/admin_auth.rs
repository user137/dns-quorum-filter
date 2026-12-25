//! T-305 batch 5b: the server edition's browser sign-in, without the network
//! (DECISIONS.md 2026-11-28). The browser proves itself with the app's own
//! password, stored only as an argon2id PHC string in `<data-dir>/admin-auth`;
//! a sign-in gives a random session token the page keeps in `sessionStorage`.
//! The local admin socket needs no password: OS file permissions decide who
//! reaches it, and it is the only way to set the first password (directly, or
//! through a one-time setup link).
//!
//! Every limit here is a fixed constant: at most [`MAX_SESSIONS`] sessions,
//! one hash at a time (64 MiB each), and a growing wait after
//! [`FREE_FAILURES`] wrong passwords in a row. The wait is global, not per
//! client: every client is local (loopback or the socket), so a per-client
//! count would only key on ports. A local account can therefore hold the
//! browser sign-in at the longest wait; the socket and a setup link skip it.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::paths::write_private_atomic;

/// The password file's name inside the data directory.
pub(crate) const AUTH_FILE: &str = "admin-auth";

/// Shortest accepted password, in Unicode scalar values (NIST SP 800-63B
/// asks for at least 15 when a password is the only factor).
pub(crate) const MIN_PASSWORD_CHARS: usize = 15;
/// Longest accepted password: hashing cost does not grow with it, but there is
/// no reason to accept a megabyte.
pub(crate) const MAX_PASSWORD_CHARS: usize = 128;

/// A session ends after this long without a write request.
pub(crate) const SESSION_IDLE: Duration = Duration::from_mins(15);
/// A session ends this long after sign-in, whatever its activity.
pub(crate) const SESSION_MAX: Duration = Duration::from_hours(8);
/// Live sessions kept; a new sign-in past this ends the oldest.
pub(crate) const MAX_SESSIONS: usize = 8;
/// A setup link works this long after `admin setup-link`.
// Only the local admin socket uses it: Unix-only until batch 7b.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const SETUP_TOKEN_LIFETIME: Duration = Duration::from_mins(10);

/// Wrong passwords in a row before any wait.
pub(crate) const FREE_FAILURES: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// RFC 9106 §4, second recommended option: 64 MiB, 3 passes, 4 lanes.
const M_COST_KIB: u32 = 64 * 1024;
const T_COST: u32 = 3;
const P_COST: u32 = 4;
const HASH_LEN: usize = 32;
const SALT_LEN: usize = 16;
/// A PHC string with our parameters is ~100 bytes; anything far larger is not ours.
const MAX_AUTH_FILE_BYTES: u64 = 1024;

const COMMON_PASSWORDS: &str = include_str!("common_passwords.txt");

/// Why a new password was refused. Closed: never carries the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum PasswordProblem {
    TooShort,
    TooLong,
    Common,
}

/// Checks a new password: length only, no composition rules, and not one of
/// the well-known long passwords or a short pattern repeated.
pub(crate) fn check_new_password(password: &str) -> Result<(), PasswordProblem> {
    let chars = password.chars().count();
    if chars < MIN_PASSWORD_CHARS {
        return Err(PasswordProblem::TooShort);
    }
    if chars > MAX_PASSWORD_CHARS {
        return Err(PasswordProblem::TooLong);
    }
    let lowered = Zeroizing::new(password.to_lowercase());
    if is_repeated_pattern(&lowered)
        || COMMON_PASSWORDS
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .any(|line| line == lowered.as_str())
    {
        return Err(PasswordProblem::Common);
    }
    Ok(())
}

/// `aaaa…`, `1212…`, `abcabc…`: one unit of up to four characters repeated.
fn is_repeated_pattern(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    (1..=4).any(|unit| {
        chars
            .iter()
            .enumerate()
            .skip(unit)
            .all(|(i, c)| chars.get(i - unit) == Some(c))
    })
}

/// SHA-256 of a token: the only form a session or setup token is kept in.
type TokenDigest = [u8; 32];

fn digest(token: &str) -> TokenDigest {
    Sha256::digest(token.as_bytes()).into()
}

/// The first 8 hex digits of a session's digest: enough to tell sessions
/// apart in the audit log, useless for signing in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionTag(String);

impl SessionTag {
    fn of(digest: &TokenDigest) -> Self {
        use std::fmt::Write as _;
        Self(digest.iter().take(4).fold(String::new(), |mut hex, byte| {
            // Writing to a `String` cannot fail.
            let _ = write!(hex, "{byte:02x}");
            hex
        }))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A live session's identity, for ending its event stream when it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionKey(TokenDigest);

impl SessionKey {
    pub(crate) fn tag(&self) -> SessionTag {
        SessionTag::of(&self.0)
    }
}

/// A random 32-byte token, base64url without padding (43 characters).
fn new_token() -> Result<Zeroizing<String>, AuthError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| AuthError::Rng)?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
}

#[derive(Clone, Copy, Debug)]
struct Session {
    created: Instant,
    last_active: Instant,
}

impl Session {
    fn alive(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) < SESSION_MAX
            && now.saturating_duration_since(self.last_active) < SESSION_IDLE
    }
}

/// Sessions by token digest. Bounded by [`MAX_SESSIONS`].
#[derive(Debug, Default)]
struct Sessions {
    live: HashMap<TokenDigest, Session>,
}

impl Sessions {
    fn insert(&mut self, digest: TokenDigest, now: Instant) {
        self.live.retain(|_, session| session.alive(now));
        while self.live.len() >= MAX_SESSIONS {
            let Some(oldest) = self
                .live
                .iter()
                .min_by_key(|(_, session)| session.created)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.live.remove(&oldest);
        }
        self.live.insert(
            digest,
            Session {
                created: now,
                last_active: now,
            },
        );
    }

    /// The session for `digest` if it is alive; `touch` counts this request
    /// as activity. An expired session is dropped here.
    fn check(&mut self, digest: &TokenDigest, now: Instant, touch: bool) -> bool {
        let Some(session) = self.live.get_mut(digest) else {
            return false;
        };
        if !session.alive(now) {
            self.live.remove(digest);
            return false;
        }
        if touch {
            session.last_active = now;
        }
        true
    }
}

/// The growing wait after wrong passwords: none for the first
/// [`FREE_FAILURES`], then 1 s, doubling to 60 s. Never a lockout.
#[derive(Debug, Default)]
struct Throttle {
    failures: u32,
    until: Option<Instant>,
}

impl Throttle {
    fn wait(&self, now: Instant) -> Option<Duration> {
        let until = self.until?;
        let left = until.saturating_duration_since(now);
        (!left.is_zero()).then_some(left)
    }

    fn failed(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        if self.failures < FREE_FAILURES {
            return;
        }
        let doublings = (self.failures - FREE_FAILURES).min(6);
        let wait = FIRST_WAIT
            .saturating_mul(1u32 << doublings)
            .min(LONGEST_WAIT);
        self.until = Some(now + wait);
    }

    fn succeeded(&mut self) {
        *self = Self::default();
    }
}

#[derive(Debug)]
struct SetupToken {
    digest: TokenDigest,
    expires: Instant,
}

/// What `admin-auth` holds.
enum Stored {
    /// No file: browser sign-in is off until a password is set locally.
    Unset,
    /// A PHC string with exactly our parameters.
    Set(String),
    /// The file exists but is not ours (wrong parameters, unparsable,
    /// unreadable): sign-in stays off and the log says so; setting a password
    /// locally replaces it. Never treated as "no password".
    Invalid,
}

/// Failures that are not a wrong password.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AuthError {
    #[error("the system random number generator failed")]
    Rng,
    #[error("hashing the password failed")]
    Hash,
    #[error("cannot write {AUTH_FILE}: {0}")]
    Write(#[source] io::Error),
    #[error("the hashing task did not finish")]
    Task,
}

/// Why the browser cannot sign in at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum SignInUnavailable {
    NoPassword,
    PasswordFileInvalid,
}

pub(crate) enum LoginOutcome {
    SignedIn(Zeroizing<String>),
    WrongPassword,
    /// Too many wrong passwords, or a hash already running: retry after this.
    Wait(Duration),
    Unavailable(SignInUnavailable),
    Failed(AuthError),
}

pub(crate) enum SetOutcome {
    /// Saved; every other session ended. Carries a new session when the
    /// change came from the browser.
    Saved(Option<Zeroizing<String>>),
    Rejected(PasswordProblem),
    /// The current password (browser) or the setup link was wrong or expired.
    NotAuthorized,
    /// `--if-unset` and a password exists.
    // Only the local admin socket uses it: Unix-only until batch 7b.
    #[cfg_attr(not(unix), allow(dead_code))]
    AlreadySet,
    Wait(Duration),
    Failed(AuthError),
}

// Manual: the PHC hash and the session tokens must never reach a log.
impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unset => "Unset",
            Self::Set(_) => "Set(<hash>)",
            Self::Invalid => "Invalid",
        })
    }
}

impl std::fmt::Debug for LoginOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignedIn(_) => f.write_str("SignedIn(<token>)"),
            Self::WrongPassword => f.write_str("WrongPassword"),
            Self::Wait(wait) => f.debug_tuple("Wait").field(wait).finish(),
            Self::Unavailable(why) => f.debug_tuple("Unavailable").field(why).finish(),
            Self::Failed(err) => f.debug_tuple("Failed").field(err).finish(),
        }
    }
}

impl std::fmt::Debug for SetOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Saved(token) => f.write_str(if token.is_some() {
                "Saved(<token>)"
            } else {
                "Saved(None)"
            }),
            Self::Rejected(problem) => f.debug_tuple("Rejected").field(problem).finish(),
            Self::NotAuthorized => f.write_str("NotAuthorized"),
            Self::AlreadySet => f.write_str("AlreadySet"),
            Self::Wait(wait) => f.debug_tuple("Wait").field(wait).finish(),
            Self::Failed(err) => f.debug_tuple("Failed").field(err).finish(),
        }
    }
}

#[derive(Debug)]
struct State {
    stored: Stored,
    sessions: Sessions,
    throttle: Throttle,
    setup: Option<SetupToken>,
}

/// The sign-in state of one supervised service.
#[derive(Debug)]
pub(crate) struct AdminAuth {
    file: PathBuf,
    state: Arc<Mutex<State>>,
    hashing: Arc<Semaphore>,
}

fn argon2() -> Result<Argon2<'static>, AuthError> {
    let params =
        Params::new(M_COST_KIB, T_COST, P_COST, Some(HASH_LEN)).map_err(|_| AuthError::Hash)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Parses a stored PHC string and accepts it only with our exact algorithm
/// and parameters: verifying runs with the file's parameters, so a file
/// asking for gigabytes must not be honoured.
fn parse_stored(text: &str) -> Stored {
    let text = text.trim();
    let Ok(hash) = PasswordHash::new(text) else {
        return Stored::Invalid;
    };
    let ours = hash.algorithm.as_str() == "argon2id"
        && Params::try_from(&hash).is_ok_and(|p| {
            p.m_cost() == M_COST_KIB && p.t_cost() == T_COST && p.p_cost() == P_COST
        })
        && hash.hash.as_ref().is_some_and(|out| out.len() == HASH_LEN);
    if ours {
        Stored::Set(text.to_owned())
    } else {
        Stored::Invalid
    }
}

fn read_stored(file: &Path) -> Stored {
    let too_big = match std::fs::metadata(file) {
        Ok(meta) => meta.len() > MAX_AUTH_FILE_BYTES,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Stored::Unset,
        Err(err) => {
            tracing::error!("cannot read {AUTH_FILE}: {err}; browser sign-in is off");
            return Stored::Invalid;
        }
    };
    if too_big {
        tracing::error!("{AUTH_FILE} is not a password hash; browser sign-in is off");
        return Stored::Invalid;
    }
    match std::fs::read_to_string(file) {
        Ok(text) => {
            let stored = parse_stored(&text);
            if matches!(stored, Stored::Invalid) {
                tracing::error!(
                    "{AUTH_FILE} is not a password hash this version accepts; browser sign-in is \
                     off until `dnsqb-service admin password set` replaces it"
                );
            }
            stored
        }
        Err(err) => {
            tracing::error!("cannot read {AUTH_FILE}: {err}; browser sign-in is off");
            Stored::Invalid
        }
    }
}

fn hash_blocking(password: &str) -> Result<String, AuthError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| AuthError::Rng)?;
    let hash = argon2()?
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map_err(|_| AuthError::Hash)?;
    Ok(hash.to_string())
}

/// `true` only on a match; a malformed stored string is a mismatch.
fn verify_blocking(stored: &str, password: &str) -> Result<bool, AuthError> {
    Ok(argon2()?
        .verify_password(password.as_bytes(), stored)
        .is_ok())
}

impl AdminAuth {
    /// Reads `<data_dir>/admin-auth`. A missing file is "no password"; a file
    /// that is not ours keeps sign-in off and is logged.
    pub(crate) fn load(data_dir: &Path) -> Self {
        let file = data_dir.join(AUTH_FILE);
        let stored = read_stored(&file);
        Self {
            file,
            state: Arc::new(Mutex::new(State {
                stored,
                sessions: Sessions::default(),
                throttle: Throttle::default(),
                setup: None,
            })),
            hashing: Arc::new(Semaphore::new(1)),
        }
    }

    /// `None` when the browser can sign in.
    pub(crate) fn unavailable(&self) -> Option<SignInUnavailable> {
        match self.state.lock().stored {
            Stored::Set(_) => None,
            Stored::Unset => Some(SignInUnavailable::NoPassword),
            Stored::Invalid => Some(SignInUnavailable::PasswordFileInvalid),
        }
    }

    /// The session a bearer token names, if alive. `touch` is `true` only for
    /// write requests: page reads and the event stream never extend a session.
    pub(crate) fn session(&self, token: &str, touch: bool) -> Option<SessionKey> {
        let key = digest(token);
        let now = Instant::now();
        self.state
            .lock()
            .sessions
            .check(&key, now, touch)
            .then_some(SessionKey(key))
    }

    /// Whether a session is still alive, without counting as activity.
    pub(crate) fn alive(&self, key: SessionKey) -> bool {
        self.state
            .lock()
            .sessions
            .check(&key.0, Instant::now(), false)
    }

    pub(crate) fn logout(&self, key: SessionKey) {
        self.state.lock().sessions.live.remove(&key.0);
    }

    /// Browser sign-in. Waits and a running hash answer at once, without
    /// hashing, so wrong guesses never queue up 64 MiB jobs.
    pub(crate) async fn login(&self, password: Zeroizing<String>) -> LoginOutcome {
        {
            let state = self.state.lock();
            if let Some(wait) = state.throttle.wait(Instant::now()) {
                return LoginOutcome::Wait(wait);
            }
            if let Err(why) = stored_phc(&state.stored) {
                return LoginOutcome::Unavailable(why);
            }
        }
        let Ok(permit) = Arc::clone(&self.hashing).try_acquire_owned() else {
            return LoginOutcome::Wait(FIRST_WAIT);
        };
        let state = Arc::clone(&self.state);
        self.exclusive(permit, move || {
            // Read under the permit: a password change cannot land between
            // this read and the session insert below.
            let stored = match stored_phc(&state.lock().stored) {
                Ok(phc) => phc,
                Err(why) => return LoginOutcome::Unavailable(why),
            };
            match verify_blocking(&stored, &password) {
                Ok(true) => {
                    let token = match new_token() {
                        Ok(token) => token,
                        Err(err) => return LoginOutcome::Failed(err),
                    };
                    let mut state = state.lock();
                    state.throttle.succeeded();
                    state.sessions.insert(digest(&token), Instant::now());
                    LoginOutcome::SignedIn(token)
                }
                Ok(false) => {
                    state.lock().throttle.failed(Instant::now());
                    LoginOutcome::WrongPassword
                }
                Err(err) => LoginOutcome::Failed(err),
            }
        })
        .await
        .unwrap_or(LoginOutcome::Failed(AuthError::Task))
    }

    /// A new setup link token, replacing any earlier one. Local socket only.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn issue_setup_token(&self) -> Result<Zeroizing<String>, AuthError> {
        let token = new_token()?;
        self.state.lock().setup = Some(SetupToken {
            digest: digest(&token),
            expires: Instant::now() + SETUP_TOKEN_LIFETIME,
        });
        Ok(token)
    }

    /// Sets the password from the local socket: no current password, no wait.
    /// Ends every session. Local socket only.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) async fn set_local(&self, new: Zeroizing<String>, if_unset: bool) -> SetOutcome {
        if let Err(problem) = check_new_password(&new) {
            return SetOutcome::Rejected(problem);
        }
        let Ok(permit) = Arc::clone(&self.hashing).acquire_owned().await else {
            return SetOutcome::Failed(AuthError::Task);
        };
        let state = Arc::clone(&self.state);
        let file = self.file.clone();
        self.exclusive(permit, move || {
            // Checked under the permit: a save that finished while this call
            // waited is a password that exists.
            if if_unset && matches!(state.lock().stored, Stored::Set(_)) {
                return SetOutcome::AlreadySet;
            }
            store_blocking(&state, &file, &new, false)
        })
        .await
        .unwrap_or(SetOutcome::Failed(AuthError::Task))
    }

    /// Sets the password through a setup link and signs that browser in. The
    /// link is used up only once the password is saved, so a refused password
    /// can be retried with the same link.
    pub(crate) async fn set_with_setup_token(
        &self,
        token: &str,
        new: Zeroizing<String>,
    ) -> SetOutcome {
        let wanted = digest(token);
        if !setup_token_valid(&mut self.state.lock(), &wanted) {
            return SetOutcome::NotAuthorized;
        }
        if let Err(problem) = check_new_password(&new) {
            return SetOutcome::Rejected(problem);
        }
        let Ok(permit) = Arc::clone(&self.hashing).try_acquire_owned() else {
            return SetOutcome::Wait(FIRST_WAIT);
        };
        let state = Arc::clone(&self.state);
        let file = self.file.clone();
        self.exclusive(permit, move || {
            // Again under the permit: a second request with the same link,
            // queued behind the first, finds it used up.
            if !setup_token_valid(&mut state.lock(), &wanted) {
                return SetOutcome::NotAuthorized;
            }
            store_blocking(&state, &file, &new, true)
        })
        .await
        .unwrap_or(SetOutcome::Failed(AuthError::Task))
    }

    /// Changes the password from a signed-in browser: the current password is
    /// checked (and counts toward the wait like a sign-in), the other sessions
    /// end, and this browser gets a fresh session.
    pub(crate) async fn change(
        &self,
        current: Zeroizing<String>,
        new: Zeroizing<String>,
    ) -> SetOutcome {
        if let Err(problem) = check_new_password(&new) {
            return SetOutcome::Rejected(problem);
        }
        {
            let state = self.state.lock();
            if let Some(wait) = state.throttle.wait(Instant::now()) {
                return SetOutcome::Wait(wait);
            }
            if stored_phc(&state.stored).is_err() {
                return SetOutcome::NotAuthorized;
            }
        }
        let Ok(permit) = Arc::clone(&self.hashing).try_acquire_owned() else {
            return SetOutcome::Wait(FIRST_WAIT);
        };
        let state = Arc::clone(&self.state);
        let file = self.file.clone();
        self.exclusive(permit, move || {
            let Ok(stored) = stored_phc(&state.lock().stored) else {
                return SetOutcome::NotAuthorized;
            };
            match verify_blocking(&stored, &current) {
                Ok(true) => store_blocking(&state, &file, &new, true),
                Ok(false) => {
                    state.lock().throttle.failed(Instant::now());
                    SetOutcome::NotAuthorized
                }
                Err(err) => SetOutcome::Failed(err),
            }
        })
        .await
        .unwrap_or(SetOutcome::Failed(AuthError::Task))
    }

    /// Runs `work` on the blocking pool holding the hashing permit to the end.
    /// A blocking task finishes even when the request that started it is
    /// dropped (a closed tab, an HTTP/2 reset), so a verdict, a saved file and
    /// the in-memory swap never come apart, and the permit bounds the running
    /// hashes, not the waiting requests.
    async fn exclusive<R, F>(
        &self,
        permit: tokio::sync::OwnedSemaphorePermit,
        work: F,
    ) -> Result<R, AuthError>
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| AuthError::Task)
    }
}

/// The stored hash, or why the browser cannot sign in.
fn stored_phc(stored: &Stored) -> Result<String, SignInUnavailable> {
    match stored {
        Stored::Set(phc) => Ok(phc.clone()),
        Stored::Unset => Err(SignInUnavailable::NoPassword),
        Stored::Invalid => Err(SignInUnavailable::PasswordFileInvalid),
    }
}

fn setup_token_valid(state: &mut State, wanted: &TokenDigest) -> bool {
    match &state.setup {
        Some(setup) if Instant::now() >= setup.expires => {
            state.setup = None;
            false
        }
        Some(setup) => setup.digest == *wanted,
        None => false,
    }
}

/// Hashes, writes the file, then swaps the in-memory hash, ends every session
/// and voids any setup link. The session token is made before the write, so
/// nothing can fail between the file and memory. A failed write changes
/// nothing. Runs under the hashing permit (see [`AdminAuth::exclusive`]).
fn store_blocking(state: &Mutex<State>, file: &Path, new: &str, sign_in: bool) -> SetOutcome {
    let token = if sign_in {
        match new_token() {
            Ok(token) => Some(token),
            Err(err) => return SetOutcome::Failed(err),
        }
    } else {
        None
    };
    let phc = match hash_blocking(new) {
        Ok(phc) => phc,
        Err(err) => return SetOutcome::Failed(err),
    };
    if let Err(err) = write_private_atomic(file, format!("{phc}\n").as_bytes()) {
        return SetOutcome::Failed(AuthError::Write(err));
    }
    let mut state = state.lock();
    state.stored = Stored::Set(phc);
    state.sessions.live.clear();
    // A link made before this password must not replace it later.
    state.setup = None;
    state.throttle.succeeded();
    if let Some(token) = &token {
        state.sessions.insert(digest(token), Instant::now());
    }
    SetOutcome::Saved(token)
}

#[cfg(test)]
mod tests {
    use super::{
        check_new_password, digest, parse_stored, AdminAuth, LoginOutcome, PasswordProblem,
        SetOutcome, SignInUnavailable, Stored, Throttle, AUTH_FILE, MAX_SESSIONS, SESSION_IDLE,
        SESSION_MAX, SETUP_TOKEN_LIFETIME,
    };
    use std::time::Duration;
    use tokio::time::Instant;
    use zeroize::Zeroizing;

    const GOOD: &str = "violet kettle under the stairs";
    const OTHER: &str = "a second long enough passphrase";

    fn pw(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_owned())
    }

    fn temp() -> tempfile::TempDir {
        match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("{err}"),
        }
    }

    async fn with_password(dir: &std::path::Path) -> AdminAuth {
        let auth = AdminAuth::load(dir);
        assert!(matches!(
            auth.set_local(pw(GOOD), false).await,
            SetOutcome::Saved(None)
        ));
        auth
    }

    fn signed_in(outcome: LoginOutcome) -> Zeroizing<String> {
        match outcome {
            LoginOutcome::SignedIn(token) => token,
            other => panic!("expected a session, got {other:?}"),
        }
    }

    #[test]
    fn the_password_rule_is_length_and_the_common_list_only() {
        assert_eq!(
            check_new_password("fourteen chars"),
            Err(PasswordProblem::TooShort)
        );
        assert_eq!(
            check_new_password(&"x".repeat(129)),
            Err(PasswordProblem::TooLong)
        );
        assert_eq!(check_new_password("fifteen chars!!"), Ok(()));
        // Scalar values, not bytes: 14 Cyrillic letters (28 bytes) are short.
        assert_eq!(check_new_password("пароль-для-сервера"), Ok(()));
        assert_eq!(
            check_new_password(&"ї".repeat(14)),
            Err(PasswordProblem::TooShort)
        );
        assert_eq!(
            check_new_password("Correct Horse Battery Staple"),
            Err(PasswordProblem::Common)
        );
        assert_eq!(
            check_new_password("123412341234123"),
            Err(PasswordProblem::Common)
        );
        assert_eq!(check_new_password("no digits or caps needed"), Ok(()));
    }

    #[test]
    fn every_listed_common_password_is_long_enough_to_matter() {
        for line in super::COMMON_PASSWORDS
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            assert!(line.chars().count() >= super::MIN_PASSWORD_CHARS, "{line}");
            assert_eq!(line, line.to_lowercase(), "{line}");
        }
    }

    #[test]
    fn a_stored_hash_is_ours_only_with_our_parameters() {
        let Ok(phc) = super::hash_blocking(GOOD) else {
            panic!("hash");
        };
        assert!(matches!(parse_stored(&format!("{phc}\n")), Stored::Set(_)));
        // A file asking for 4 GiB must never be verified with.
        let greedy = phc.replace("m=65536", "m=4194304");
        assert!(matches!(parse_stored(&greedy), Stored::Invalid));
        let argon2i = phc.replace("$argon2id$", "$argon2i$");
        assert!(matches!(parse_stored(&argon2i), Stored::Invalid));
        assert!(matches!(parse_stored("not a hash"), Stored::Invalid));
        assert!(matches!(parse_stored(""), Stored::Invalid));
    }

    #[tokio::test]
    async fn no_file_means_no_password_and_a_bad_file_is_not_that() {
        let dir = temp();
        let auth = AdminAuth::load(dir.path());
        assert_eq!(auth.unavailable(), Some(SignInUnavailable::NoPassword));
        assert!(matches!(
            auth.login(pw(GOOD)).await,
            LoginOutcome::Unavailable(SignInUnavailable::NoPassword)
        ));
        if let Err(err) = std::fs::write(dir.path().join(AUTH_FILE), "garbage") {
            panic!("{err}");
        }
        let auth = AdminAuth::load(dir.path());
        assert_eq!(
            auth.unavailable(),
            Some(SignInUnavailable::PasswordFileInvalid)
        );
        // Setting it locally replaces the bad file.
        assert!(matches!(
            auth.set_local(pw(GOOD), true).await,
            SetOutcome::Saved(None)
        ));
        assert_eq!(auth.unavailable(), None);
    }

    #[tokio::test]
    async fn the_password_survives_a_restart_and_only_it_signs_in() {
        let dir = temp();
        drop(with_password(dir.path()).await);
        let Ok(text) = std::fs::read_to_string(dir.path().join(AUTH_FILE)) else {
            panic!("no file");
        };
        assert!(!text.contains(GOOD));
        let auth = AdminAuth::load(dir.path());
        assert!(matches!(
            auth.login(pw(OTHER)).await,
            LoginOutcome::WrongPassword
        ));
        let token = signed_in(auth.login(pw(GOOD)).await);
        assert_eq!(token.len(), 43);
        assert!(auth.session(&token, false).is_some());
        assert!(auth.session("not a token", false).is_none());
    }

    #[tokio::test]
    async fn if_unset_never_replaces_a_password() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        assert!(matches!(
            auth.set_local(pw(OTHER), true).await,
            SetOutcome::AlreadySet
        ));
        assert!(matches!(
            auth.login(pw(GOOD)).await,
            LoginOutcome::SignedIn(_)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_end_on_idle_and_on_the_hard_limit_and_reads_do_not_extend() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let token = signed_in(auth.login(pw(GOOD)).await);
        tokio::time::advance(SESSION_IDLE.saturating_sub(Duration::from_secs(1))).await;
        // A read does not count: one more second and the session is idle.
        assert!(auth.session(&token, false).is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(auth.session(&token, false).is_none());

        let token = signed_in(auth.login(pw(GOOD)).await);
        let mut held = Duration::ZERO;
        while held + SESSION_IDLE / 2 < SESSION_MAX {
            tokio::time::advance(SESSION_IDLE / 2).await;
            held += SESSION_IDLE / 2;
            assert!(auth.session(&token, true).is_some(), "at {held:?}");
        }
        tokio::time::advance(SESSION_MAX.saturating_sub(held)).await;
        assert!(auth.session(&token, true).is_none());
    }

    #[tokio::test]
    async fn the_ninth_sign_in_ends_the_oldest() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let mut tokens = Vec::new();
        for _ in 0..=MAX_SESSIONS {
            tokens.push(signed_in(auth.login(pw(GOOD)).await));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(auth.session(&tokens[0], false).is_none());
        assert!(tokens[1..].iter().all(|t| auth.session(t, false).is_some()));
        assert_eq!(auth.state.lock().sessions.live.len(), MAX_SESSIONS);
    }

    #[test]
    fn the_wait_starts_after_five_failures_and_stops_at_a_minute() {
        let now = Instant::now();
        let mut throttle = Throttle::default();
        for _ in 0..4 {
            throttle.failed(now);
            assert_eq!(throttle.wait(now), None);
        }
        let waits: Vec<_> = (0..9)
            .map(|_| {
                throttle.failed(now);
                throttle.wait(now).map(|d| d.as_secs())
            })
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60, 60].map(Some).to_vec());
        assert_eq!(throttle.wait(now + Duration::from_secs(60)), None);
        throttle.succeeded();
        assert_eq!(throttle.wait(now), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_sign_in_is_refused_without_hashing_and_the_socket_is_exempt() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        for _ in 0..5 {
            assert!(matches!(
                auth.login(pw(OTHER)).await,
                LoginOutcome::WrongPassword
            ));
        }
        // Even the right password waits: no hash runs while waiting.
        assert!(matches!(auth.login(pw(GOOD)).await, LoginOutcome::Wait(_)));
        assert!(matches!(
            auth.set_local(pw(OTHER), false).await,
            SetOutcome::Saved(None)
        ));
        // A locally set password also clears the wait.
        signed_in(auth.login(pw(OTHER)).await);
    }

    #[tokio::test]
    async fn a_running_hash_turns_a_second_sign_in_away() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let held = match std::sync::Arc::clone(&auth.hashing).try_acquire_owned() {
            Ok(permit) => permit,
            Err(err) => panic!("{err}"),
        };
        assert!(matches!(auth.login(pw(GOOD)).await, LoginOutcome::Wait(_)));
        drop(held);
        signed_in(auth.login(pw(GOOD)).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_setup_link_is_one_use_expires_and_survives_a_refused_password() {
        let dir = temp();
        let auth = AdminAuth::load(dir.path());
        let Ok(token) = auth.issue_setup_token() else {
            panic!("token");
        };
        assert!(matches!(
            auth.set_with_setup_token("wrong", pw(GOOD)).await,
            SetOutcome::NotAuthorized
        ));
        assert!(matches!(
            auth.set_with_setup_token(&token, pw("short")).await,
            SetOutcome::Rejected(PasswordProblem::TooShort)
        ));
        let session = match auth.set_with_setup_token(&token, pw(GOOD)).await {
            SetOutcome::Saved(Some(session)) => session,
            other => panic!("{other:?}"),
        };
        assert!(auth.session(&session, false).is_some());
        assert!(matches!(
            auth.set_with_setup_token(&token, pw(OTHER)).await,
            SetOutcome::NotAuthorized
        ));

        let Ok(late) = auth.issue_setup_token() else {
            panic!("token");
        };
        tokio::time::advance(SETUP_TOKEN_LIFETIME).await;
        assert!(matches!(
            auth.set_with_setup_token(&late, pw(OTHER)).await,
            SetOutcome::NotAuthorized
        ));
        // The password from the used link is still the one.
        signed_in(auth.login(pw(GOOD)).await);
    }

    #[tokio::test]
    async fn a_change_needs_the_current_password_and_ends_the_other_sessions() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let other = signed_in(auth.login(pw(GOOD)).await);
        assert!(matches!(
            auth.change(pw(OTHER), pw(OTHER)).await,
            SetOutcome::NotAuthorized
        ));
        assert!(auth.session(&other, false).is_some());
        let mine = match auth.change(pw(GOOD), pw(OTHER)).await {
            SetOutcome::Saved(Some(token)) => token,
            x => panic!("{x:?}"),
        };
        assert!(auth.session(&other, false).is_none());
        assert!(auth.session(&mine, false).is_some());
        assert!(matches!(
            auth.login(pw(GOOD)).await,
            LoginOutcome::WrongPassword
        ));
    }

    #[tokio::test]
    async fn logout_and_a_local_reset_end_sessions() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let a = signed_in(auth.login(pw(GOOD)).await);
        let b = signed_in(auth.login(pw(GOOD)).await);
        let Some(key) = auth.session(&a, false) else {
            panic!("no session");
        };
        auth.logout(key);
        assert!(!auth.alive(key));
        assert!(auth.session(&b, false).is_some());
        assert!(matches!(
            auth.set_local(pw(OTHER), false).await,
            SetOutcome::Saved(None)
        ));
        assert!(auth.session(&b, false).is_none());
        assert_eq!(key.tag().as_str().len(), 8);
        assert_eq!(digest("x"), digest("x"));
    }

    #[tokio::test]
    async fn a_failed_write_leaves_the_old_password() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        // A directory where the temp file must go makes the write fail.
        if let Err(err) = std::fs::create_dir(dir.path().join(format!("{AUTH_FILE}.tmp"))) {
            panic!("{err}");
        }
        assert!(matches!(
            auth.set_local(pw(OTHER), false).await,
            SetOutcome::Failed(super::AuthError::Write(_))
        ));
        signed_in(auth.login(pw(GOOD)).await);
    }
    // A request dropped mid-change (a closed tab, an HTTP/2 reset) still
    // finishes the change: file, in-memory hash and sessions never disagree.
    #[tokio::test]
    async fn a_dropped_change_still_finishes_and_ends_the_other_sessions() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let other = signed_in(auth.login(pw(GOOD)).await);
        // Polled at least once, then dropped long before argon2 is done.
        let _ =
            tokio::time::timeout(Duration::from_millis(1), auth.change(pw(GOOD), pw(OTHER))).await;
        match std::sync::Arc::clone(&auth.hashing).acquire_owned().await {
            Ok(permit) => drop(permit),
            Err(err) => panic!("{err}"),
        }
        assert!(
            auth.session(&other, false).is_none(),
            "the other session ended"
        );
        assert!(matches!(
            auth.login(pw(GOOD)).await,
            LoginOutcome::WrongPassword
        ));
        signed_in(auth.login(pw(OTHER)).await);
        let restarted = AdminAuth::load(dir.path());
        signed_in(restarted.login(pw(OTHER)).await);
    }

    #[tokio::test]
    async fn a_new_password_voids_an_earlier_setup_link() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let token = match auth.issue_setup_token() {
            Ok(token) => token,
            Err(err) => panic!("{err:?}"),
        };
        assert!(matches!(
            auth.set_local(pw(OTHER), false).await,
            SetOutcome::Saved(None)
        ));
        assert!(matches!(
            auth.set_with_setup_token(&token, pw(GOOD)).await,
            SetOutcome::NotAuthorized
        ));
    }

    // `--if-unset` is decided once the call holds the hashing slot: a save
    // that finished while it waited is a password that exists.
    #[tokio::test]
    async fn if_unset_sees_a_password_saved_while_it_waited() {
        let dir = temp();
        let auth = std::sync::Arc::new(AdminAuth::load(dir.path()));
        let held = match std::sync::Arc::clone(&auth.hashing).try_acquire_owned() {
            Ok(permit) => permit,
            Err(err) => panic!("{err}"),
        };
        let queued = {
            let auth = std::sync::Arc::clone(&auth);
            tokio::spawn(async move { auth.set_local(pw(OTHER), true).await })
        };
        tokio::task::yield_now().await;
        let phc = match super::hash_blocking(GOOD) {
            Ok(phc) => phc,
            Err(err) => panic!("{err:?}"),
        };
        auth.state.lock().stored = Stored::Set(phc);
        drop(held);
        match queued.await {
            Ok(SetOutcome::AlreadySet) => {}
            Ok(other) => panic!("expected AlreadySet, got {other:?}"),
            Err(err) => panic!("{err}"),
        }
    }

    #[tokio::test]
    async fn debug_output_never_shows_a_token_or_the_hash() {
        let dir = temp();
        let auth = with_password(dir.path()).await;
        let token = signed_in(auth.login(pw(GOOD)).await);
        let stored = std::fs::read_to_string(dir.path().join(AUTH_FILE)).unwrap_or_default();
        let phc = stored.trim();
        assert!(!phc.is_empty());
        let shown = [
            format!("{:?}", LoginOutcome::SignedIn(token.clone())),
            format!("{:?}", SetOutcome::Saved(Some(token.clone()))),
            format!("{:?}", Stored::Set(phc.to_owned())),
            format!("{auth:?}"),
        ];
        // Cases by index: a failure message must not print what it checked.
        for (case, text) in shown.iter().enumerate() {
            assert!(
                !text.contains(token.as_str()),
                "case {case} shows the token"
            );
            assert!(!text.contains(phc), "case {case} shows the hash");
        }
    }
}
