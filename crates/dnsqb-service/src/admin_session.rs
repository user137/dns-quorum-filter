//! Session tokens shared by both editions' admin sign-in: the server's
//! password sessions (T-305 batch 5b, `admin_auth`) and the desktop's
//! tray-issued sessions (T-307, `desktop_auth`). A token is 32 random bytes;
//! only its SHA-256 is ever kept, so a memory dump of the session table signs
//! nobody in.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// SHA-256 of a token: the only form a session or setup token is kept in.
pub(crate) type TokenDigest = [u8; 32];

/// Comparing digests, never the tokens themselves, also keeps a comparison's
/// timing from telling a caller how much of a token it guessed.
pub(crate) fn digest(token: &str) -> TokenDigest {
    Sha256::digest(token.as_bytes()).into()
}

/// The first 8 hex digits of a session's digest: enough to tell sessions
/// apart in the audit log, useless for signing in.
#[cfg(feature = "server")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionTag(String);

#[cfg(feature = "server")]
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
    pub(crate) fn from_digest(digest: TokenDigest) -> Self {
        Self(digest)
    }

    pub(crate) fn digest(&self) -> &TokenDigest {
        &self.0
    }

    #[cfg(feature = "server")]
    pub(crate) fn tag(&self) -> SessionTag {
        SessionTag::of(&self.0)
    }
}

/// Encodes 32 token bytes the way every token here is written:
/// base64url without padding (43 characters).
pub(crate) fn encode_token(bytes: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes))
}

/// A random 32-byte token, base64url without padding (43 characters).
///
/// # Errors
///
/// The OS random number generator failed; never a weaker fallback token.
pub(crate) fn new_token() -> Result<Zeroizing<String>, getrandom::Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut())?;
    Ok(encode_token(&bytes))
}

#[cfg(test)]
mod tests {
    use super::new_token;
    #[cfg(feature = "server")]
    use super::{digest, SessionKey};

    #[test]
    fn tokens_are_43_url_safe_characters_and_differ() {
        let (Ok(a), Ok(b)) = (new_token(), new_token()) else {
            panic!("rng");
        };
        assert_eq!(a.len(), 43);
        assert!(a
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
        assert_ne!(*a, *b);
    }

    #[cfg(feature = "server")]
    #[test]
    fn a_tag_is_eight_hex_digits_of_the_digest() {
        let key = SessionKey::from_digest(digest("x"));
        assert_eq!(key.tag().as_str().len(), 8);
        assert_eq!(key.tag(), SessionKey::from_digest(digest("x")).tag());
    }
}
