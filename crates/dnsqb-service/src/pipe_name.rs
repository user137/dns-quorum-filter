//! Random per-start names for this app's named pipes (T-305 7b, T-308). A pipe
//! name is not a secret - anyone can list `\\.\pipe\` - but a name drawn after
//! the server's first instance exists cannot be taken first by another
//! account, and a name read back from a file is accepted only in this shape.

use std::io;

/// Hex digits after the prefix: 16 random bytes.
const SUFFIX_LEN: usize = 32;

/// `prefix` and 32 lowercase hex digits; anything else read from a name file
/// is not ours.
pub(crate) fn is_valid(prefix: &str, name: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == SUFFIX_LEN
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// A fresh name under `prefix`.
///
/// # Errors
///
/// The RNG.
pub(crate) fn random(prefix: &str) -> io::Result<String> {
    use std::fmt::Write as _;
    let mut bytes = [0u8; SUFFIX_LEN / 2];
    getrandom::fill(&mut bytes).map_err(|err| io::Error::other(err.to_string()))?;
    Ok(bytes.iter().fold(String::from(prefix), |mut name, byte| {
        // Writing to a `String` cannot fail.
        let _ = write!(name, "{byte:02x}");
        name
    }))
}

#[cfg(test)]
mod tests {
    use super::{is_valid, random};

    const PREFIX: &str = r"\\.\pipe\dnsqb-test-";

    #[test]
    fn only_the_prefix_and_32_lowercase_hex_digits_are_a_name() {
        let name = random(PREFIX).unwrap_or_default();
        assert!(is_valid(PREFIX, &name), "{name}");
        assert_ne!(name, random(PREFIX).unwrap_or_default());
        let hex = "0123456789abcdef0123456789abcdef";
        assert!(is_valid(PREFIX, &format!("{PREFIX}{hex}")));
        for bad in [
            String::new(),
            format!("{PREFIX}{}", &hex[1..]),
            format!("{PREFIX}{hex}0"),
            format!("{PREFIX}{}", hex.to_uppercase()),
            format!(r"\\server\pipe\dnsqb-test-{hex}"),
            format!(r"\\.\pipe\other-{hex}"),
            format!(r"{PREFIX}{hex}\.."),
        ] {
            assert!(!is_valid(PREFIX, &bad), "{bad}");
        }
    }
}
