//! ARCH-10 (wave 15): when a background updater's *first* cycle is due.
//! Every updater used to refresh the moment the service started, so each
//! restart re-downloaded files fetched minutes earlier. A file's mtime is
//! already its "last success" timestamp (`paths::write_atomic` only runs after
//! a verified fetch), so the first cycle waits out whatever is left of the
//! interval instead — `jobs::park_until_due` with the age from here (T-318:
//! the interval is live, so this returns the age, not the delay).

use std::path::Path;
use std::time::{Duration, SystemTime};

/// How old the last success is. [`Duration::MAX`] — refresh now — when there
/// is none, or when it lies in the future (the clock moved back, so its age
/// is unknown).
pub(crate) fn last_success_age(now: SystemTime, last_success: Option<SystemTime>) -> Duration {
    match last_success.map(|last| now.duration_since(last)) {
        Some(Ok(age)) => age,
        _ => Duration::MAX,
    }
}

/// The oldest mtime across `paths` — the set is only as fresh as its stalest
/// member. `None` when any file is missing or unreadable, or the set is empty.
pub(crate) fn oldest_mtime<P: AsRef<Path>>(
    paths: impl IntoIterator<Item = P>,
) -> Option<SystemTime> {
    let mut oldest: Option<SystemTime> = None;
    for path in paths {
        let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
        oldest = Some(oldest.map_or(modified, |o| o.min(modified)));
    }
    oldest
}

#[cfg(test)]
mod tests {
    use super::{last_success_age, oldest_mtime};
    use std::time::{Duration, SystemTime};

    const DAY: Duration = Duration::from_hours(24);

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn no_last_success_is_infinitely_old() {
        assert_eq!(last_success_age(at(1_000_000), None), Duration::MAX);
    }

    #[test]
    fn the_age_is_the_time_since_the_last_success() {
        let now = at(1_000_000);
        assert_eq!(
            last_success_age(now, Some(now - Duration::from_hours(1))),
            Duration::from_hours(1)
        );
        assert_eq!(last_success_age(now, Some(now)), Duration::ZERO);
        assert_eq!(last_success_age(now, Some(now - DAY)), DAY);
    }

    #[test]
    fn an_mtime_in_the_future_counts_as_infinitely_old() {
        let now = at(1_000_000);
        assert_eq!(
            last_success_age(now, Some(now + Duration::from_secs(60))),
            Duration::MAX,
            "a clock that moved back leaves the file's age unknown"
        );
    }

    #[test]
    fn oldest_mtime_is_none_when_any_file_is_missing_or_the_set_is_empty() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let present = dir.path().join("a.txt");
        if let Err(err) = std::fs::write(&present, "x") {
            panic!("write: {err}");
        }
        assert!(oldest_mtime([&present]).is_some());
        assert!(oldest_mtime([present.clone(), dir.path().join("missing.txt")]).is_none());
        assert!(oldest_mtime(Vec::<std::path::PathBuf>::new()).is_none());
    }

    #[test]
    fn oldest_mtime_picks_the_stalest_file() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let old = dir.path().join("old.txt");
        let new = dir.path().join("new.txt");
        for path in [&old, &new] {
            if let Err(err) = std::fs::write(path, "x") {
                panic!("write: {err}");
            }
        }
        let stale = SystemTime::now() - Duration::from_hours(30);
        let Ok(file) = std::fs::File::options().write(true).open(&old) else {
            panic!("open");
        };
        if let Err(err) = file.set_modified(stale) {
            panic!("set_modified: {err}");
        }
        drop(file);
        let Some(oldest) = oldest_mtime([&new, &old]) else {
            panic!("both files exist");
        };
        let Ok(age) = SystemTime::now().duration_since(oldest) else {
            panic!("oldest is in the past");
        };
        assert!(age >= Duration::from_hours(29), "got {age:?}");
    }
}
