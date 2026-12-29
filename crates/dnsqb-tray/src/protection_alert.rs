//! T-322: one dialog when protection is lost while nobody is looking at the
//! settings page — the service stopped for good, or the certificate stopped
//! being trusted after it was. A per-event notice, not a standing banner
//! (SPEC.md §8.1, "an always-on warning is no warning"): each episode alerts
//! once and re-arms only after recovery.

use crate::status::TrayStatus;
use std::time::{Duration, Instant};

/// What the dialog is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionAlert {
    ServiceStopped,
    CertNoLongerTrusted,
}

/// A certificate change the user started from the tray (install, remove,
/// re-issue, the wizard) is not news to them; within this window an
/// untrusted reading is taken as theirs.
const USER_CERT_CHANGE_WINDOW: Duration = Duration::from_secs(600);

/// A stopped reading must last this long before it alerts: a click on the
/// Start tile while the service is given up asks the watcher to retry, and
/// the watcher acts only on its next 5 s tick — until then the tray still
/// reads the old "gave up" state.
const STOPPED_DWELL: Duration = Duration::from_secs(12);

static USER_CERT_CHANGE_AT: parking_lot::Mutex<Option<Instant>> = parking_lot::Mutex::new(None);

/// Called when a tray certificate action starts.
pub fn note_user_cert_change() {
    *USER_CERT_CHANGE_AT.lock() = Some(Instant::now());
}

fn user_cert_change_at() -> Option<Instant> {
    *USER_CERT_CHANGE_AT.lock()
}

/// The event loop's memory of what it already alerted about.
#[derive(Debug, Default)]
pub struct AlertLatch {
    stopped_since: Option<Instant>,
    stopped_shown: bool,
    seen_trusted: bool,
    cert_episode_done: bool,
}

impl AlertLatch {
    /// One event-loop tick. `trust` is `None` until `certutil` has answered;
    /// `removing` is true while «Повністю видалити» runs.
    pub fn observe(
        &mut self,
        status: TrayStatus,
        trust: Option<bool>,
        removing: bool,
    ) -> Option<ProtectionAlert> {
        self.observe_at(
            status,
            trust,
            removing,
            Instant::now(),
            user_cert_change_at(),
        )
    }

    fn observe_at(
        &mut self,
        status: TrayStatus,
        trust: Option<bool>,
        removing: bool,
        now: Instant,
        user_change: Option<Instant>,
    ) -> Option<ProtectionAlert> {
        let stopped = matches!(
            status,
            TrayStatus::ServiceGaveUp | TrayStatus::ServiceStartupFailed(_)
        );
        // `Unreachable` neither ends nor starts an episode: a stale watchdog
        // file (after sleep, a starved watcher) shows a given-up service as
        // merely unreachable for a poll or two.
        if stopped {
            self.stopped_since.get_or_insert(now);
        } else if status != TrayStatus::Unreachable {
            self.stopped_since = None;
            self.stopped_shown = false;
        }
        match trust {
            Some(true) => {
                self.seen_trusted = true;
                self.cert_episode_done = false;
            }
            Some(false) if self.seen_trusted && !self.cert_episode_done => {
                self.cert_episode_done = true;
                let theirs = removing
                    || user_change.is_some_and(|at| {
                        now.saturating_duration_since(at) < USER_CERT_CHANGE_WINDOW
                    });
                if !theirs {
                    return Some(ProtectionAlert::CertNoLongerTrusted);
                }
            }
            Some(false) | None => {}
        }
        let dwelt = self
            .stopped_since
            .is_some_and(|since| now.saturating_duration_since(since) >= STOPPED_DWELL);
        if stopped && dwelt && !self.stopped_shown && !removing {
            self.stopped_shown = true;
            return Some(ProtectionAlert::ServiceStopped);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnsqb_service::StartupFailure;

    fn tick(
        latch: &mut AlertLatch,
        status: TrayStatus,
        trust: Option<bool>,
    ) -> Option<ProtectionAlert> {
        latch.observe_at(status, trust, false, Instant::now(), None)
    }

    /// Stopped for longer than the dwell: the first tick starts the clock,
    /// the second is past it.
    fn stopped_for_long(
        latch: &mut AlertLatch,
        status: TrayStatus,
        start: Instant,
    ) -> Option<ProtectionAlert> {
        assert_eq!(
            latch.observe_at(status, Some(true), false, start, None),
            None
        );
        latch.observe_at(status, Some(true), false, start + STOPPED_DWELL, None)
    }

    #[test]
    fn a_stopped_service_alerts_once_per_episode() {
        let mut latch = AlertLatch::default();
        let t0 = Instant::now();
        assert_eq!(tick(&mut latch, TrayStatus::Unreachable, Some(true)), None);
        assert_eq!(
            stopped_for_long(&mut latch, TrayStatus::ServiceGaveUp, t0),
            Some(ProtectionAlert::ServiceStopped)
        );
        let t1 = t0 + STOPPED_DWELL * 2;
        assert_eq!(
            latch.observe_at(TrayStatus::ServiceGaveUp, Some(true), false, t1, None),
            None
        );
        assert_eq!(
            latch.observe_at(TrayStatus::ServiceRestarting, Some(true), false, t1, None),
            None
        );
        let failed = TrayStatus::ServiceStartupFailed(StartupFailure::ConfigInvalid);
        assert_eq!(
            stopped_for_long(&mut latch, failed, t1),
            Some(ProtectionAlert::ServiceStopped)
        );
    }

    #[test]
    fn a_tray_started_after_the_service_gave_up_alerts_once_the_dwell_passes() {
        let mut latch = AlertLatch::default();
        assert_eq!(
            stopped_for_long(&mut latch, TrayStatus::ServiceGaveUp, Instant::now()),
            Some(ProtectionAlert::ServiceStopped)
        );
    }

    // Review: the Start-tile retry — the tray starts, still reads "gave up",
    // and the watcher's retry begins within one 5 s tick.
    #[test]
    fn a_retry_that_starts_within_the_dwell_never_alerts() {
        let mut latch = AlertLatch::default();
        let t0 = Instant::now();
        let soon = t0 + Duration::from_secs(5);
        let later = t0 + STOPPED_DWELL * 2;
        assert_eq!(
            latch.observe_at(TrayStatus::ServiceGaveUp, None, false, t0, None),
            None
        );
        assert_eq!(
            latch.observe_at(TrayStatus::ServiceGaveUp, None, false, soon, None),
            None
        );
        assert_eq!(
            latch.observe_at(TrayStatus::ServiceRestarting, None, false, soon, None),
            None
        );
        assert_eq!(
            latch.observe_at(TrayStatus::Paused, None, false, later, None),
            None
        );
    }

    // Review: a stale watchdog file reads as `Unreachable` between two
    // "gave up" readings; that is the same episode.
    #[test]
    fn unreachable_between_gave_up_readings_does_not_alert_again() {
        let mut latch = AlertLatch::default();
        let t0 = Instant::now();
        assert_eq!(
            stopped_for_long(&mut latch, TrayStatus::ServiceGaveUp, t0),
            Some(ProtectionAlert::ServiceStopped)
        );
        let t1 = t0 + STOPPED_DWELL * 2;
        assert_eq!(
            latch.observe_at(TrayStatus::Unreachable, Some(true), false, t1, None),
            None
        );
        let t2 = t1 + STOPPED_DWELL;
        assert_eq!(
            latch.observe_at(TrayStatus::ServiceGaveUp, Some(true), false, t2, None),
            None
        );
    }

    #[test]
    fn restarting_offline_or_paused_never_alert() {
        let mut latch = AlertLatch::default();
        for status in [
            TrayStatus::ServiceRestarting,
            TrayStatus::Offline,
            TrayStatus::Paused,
            TrayStatus::Unreachable,
        ] {
            assert_eq!(tick(&mut latch, status, Some(true)), None);
        }
    }

    #[test]
    fn a_certificate_that_was_never_trusted_does_not_alert() {
        let mut latch = AlertLatch::default();
        assert_eq!(tick(&mut latch, TrayStatus::Paused, None), None);
        assert_eq!(tick(&mut latch, TrayStatus::Paused, Some(false)), None);
    }

    #[test]
    fn losing_trust_alerts_once_and_rearms_after_it_returns() {
        let mut latch = AlertLatch::default();
        assert_eq!(tick(&mut latch, TrayStatus::Paused, Some(true)), None);
        assert_eq!(
            tick(&mut latch, TrayStatus::Paused, Some(false)),
            Some(ProtectionAlert::CertNoLongerTrusted)
        );
        assert_eq!(tick(&mut latch, TrayStatus::Paused, Some(false)), None);
        assert_eq!(tick(&mut latch, TrayStatus::Paused, Some(true)), None);
        assert_eq!(
            tick(&mut latch, TrayStatus::Paused, Some(false)),
            Some(ProtectionAlert::CertNoLongerTrusted)
        );
    }

    #[test]
    fn a_removal_the_user_started_is_not_reported_even_after_the_window() {
        let mut latch = AlertLatch::default();
        let start = Instant::now();
        assert_eq!(
            latch.observe_at(TrayStatus::Paused, Some(true), false, start, None),
            None
        );
        assert_eq!(
            latch.observe_at(TrayStatus::Paused, Some(false), false, start, Some(start)),
            None
        );
        let later = start + USER_CERT_CHANGE_WINDOW + Duration::from_secs(1);
        assert_eq!(
            latch.observe_at(TrayStatus::Paused, Some(false), false, later, Some(start)),
            None
        );
    }

    #[test]
    fn an_old_user_change_does_not_hide_a_later_loss() {
        let mut latch = AlertLatch::default();
        let start = Instant::now();
        let later = start + USER_CERT_CHANGE_WINDOW;
        assert_eq!(
            latch.observe_at(TrayStatus::Paused, Some(true), false, later, Some(start)),
            None
        );
        assert_eq!(
            latch.observe_at(TrayStatus::Paused, Some(false), false, later, Some(start)),
            Some(ProtectionAlert::CertNoLongerTrusted)
        );
    }

    #[test]
    fn nothing_alerts_while_everything_is_being_removed() {
        let mut latch = AlertLatch::default();
        let t0 = Instant::now();
        let gave_up = TrayStatus::ServiceGaveUp;
        assert_eq!(
            latch.observe_at(TrayStatus::Paused, Some(true), true, t0, None),
            None
        );
        assert_eq!(latch.observe_at(gave_up, Some(false), true, t0, None), None);
        assert_eq!(
            latch.observe_at(gave_up, Some(false), true, t0 + STOPPED_DWELL, None),
            None
        );
    }
}
