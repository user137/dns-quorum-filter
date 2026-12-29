//! T-230/T-318: the background tasks this service runs, and how often — the
//! list behind `GET /admin/jobs` and the `/admin/ui` card, and the live
//! intervals (`[jobs]`, `POST /admin/jobs`) of the tasks that may change.
//!
//! A task is listed only once `orchestrate::spawn_job` started it, so a run
//! without an app-data directory, a supervised server, or a Windows service
//! shows just what it really runs. Each fixed schedule comes from the module's
//! own interval constant, so the list cannot drift from the code.
//!
//! T-318: a [`Tunable`] task's interval is live — `[jobs]` in
//! `resolver_config.toml`, `POST /admin/jobs` — and its loop sleeps through
//! [`sleep_until_due`], which notices a change mid-sleep.

use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

/// One kind of background task. Declaration order is the order shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum JobId {
    ReachabilityProber,
    GeoipUpdater,
    TopnUpdater,
    BlocklistUpdater,
    QueryLogPersister,
    CachePersister,
    ZoneRemovalPersister,
    PersonalZoneTask,
    PauseWatch,
    CertTrustWatch,
    #[cfg(windows)]
    HeartbeatPipe,
    #[cfg(windows)]
    HeartbeatTouch,
    #[cfg(windows)]
    ServiceToWatcherWatchdog,
    StatusSampler,
}

/// How often a task wakes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobSchedule {
    Every(Duration),
    /// `idle` while all is well, `recheck` while something is failing.
    Adaptive {
        idle: Duration,
        recheck: Duration,
    },
    /// Wakes only when a peer asks.
    // Only the Windows heartbeat pipe has this schedule.
    #[cfg_attr(not(windows), allow(dead_code))]
    OnDemand,
}

/// A setting that has to be on for a task to do anything; the task itself
/// runs regardless and re-reads the setting each cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum JobFeature {
    QueryLogPersist,
    RatingFilter,
    BlocklistBundles,
    PersonalZone,
}

/// T-318: a task whose interval the user may change. The others stay fixed:
/// the pause poll (the tray menu's response time), the page's live updates,
/// the watchdog channels (SPEC.md §7's 2-of-3 vote), the certificate-trust
/// poll (the page and the self-test read its cached answer) and the
/// reachability recheck while something fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tunable {
    ReachabilityIdle,
    GeoipUpdater,
    TopnUpdater,
    BlocklistUpdater,
    QueryLogPersister,
    CachePersister,
    ZoneRemovalPersister,
    PersonalZoneTask,
}

/// The bounds a [`Tunable`] interval must stay within, both ends inclusive,
/// and the values the page offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IntervalRange {
    pub(crate) min: Duration,
    pub(crate) max: Duration,
    pub(crate) default: Duration,
    pub(crate) choices: &'static [Duration],
}

const DAY: Duration = Duration::from_hours(24);
/// The updaters only ever go less often: their sources publish at most daily,
/// and a shorter interval would mean more requests to third parties.
const UPDATE_CHOICES: &[Duration] = &[
    DAY,
    Duration::from_hours(48),
    Duration::from_hours(72),
    Duration::from_hours(168),
];
const FLUSH_CHOICES: &[Duration] = &[
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_mins(1),
    Duration::from_mins(5),
    Duration::from_mins(15),
];
/// At most 5 minutes: the same cycle checks the reference DNS, which moves
/// to a backup after three failed cycles (`baseline_selector`).
const REACHABILITY_CHOICES: &[Duration] = &[
    Duration::from_mins(1),
    Duration::from_mins(2),
    Duration::from_mins(5),
];

impl Tunable {
    pub(crate) const ALL: [Self; 8] = [
        Self::ReachabilityIdle,
        Self::GeoipUpdater,
        Self::TopnUpdater,
        Self::BlocklistUpdater,
        Self::QueryLogPersister,
        Self::CachePersister,
        Self::ZoneRemovalPersister,
        Self::PersonalZoneTask,
    ];

    pub(crate) fn job(self) -> JobId {
        match self {
            Self::ReachabilityIdle => JobId::ReachabilityProber,
            Self::GeoipUpdater => JobId::GeoipUpdater,
            Self::TopnUpdater => JobId::TopnUpdater,
            Self::BlocklistUpdater => JobId::BlocklistUpdater,
            Self::QueryLogPersister => JobId::QueryLogPersister,
            Self::CachePersister => JobId::CachePersister,
            Self::ZoneRemovalPersister => JobId::ZoneRemovalPersister,
            Self::PersonalZoneTask => JobId::PersonalZoneTask,
        }
    }

    /// The `[jobs]` key in `resolver_config.toml`.
    pub(crate) fn config_key(self) -> &'static str {
        match self {
            Self::ReachabilityIdle => "reachability_idle_secs",
            Self::GeoipUpdater => "geoip_update_secs",
            Self::TopnUpdater => "topn_update_secs",
            Self::BlocklistUpdater => "blocklist_update_secs",
            Self::QueryLogPersister => "query_log_flush_secs",
            Self::CachePersister => "cache_flush_secs",
            Self::ZoneRemovalPersister => "zone_removal_flush_secs",
            Self::PersonalZoneTask => "personal_zone_secs",
        }
    }

    /// The one place the bounds live; the defaults are the modules' own
    /// constants.
    pub(crate) fn range(self) -> IntervalRange {
        let update = |default| IntervalRange {
            min: DAY,
            max: Duration::from_hours(168),
            default,
            choices: UPDATE_CHOICES,
        };
        let flush = |default| IntervalRange {
            min: Duration::from_secs(15),
            max: Duration::from_mins(15),
            default,
            choices: FLUSH_CHOICES,
        };
        match self {
            Self::ReachabilityIdle => IntervalRange {
                min: Duration::from_mins(1),
                max: Duration::from_mins(5),
                default: crate::reachability::IDLE_INTERVAL,
                choices: REACHABILITY_CHOICES,
            },
            Self::GeoipUpdater => update(crate::geoip_updater::GEOIP_CHECK_INTERVAL),
            Self::TopnUpdater => update(crate::topn_updater::TOPN_CHECK_INTERVAL),
            Self::BlocklistUpdater => update(crate::blocklist_updater::BLOCKLIST_CHECK_INTERVAL),
            Self::QueryLogPersister => flush(crate::log_persist::FLUSH_INTERVAL),
            Self::CachePersister => flush(crate::cache_persist::FLUSH_INTERVAL),
            Self::ZoneRemovalPersister => flush(crate::zone_removal_persist::FLUSH_INTERVAL),
            Self::PersonalZoneTask => flush(crate::personal_zone_persist::FLUSH_INTERVAL),
        }
    }

    /// `secs` as an interval, if it lies within [`Self::range`].
    pub(crate) fn checked(self, secs: u64) -> Option<Duration> {
        let range = self.range();
        let interval = Duration::from_secs(secs);
        (range.min <= interval && interval <= range.max).then_some(interval)
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// T-318: the live interval of every [`Tunable`] (`[jobs]` in
/// `resolver_config.toml`). `Default` is the modules' own constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobIntervals([Duration; Tunable::ALL.len()]);

impl Default for JobIntervals {
    fn default() -> Self {
        Self(Tunable::ALL.map(|tunable| tunable.range().default))
    }
}

impl JobIntervals {
    pub(crate) fn get(&self, tunable: Tunable) -> Duration {
        self.0[tunable.index()]
    }

    #[must_use]
    pub(crate) fn with(mut self, tunable: Tunable, interval: Duration) -> Self {
        self.0[tunable.index()] = interval;
        self
    }
}

impl JobId {
    pub(crate) fn tunable(self) -> Option<Tunable> {
        Tunable::ALL
            .into_iter()
            .find(|tunable| tunable.job() == self)
    }

    pub(crate) fn schedule(self, intervals: &JobIntervals) -> JobSchedule {
        match self {
            Self::ReachabilityProber => JobSchedule::Adaptive {
                idle: intervals.get(Tunable::ReachabilityIdle),
                recheck: crate::reachability::RECHECK_INTERVAL,
            },
            Self::GeoipUpdater => JobSchedule::Every(intervals.get(Tunable::GeoipUpdater)),
            Self::TopnUpdater => JobSchedule::Every(intervals.get(Tunable::TopnUpdater)),
            Self::BlocklistUpdater => JobSchedule::Every(intervals.get(Tunable::BlocklistUpdater)),
            Self::QueryLogPersister => {
                JobSchedule::Every(intervals.get(Tunable::QueryLogPersister))
            }
            Self::CachePersister => JobSchedule::Every(intervals.get(Tunable::CachePersister)),
            Self::ZoneRemovalPersister => {
                JobSchedule::Every(intervals.get(Tunable::ZoneRemovalPersister))
            }
            Self::PersonalZoneTask => JobSchedule::Every(intervals.get(Tunable::PersonalZoneTask)),
            Self::PauseWatch => JobSchedule::Every(crate::pause_watch::PAUSE_POLL_INTERVAL),
            Self::CertTrustWatch => JobSchedule::Every(crate::cert_watch::CERT_TRUST_POLL_INTERVAL),
            #[cfg(windows)]
            Self::HeartbeatPipe => JobSchedule::OnDemand,
            #[cfg(windows)]
            Self::HeartbeatTouch | Self::ServiceToWatcherWatchdog => {
                JobSchedule::Every(crate::orchestrate::WATCHDOG_INTERVAL)
            }
            Self::StatusSampler => JobSchedule::Every(crate::events::STATUS_SAMPLE_INTERVAL),
        }
    }

    pub(crate) fn only_when(self) -> Option<JobFeature> {
        match self {
            Self::QueryLogPersister => Some(JobFeature::QueryLogPersist),
            Self::TopnUpdater | Self::ZoneRemovalPersister => Some(JobFeature::RatingFilter),
            Self::BlocklistUpdater => Some(JobFeature::BlocklistBundles),
            Self::PersonalZoneTask => Some(JobFeature::PersonalZone),
            Self::ReachabilityProber
            | Self::GeoipUpdater
            | Self::CachePersister
            | Self::PauseWatch
            | Self::CertTrustWatch
            | Self::StatusSampler => None,
            #[cfg(windows)]
            Self::HeartbeatPipe | Self::HeartbeatTouch | Self::ServiceToWatcherWatchdog => None,
        }
    }
}

/// Sleeps until `tunable`'s interval has passed since a start that lay
/// `age_at_start` in the past, re-reading the interval whenever it changes:
/// a shorter one fires at once if its time is already up, a longer one waits
/// on. `age_at_start` (ARCH-10: a file's age at startup) is added, never
/// subtracted from an `Instant` — on Windows that counts from boot, and a
/// file can be older than the uptime.
pub(crate) async fn sleep_until_due(
    tunable: Tunable,
    age_at_start: Duration,
    intervals: &mut watch::Receiver<JobIntervals>,
) {
    let start = Instant::now();
    loop {
        let interval = intervals.borrow_and_update().get(tunable);
        let remaining = interval.saturating_sub(age_at_start.saturating_add(start.elapsed()));
        if remaining.is_zero() {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(remaining) => return,
            changed = intervals.changed() => {
                if changed.is_err() {
                    // The sender is gone, so the interval can no longer
                    // change: sleep out what is left.
                    tokio::time::sleep(remaining).await;
                    return;
                }
            }
        }
    }
}

/// Why [`park_until_due`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Parked {
    Due,
    /// A settings change asked for a refresh now.
    Woken,
}

/// An updater's wait between refreshes: [`sleep_until_due`], or sooner when
/// `wake` fires. A `notify_one` from before this call is remembered (one
/// permit), so a change during the previous refresh still ends this wait at
/// once.
pub(crate) async fn park_until_due(
    wake: &Notify,
    tunable: Tunable,
    age_at_start: Duration,
    intervals: &mut watch::Receiver<JobIntervals>,
) -> Parked {
    tokio::select! {
        () = sleep_until_due(tunable, age_at_start, intervals) => Parked::Due,
        () = wake.notified() => Parked::Woken,
    }
}

/// The tasks started so far; each kind at most once.
#[derive(Debug, Default)]
pub(crate) struct JobRegistry(Mutex<Vec<JobId>>);

impl JobRegistry {
    pub(crate) fn register(&self, job: JobId) {
        let mut jobs = self.0.lock();
        if !jobs.contains(&job) {
            jobs.push(job);
        }
    }

    /// The started tasks, in [`JobId`] declaration order, with their live
    /// intervals.
    pub(crate) fn views(&self, intervals: &JobIntervals) -> Vec<JobView> {
        let mut jobs = self.0.lock().clone();
        jobs.sort_unstable();
        jobs.into_iter()
            .map(|id| JobView::new(id, intervals))
            .collect()
    }

    #[cfg(windows)]
    pub(crate) fn contains(&self, job: JobId) -> bool {
        self.0.lock().contains(&job)
    }
}

/// `GET /admin/jobs` body, and `POST /admin/jobs`'s with `persisted`.
#[derive(Debug, Serialize)]
pub(crate) struct JobsResponse {
    pub(crate) jobs: Vec<JobView>,
    /// Only in a `POST` answer: whether the change reached the disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) persisted: Option<bool>,
    /// The watcher's and the tray's own cadence, when this service runs
    /// next to them (the watchdog loop is started).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) other_processes: Option<OtherProcessesView>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct OtherProcessesView {
    pub(crate) watcher_secs: u64,
    pub(crate) tray_secs: u64,
}

impl OtherProcessesView {
    pub(crate) fn of(registry: &JobRegistry) -> Option<Self> {
        #[cfg(windows)]
        if registry.contains(JobId::ServiceToWatcherWatchdog) {
            return Some(Self {
                watcher_secs: crate::WATCHER_TICK.as_secs(),
                tray_secs: crate::TRAY_STATUS_POLL.as_secs(),
            });
        }
        #[cfg(not(windows))]
        let _ = registry; // no watcher or tray outside Windows
        None
    }
}

/// `POST /admin/jobs` body: one task's new interval.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobIntervalUpdate {
    pub(crate) id: JobId,
    pub(crate) secs: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct JobView {
    pub(crate) id: JobId,
    pub(crate) schedule: JobScheduleView,
    pub(crate) only_when: Option<JobFeature>,
    /// Present only for a [`Tunable`] task.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) editable: Option<IntervalRangeView>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum JobScheduleView {
    Every { secs: u64 },
    Adaptive { idle_secs: u64, recheck_secs: u64 },
    OnDemand,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct IntervalRangeView {
    pub(crate) min_secs: u64,
    pub(crate) max_secs: u64,
    pub(crate) default_secs: u64,
    pub(crate) choices: Vec<u64>,
}

impl From<IntervalRange> for IntervalRangeView {
    fn from(range: IntervalRange) -> Self {
        Self {
            min_secs: range.min.as_secs(),
            max_secs: range.max.as_secs(),
            default_secs: range.default.as_secs(),
            choices: range.choices.iter().map(Duration::as_secs).collect(),
        }
    }
}

impl JobView {
    pub(crate) fn new(id: JobId, intervals: &JobIntervals) -> Self {
        let schedule = match id.schedule(intervals) {
            JobSchedule::Every(every) => JobScheduleView::Every {
                secs: every.as_secs(),
            },
            JobSchedule::Adaptive { idle, recheck } => JobScheduleView::Adaptive {
                idle_secs: idle.as_secs(),
                recheck_secs: recheck.as_secs(),
            },
            JobSchedule::OnDemand => JobScheduleView::OnDemand,
        };
        Self {
            id,
            schedule,
            only_when: id.only_when(),
            editable: id
                .tunable()
                .map(|tunable| IntervalRangeView::from(tunable.range())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        park_until_due, sleep_until_due, IntervalRangeView, JobFeature, JobId, JobIntervals,
        JobRegistry, JobScheduleView, JobView, Parked, Tunable,
    };
    use std::time::Duration;
    use tokio::sync::{watch, Notify};
    use tokio::time::Instant;

    fn defaults() -> JobIntervals {
        JobIntervals::default()
    }

    #[test]
    fn every_tunable_indexes_its_own_slot() {
        for (i, tunable) in Tunable::ALL.into_iter().enumerate() {
            assert_eq!(tunable.index(), i, "{tunable:?}");
        }
    }

    #[test]
    fn views_come_in_declaration_order_without_duplicates() {
        let registry = JobRegistry::default();
        registry.register(JobId::StatusSampler);
        registry.register(JobId::GeoipUpdater);
        registry.register(JobId::StatusSampler);
        let ids: Vec<JobId> = registry
            .views(&defaults())
            .into_iter()
            .map(|v| v.id)
            .collect();
        assert_eq!(ids, [JobId::GeoipUpdater, JobId::StatusSampler]);
    }

    #[test]
    fn an_empty_registry_lists_nothing() {
        assert!(JobRegistry::default().views(&defaults()).is_empty());
    }

    #[test]
    fn schedules_come_from_the_modules_own_constants() {
        assert_eq!(
            JobView::new(JobId::GeoipUpdater, &defaults()).schedule,
            JobScheduleView::Every {
                secs: crate::geoip_updater::GEOIP_CHECK_INTERVAL.as_secs()
            }
        );
        assert_eq!(
            JobView::new(JobId::ReachabilityProber, &defaults()).schedule,
            JobScheduleView::Adaptive {
                idle_secs: crate::reachability::IDLE_INTERVAL.as_secs(),
                recheck_secs: crate::reachability::RECHECK_INTERVAL.as_secs(),
            }
        );
    }

    /// Every variant, by an exhaustive match: a new one fails to compile here
    /// until it is listed (and so until the scan below looks for it).
    fn all_jobs() -> Vec<JobId> {
        let every = [
            JobId::ReachabilityProber,
            JobId::GeoipUpdater,
            JobId::TopnUpdater,
            JobId::BlocklistUpdater,
            JobId::QueryLogPersister,
            JobId::CachePersister,
            JobId::ZoneRemovalPersister,
            JobId::PersonalZoneTask,
            JobId::PauseWatch,
            JobId::CertTrustWatch,
            #[cfg(windows)]
            JobId::HeartbeatPipe,
            #[cfg(windows)]
            JobId::HeartbeatTouch,
            #[cfg(windows)]
            JobId::ServiceToWatcherWatchdog,
            JobId::StatusSampler,
        ];
        for id in every {
            match id {
                JobId::ReachabilityProber
                | JobId::GeoipUpdater
                | JobId::TopnUpdater
                | JobId::BlocklistUpdater
                | JobId::QueryLogPersister
                | JobId::CachePersister
                | JobId::ZoneRemovalPersister
                | JobId::PersonalZoneTask
                | JobId::PauseWatch
                | JobId::CertTrustWatch
                | JobId::StatusSampler => {}
                #[cfg(windows)]
                JobId::HeartbeatPipe | JobId::HeartbeatTouch | JobId::ServiceToWatcherWatchdog => {}
            }
        }
        every.to_vec()
    }

    /// A background task started with a bare `tokio::spawn` would run but
    /// never show in `GET /admin/jobs`; one never started would be listed
    /// nowhere. The other spawns are not periodic tasks: the stop and signal
    /// waiters, the admin socket and pipe servers, and the per-connection
    /// task of the accept loop — plus `spawn_job`'s own.
    #[test]
    fn orchestrate_starts_every_periodic_task_through_spawn_job() {
        const NOT_JOBS: usize = 5;
        let text = include_str!("orchestrate.rs").replace("\r\n", "\n");
        let production: String = text
            .split("\nmod tests {")
            .next()
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let spawns = ["tokio::spawn(", "task::spawn(", ".spawn("]
            .iter()
            .map(|form| production.matches(form).count())
            .sum::<usize>();
        assert_eq!(
            spawns,
            NOT_JOBS + 1,
            "start a periodic task with spawn_job (T-230), or count a new non-task spawn here"
        );
        for id in all_jobs() {
            let call = format!("JobId::{id:?},");
            assert!(production.contains(&call), "{id:?} is never started");
        }
    }

    #[test]
    fn the_wire_form_is_stable() {
        let json = serde_json::to_value(JobView::new(JobId::QueryLogPersister, &defaults()))
            .unwrap_or_default();
        assert_eq!(
            json,
            serde_json::json!({
                "id": "QUERY_LOG_PERSISTER",
                "schedule": { "kind": "EVERY", "secs": 60 },
                "only_when": "QUERY_LOG_PERSIST",
                "editable": {
                    "min_secs": 15,
                    "max_secs": 900,
                    "default_secs": 60,
                    "choices": [15, 30, 60, 300, 900],
                },
            })
        );
        assert_eq!(
            JobView::new(JobId::PauseWatch, &defaults()).only_when,
            None::<JobFeature>
        );
    }

    #[test]
    fn a_job_view_shows_its_live_interval() {
        let intervals = defaults().with(Tunable::GeoipUpdater, Duration::from_hours(72));
        assert_eq!(
            JobView::new(JobId::GeoipUpdater, &intervals).schedule,
            JobScheduleView::Every { secs: 72 * 3600 }
        );
        assert_eq!(
            JobView::new(JobId::TopnUpdater, &intervals).schedule,
            JobScheduleView::Every { secs: 24 * 3600 }
        );
    }

    #[test]
    fn only_the_tunable_jobs_are_editable() {
        for id in all_jobs() {
            assert_eq!(
                JobView::new(id, &defaults()).editable.is_some(),
                id.tunable().is_some(),
                "{id:?}"
            );
        }
        for tunable in Tunable::ALL {
            assert_eq!(tunable.job().tunable(), Some(tunable));
        }
        assert_eq!(
            JobId::PersonalZoneTask.only_when(),
            Some(JobFeature::PersonalZone)
        );
        assert_eq!(JobId::CertTrustWatch.tunable(), None);
    }

    #[test]
    fn defaults_are_the_module_constants_and_lie_within_bounds() {
        assert_eq!(
            defaults().get(Tunable::GeoipUpdater),
            crate::geoip_updater::GEOIP_CHECK_INTERVAL
        );
        assert_eq!(
            defaults().get(Tunable::ReachabilityIdle),
            crate::reachability::IDLE_INTERVAL
        );
        assert_eq!(
            defaults().get(Tunable::QueryLogPersister),
            crate::log_persist::FLUSH_INTERVAL
        );
        for tunable in Tunable::ALL {
            let range = tunable.range();
            assert!(
                range.min <= range.default && range.default <= range.max,
                "{tunable:?}"
            );
            assert!(range.choices.contains(&range.default), "{tunable:?}");
            for choice in range.choices {
                assert!(
                    tunable.checked(choice.as_secs()).is_some(),
                    "{tunable:?} {choice:?}"
                );
            }
        }
    }

    #[test]
    fn checked_accepts_both_bounds_and_nothing_past_them() {
        let day = 24 * 3600;
        assert!(Tunable::GeoipUpdater.checked(day).is_some());
        assert!(Tunable::GeoipUpdater.checked(7 * day).is_some());
        assert!(Tunable::GeoipUpdater.checked(day - 1).is_none());
        assert!(Tunable::GeoipUpdater.checked(7 * day + 1).is_none());
        assert!(Tunable::CachePersister.checked(15).is_some());
        assert!(Tunable::CachePersister.checked(900).is_some());
        assert!(Tunable::CachePersister.checked(14).is_none());
        assert!(Tunable::CachePersister.checked(901).is_none());
        assert!(Tunable::ReachabilityIdle.checked(60).is_some());
        assert!(Tunable::ReachabilityIdle.checked(300).is_some());
        assert!(Tunable::ReachabilityIdle.checked(59).is_none());
        assert!(Tunable::ReachabilityIdle.checked(301).is_none());
        assert!(Tunable::CachePersister.checked(u64::MAX).is_none());
        // Within bounds but not one of the page's choices: a hand edit.
        assert!(Tunable::CachePersister.checked(45).is_some());
    }

    #[test]
    fn the_editable_range_is_on_the_wire() {
        assert_eq!(
            JobView::new(JobId::ReachabilityProber, &defaults()).editable,
            Some(IntervalRangeView {
                min_secs: 60,
                max_secs: 300,
                default_secs: 60,
                choices: vec![60, 120, 300],
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sleep_until_due_waits_the_live_interval() {
        let (_tx, mut rx) = watch::channel(defaults());
        let start = Instant::now();
        sleep_until_due(Tunable::CachePersister, Duration::ZERO, &mut rx).await;
        assert_eq!(start.elapsed(), Duration::from_secs(60));
    }

    #[tokio::test(start_paused = true)]
    async fn a_shorter_interval_set_mid_sleep_fires_on_the_new_deadline() {
        let (tx, mut rx) = watch::channel(defaults());
        let start = Instant::now();
        let setter = async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            tx.send_replace(defaults().with(Tunable::CachePersister, Duration::from_secs(30)));
        };
        tokio::join!(
            sleep_until_due(Tunable::CachePersister, Duration::ZERO, &mut rx),
            setter
        );
        assert_eq!(start.elapsed(), Duration::from_secs(30));
    }

    #[tokio::test(start_paused = true)]
    async fn a_shorter_interval_already_past_fires_at_once() {
        let (tx, mut rx) =
            watch::channel(defaults().with(Tunable::GeoipUpdater, Duration::from_hours(168)));
        let start = Instant::now();
        let setter = async {
            tokio::time::sleep(Duration::from_hours(30)).await;
            tx.send_replace(defaults());
        };
        tokio::join!(
            sleep_until_due(Tunable::GeoipUpdater, Duration::ZERO, &mut rx),
            setter
        );
        assert_eq!(start.elapsed(), Duration::from_hours(30));
    }

    #[tokio::test(start_paused = true)]
    async fn a_longer_interval_set_mid_sleep_keeps_waiting() {
        let (tx, mut rx) = watch::channel(defaults());
        let start = Instant::now();
        let setter = async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            tx.send_replace(defaults().with(Tunable::CachePersister, Duration::from_mins(5)));
        };
        tokio::join!(
            sleep_until_due(Tunable::CachePersister, Duration::ZERO, &mut rx),
            setter
        );
        assert_eq!(start.elapsed(), Duration::from_mins(5));
    }

    #[tokio::test(start_paused = true)]
    async fn another_jobs_change_does_not_move_the_deadline() {
        let (tx, mut rx) = watch::channel(defaults());
        let start = Instant::now();
        let setter = async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            tx.send_replace(defaults().with(Tunable::GeoipUpdater, Duration::from_hours(48)));
        };
        tokio::join!(
            sleep_until_due(Tunable::CachePersister, Duration::ZERO, &mut rx),
            setter
        );
        assert_eq!(start.elapsed(), Duration::from_secs(60));
    }

    #[tokio::test(start_paused = true)]
    async fn the_age_at_start_counts_against_the_interval() {
        let (_tx, mut rx) = watch::channel(defaults());
        let start = Instant::now();
        sleep_until_due(Tunable::GeoipUpdater, Duration::from_hours(20), &mut rx).await;
        assert_eq!(start.elapsed(), Duration::from_hours(4));
    }

    // ARCH-10: a file can be older than the machine's uptime, and an
    // unknown age is `Duration::MAX` — neither may panic or wait.
    #[tokio::test(start_paused = true)]
    async fn an_age_past_the_interval_or_unknown_returns_at_once() {
        let (_tx, mut rx) = watch::channel(defaults());
        let start = Instant::now();
        sleep_until_due(
            Tunable::GeoipUpdater,
            Duration::from_hours(24 * 400),
            &mut rx,
        )
        .await;
        sleep_until_due(Tunable::GeoipUpdater, Duration::MAX, &mut rx).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_sender_still_sleeps_out_the_interval() {
        let (tx, mut rx) = watch::channel(defaults());
        drop(tx);
        let start = Instant::now();
        sleep_until_due(Tunable::CachePersister, Duration::ZERO, &mut rx).await;
        assert_eq!(start.elapsed(), Duration::from_secs(60));
    }

    // A wake left from before the park (a settings change during the
    // previous refresh) still ends it at once: the "no lost wake" property.
    #[tokio::test(start_paused = true)]
    async fn park_until_due_returns_at_once_on_a_wake_permit_left_from_before_the_park() {
        let (_tx, mut rx) = watch::channel(defaults());
        let wake = Notify::new();
        wake.notify_one();
        let start = Instant::now();
        let parked = park_until_due(&wake, Tunable::GeoipUpdater, Duration::ZERO, &mut rx).await;
        assert_eq!(parked, Parked::Woken);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn park_until_due_waits_the_full_interval_when_nothing_wakes_it() {
        let (_tx, mut rx) = watch::channel(defaults());
        let wake = Notify::new();
        let start = Instant::now();
        let parked = park_until_due(&wake, Tunable::TopnUpdater, Duration::ZERO, &mut rx).await;
        assert_eq!(parked, Parked::Due);
        assert_eq!(start.elapsed(), Duration::from_hours(24));
    }
}
