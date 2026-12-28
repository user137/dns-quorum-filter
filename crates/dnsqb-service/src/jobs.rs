//! T-230: the background tasks this service runs, and how often — the
//! read-only list behind `GET /admin/jobs` and the `/admin/ui` card.
//!
//! A task is listed only once `orchestrate::spawn_job` started it, so a run
//! without an app-data directory, a supervised server, or a Windows service
//! shows just what it really runs. Each schedule comes from the module's own
//! interval constant, so the list cannot drift from the code.

use std::time::Duration;

use parking_lot::Mutex;
use serde::Serialize;

/// One kind of background task. Declaration order is the order shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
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
}

impl JobId {
    pub(crate) fn schedule(self) -> JobSchedule {
        match self {
            Self::ReachabilityProber => JobSchedule::Adaptive {
                idle: crate::reachability::IDLE_INTERVAL,
                recheck: crate::reachability::RECHECK_INTERVAL,
            },
            Self::GeoipUpdater => JobSchedule::Every(crate::geoip_updater::GEOIP_CHECK_INTERVAL),
            Self::TopnUpdater => JobSchedule::Every(crate::topn_updater::TOPN_CHECK_INTERVAL),
            Self::BlocklistUpdater => {
                JobSchedule::Every(crate::blocklist_updater::BLOCKLIST_CHECK_INTERVAL)
            }
            Self::QueryLogPersister => JobSchedule::Every(crate::log_persist::FLUSH_INTERVAL),
            Self::CachePersister => JobSchedule::Every(crate::cache_persist::FLUSH_INTERVAL),
            Self::ZoneRemovalPersister => {
                JobSchedule::Every(crate::zone_removal_persist::FLUSH_INTERVAL)
            }
            Self::PersonalZoneTask => {
                JobSchedule::Every(crate::personal_zone_persist::FLUSH_INTERVAL)
            }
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
            Self::ReachabilityProber
            | Self::GeoipUpdater
            | Self::CachePersister
            | Self::PersonalZoneTask
            | Self::PauseWatch
            | Self::CertTrustWatch
            | Self::StatusSampler => None,
            #[cfg(windows)]
            Self::HeartbeatPipe | Self::HeartbeatTouch | Self::ServiceToWatcherWatchdog => None,
        }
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

    /// The started tasks, in [`JobId`] declaration order.
    pub(crate) fn views(&self) -> Vec<JobView> {
        let mut jobs = self.0.lock().clone();
        jobs.sort_unstable();
        jobs.into_iter().map(JobView::from).collect()
    }
}

/// `GET /admin/jobs` body.
#[derive(Debug, Serialize)]
pub(crate) struct JobsResponse {
    pub(crate) jobs: Vec<JobView>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct JobView {
    pub(crate) id: JobId,
    pub(crate) schedule: JobScheduleView,
    pub(crate) only_when: Option<JobFeature>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum JobScheduleView {
    Every { secs: u64 },
    Adaptive { idle_secs: u64, recheck_secs: u64 },
    OnDemand,
}

impl From<JobId> for JobView {
    fn from(id: JobId) -> Self {
        let schedule = match id.schedule() {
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{JobFeature, JobId, JobRegistry, JobScheduleView, JobView};

    #[test]
    fn views_come_in_declaration_order_without_duplicates() {
        let registry = JobRegistry::default();
        registry.register(JobId::StatusSampler);
        registry.register(JobId::GeoipUpdater);
        registry.register(JobId::StatusSampler);
        let ids: Vec<JobId> = registry.views().into_iter().map(|v| v.id).collect();
        assert_eq!(ids, [JobId::GeoipUpdater, JobId::StatusSampler]);
    }

    #[test]
    fn an_empty_registry_lists_nothing() {
        assert!(JobRegistry::default().views().is_empty());
    }

    #[test]
    fn schedules_come_from_the_modules_own_constants() {
        assert_eq!(
            JobView::from(JobId::GeoipUpdater).schedule,
            JobScheduleView::Every {
                secs: crate::geoip_updater::GEOIP_CHECK_INTERVAL.as_secs()
            }
        );
        assert_eq!(
            JobView::from(JobId::ReachabilityProber).schedule,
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
        let json =
            serde_json::to_value(JobView::from(JobId::QueryLogPersister)).unwrap_or_default();
        assert_eq!(
            json,
            serde_json::json!({
                "id": "QUERY_LOG_PERSISTER",
                "schedule": { "kind": "EVERY", "secs": 60 },
                "only_when": "QUERY_LOG_PERSIST",
            })
        );
        assert_eq!(
            JobView::from(JobId::GeoipUpdater).only_when,
            None::<JobFeature>
        );
    }
}
