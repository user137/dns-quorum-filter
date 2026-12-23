//! T-305 batch 5 — how `dnsqb-service` runs: the desktop service the
//! watcher starts (no arguments, ever — `watchdog::spawn` passes none), or
//! the server edition's supervised mode, started by systemd or another
//! supervisor with `--supervised --data-dir <absolute path>`.
//!
//! The supervised mode exists only in a build with the `server` cargo
//! feature, which no workspace crate and no release workflow enables: in the
//! desktop (MSIX) build the two flags are refused, never ignored, so a
//! desktop install can't be talked into a mode it doesn't ship.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The run mode chosen on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMode {
    /// The desktop service: `%LOCALAPPDATA%`, the watchdog, the tray's flag
    /// files, a log file.
    Desktop,
    /// The server edition under a supervisor (see [`SupervisedOptions`]).
    Supervised(SupervisedOptions),
}

/// The supervised mode's settings. Only [`parse_service_args`] builds one,
/// and only in a `server` build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisedOptions {
    data_dir: PathBuf,
}

impl SupervisedOptions {
    /// The data directory: config, certificate, lock and state files. Always
    /// absolute.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

/// Why the command line was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArgsError {
    /// `--supervised`/`--data-dir` in a build without the `server` feature.
    #[error("{0} is only available in the server edition")]
    ServerEditionOnly(&'static str),
    /// `--supervised` without `--data-dir`, or the reverse.
    #[error("--supervised and --data-dir <absolute path> go together")]
    SupervisedNeedsDataDir,
    /// `--data-dir` with no value.
    #[error("--data-dir needs a path")]
    MissingDataDir,
    /// A relative `--data-dir`: it would depend on the supervisor's working
    /// directory.
    #[error("--data-dir must be an absolute path")]
    RelativeDataDir,
    /// The same flag twice.
    #[error("{0} given twice")]
    Repeated(&'static str),
    /// An argument the server edition doesn't know.
    #[error("unknown argument (see --help)")]
    Unknown,
}

const SUPERVISED: &str = "--supervised";
const DATA_DIR: &str = "--data-dir";

/// The run mode for `args` (without the program name). `--help` is handled
/// before this, by `cli_help`.
///
/// Without the `server` feature only the two server flags are looked at
/// (refused); any other argument is ignored as it always was, so the
/// desktop service keeps starting however it is launched.
///
/// # Errors
///
/// [`ArgsError`] for a refused or malformed command line.
pub fn parse_service_args<I>(args: I) -> Result<RunMode, ArgsError>
where
    I: IntoIterator<Item = OsString>,
{
    #[cfg(feature = "server")]
    {
        parse_server_args(args)
    }
    #[cfg(not(feature = "server"))]
    {
        for arg in args {
            if arg == SUPERVISED {
                return Err(ArgsError::ServerEditionOnly(SUPERVISED));
            }
            if arg == DATA_DIR {
                return Err(ArgsError::ServerEditionOnly(DATA_DIR));
            }
        }
        Ok(RunMode::Desktop)
    }
}

#[cfg(feature = "server")]
fn parse_server_args<I>(args: I) -> Result<RunMode, ArgsError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut supervised = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == SUPERVISED {
            if supervised {
                return Err(ArgsError::Repeated(SUPERVISED));
            }
            supervised = true;
        } else if arg == DATA_DIR {
            if data_dir.is_some() {
                return Err(ArgsError::Repeated(DATA_DIR));
            }
            let value = args.next().ok_or(ArgsError::MissingDataDir)?;
            if value.is_empty() {
                return Err(ArgsError::MissingDataDir);
            }
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                return Err(ArgsError::RelativeDataDir);
            }
            data_dir = Some(path);
        } else {
            return Err(ArgsError::Unknown);
        }
    }
    match (supervised, data_dir) {
        (false, None) => Ok(RunMode::Desktop),
        (true, Some(data_dir)) => Ok(RunMode::Supervised(SupervisedOptions { data_dir })),
        _ => Err(ArgsError::SupervisedNeedsDataDir),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_service_args, ArgsError, RunMode};
    use std::ffi::OsString;

    fn parse(args: &[&str]) -> Result<RunMode, ArgsError> {
        parse_service_args(args.iter().map(OsString::from))
    }

    #[test]
    fn no_arguments_is_the_desktop_service() {
        assert_eq!(parse(&[]), Ok(RunMode::Desktop));
    }

    #[cfg(not(feature = "server"))]
    #[test]
    fn the_desktop_build_refuses_the_server_flags() {
        assert_eq!(
            parse(&["--supervised"]),
            Err(ArgsError::ServerEditionOnly("--supervised"))
        );
        assert_eq!(
            parse(&["--data-dir", "/var/lib/x"]),
            Err(ArgsError::ServerEditionOnly("--data-dir"))
        );
        assert_eq!(parse(&["--whatever"]), Ok(RunMode::Desktop));
    }

    #[cfg(feature = "server")]
    mod server {
        use super::parse;
        use crate::run_mode::{ArgsError, RunMode};

        #[cfg(windows)]
        const ABSOLUTE: &str = r"C:\ProgramData\dnsqb";
        #[cfg(not(windows))]
        const ABSOLUTE: &str = "/var/lib/dnsqb";

        #[test]
        fn supervised_with_an_absolute_data_dir() {
            for args in [
                ["--supervised", "--data-dir", ABSOLUTE],
                ["--data-dir", ABSOLUTE, "--supervised"],
            ] {
                let Ok(RunMode::Supervised(options)) = parse(&args) else {
                    panic!("{args:?}");
                };
                assert_eq!(options.data_dir(), std::path::Path::new(ABSOLUTE));
            }
        }

        #[test]
        fn malformed_command_lines_are_refused() {
            assert_eq!(
                parse(&["--supervised"]),
                Err(ArgsError::SupervisedNeedsDataDir)
            );
            assert_eq!(
                parse(&["--data-dir", ABSOLUTE]),
                Err(ArgsError::SupervisedNeedsDataDir)
            );
            assert_eq!(
                parse(&["--supervised", "--data-dir"]),
                Err(ArgsError::MissingDataDir)
            );
            assert_eq!(
                parse(&["--supervised", "--data-dir", ""]),
                Err(ArgsError::MissingDataDir)
            );
            assert_eq!(
                parse(&["--supervised", "--data-dir", "state"]),
                Err(ArgsError::RelativeDataDir)
            );
            assert_eq!(
                parse(&["--supervised", "--supervised", "--data-dir", ABSOLUTE]),
                Err(ArgsError::Repeated("--supervised"))
            );
            assert_eq!(
                parse(&[
                    "--supervised",
                    "--data-dir",
                    ABSOLUTE,
                    "--data-dir",
                    ABSOLUTE
                ]),
                Err(ArgsError::Repeated("--data-dir"))
            );
            assert_eq!(parse(&["--port", "53"]), Err(ArgsError::Unknown));
        }
    }
}
