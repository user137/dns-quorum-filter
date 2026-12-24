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

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Run the service.
    Run(RunMode),
    /// A server-edition command (`config check`, `status`, `consent`).
    #[cfg(feature = "server")]
    Cli(crate::server_cli::CliCommand),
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
    /// A command (`status`, `consent`, ...) without `--data-dir`.
    #[error("this command needs --data-dir <absolute path>")]
    CommandNeedsDataDir,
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

/// What `args` (without the program name) ask for. `--help` is handled
/// before this, by `cli_help`.
///
/// Without the `server` feature only the two server flags are looked at
/// (refused); any other argument is ignored as it always was, so the
/// desktop service keeps starting however it is launched.
///
/// # Errors
///
/// [`ArgsError`] for a refused or malformed command line.
pub fn parse_service_args<I>(args: I) -> Result<Invocation, ArgsError>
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
            // `--data-dir=/x` too: the flag is refused in every spelling.
            let flag = arg.to_string_lossy();
            let flag = flag.split_once('=').map_or(&*flag, |(name, _)| name);
            if flag == SUPERVISED {
                return Err(ArgsError::ServerEditionOnly(SUPERVISED));
            }
            if flag == DATA_DIR {
                return Err(ArgsError::ServerEditionOnly(DATA_DIR));
            }
        }
        Ok(Invocation::Run(RunMode::Desktop))
    }
}

/// `config check`, `status`, `consent show|grant|withdraw`, or nothing (run).
#[cfg(feature = "server")]
fn split_command(
    args: &[OsString],
) -> Result<(Option<crate::server_cli::CliAction>, &[OsString]), ArgsError> {
    use crate::server_cli::CliAction;
    let word = |index: usize| args.get(index).and_then(|arg| arg.to_str());
    let (action, used) = match (word(0), word(1)) {
        (Some("config"), Some("check")) => (CliAction::ConfigCheck, 2),
        (Some("status"), _) => (CliAction::Status { json: false }, 1),
        (Some("consent"), Some("show")) => (CliAction::ConsentShow, 2),
        (Some("consent"), Some("grant")) => (CliAction::ConsentGrant { yes: false }, 2),
        (Some("consent"), Some("withdraw")) => (CliAction::ConsentWithdraw, 2),
        (Some("config" | "consent"), _) => return Err(ArgsError::Unknown),
        _ => return Ok((None, args)),
    };
    Ok((Some(action), args.get(used..).unwrap_or_default()))
}

#[cfg(feature = "server")]
fn parse_server_args<I>(args: I) -> Result<Invocation, ArgsError>
where
    I: IntoIterator<Item = OsString>,
{
    use crate::server_cli::{CliAction, CliCommand};
    let all: Vec<OsString> = args.into_iter().collect();
    let (mut action, rest) = split_command(&all)?;
    let mut supervised = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut args = rest.iter().cloned();
    while let Some(arg) = args.next() {
        if arg == "--json" {
            match &mut action {
                Some(CliAction::Status { json }) if !*json => *json = true,
                _ => return Err(ArgsError::Unknown),
            }
        } else if arg == "--yes" {
            match &mut action {
                Some(CliAction::ConsentGrant { yes }) if !*yes => *yes = true,
                _ => return Err(ArgsError::Unknown),
            }
        } else if arg == SUPERVISED && action.is_none() {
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
    if let Some(action) = action {
        let data_dir = data_dir.ok_or(ArgsError::CommandNeedsDataDir)?;
        return Ok(Invocation::Cli(CliCommand::new(data_dir, action)));
    }
    match (supervised, data_dir) {
        (false, None) => Ok(Invocation::Run(RunMode::Desktop)),
        (true, Some(data_dir)) => Ok(Invocation::Run(RunMode::Supervised(SupervisedOptions {
            data_dir,
        }))),
        _ => Err(ArgsError::SupervisedNeedsDataDir),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_service_args, ArgsError, Invocation, RunMode};
    use std::ffi::OsString;

    fn parse(args: &[&str]) -> Result<RunMode, ArgsError> {
        match parse_service_args(args.iter().map(OsString::from))? {
            Invocation::Run(mode) => Ok(mode),
            #[cfg(feature = "server")]
            Invocation::Cli(_) => Err(ArgsError::Unknown),
        }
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
        assert_eq!(
            parse(&["--data-dir=/var/lib/x"]),
            Err(ArgsError::ServerEditionOnly("--data-dir"))
        );
        assert_eq!(
            parse(&["--supervised=yes"]),
            Err(ArgsError::ServerEditionOnly("--supervised"))
        );
        assert_eq!(parse(&["--whatever"]), Ok(RunMode::Desktop));
        assert_eq!(parse(&["--data-directory"]), Ok(RunMode::Desktop));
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
            assert_eq!(parse(&["--json"]), Err(ArgsError::Unknown));
            assert_eq!(parse(&["--yes"]), Err(ArgsError::Unknown));
        }

        fn command(args: &[&str]) -> Result<crate::server_cli::CliCommand, ArgsError> {
            match super::super::parse_service_args(args.iter().map(std::ffi::OsString::from))? {
                super::super::Invocation::Cli(command) => Ok(command),
                super::super::Invocation::Run(_) => Err(ArgsError::Unknown),
            }
        }

        #[test]
        fn commands_need_a_data_dir_and_take_only_their_own_flags() {
            use crate::server_cli::{CliAction, CliCommand};
            let dir = std::path::PathBuf::from(ABSOLUTE);
            let at = |action| Ok(CliCommand::new(dir.clone(), action));
            assert_eq!(
                command(&["config", "check", "--data-dir", ABSOLUTE]),
                at(CliAction::ConfigCheck)
            );
            assert_eq!(
                command(&["status", "--json", "--data-dir", ABSOLUTE]),
                at(CliAction::Status { json: true })
            );
            assert_eq!(
                command(&["consent", "grant", "--data-dir", ABSOLUTE, "--yes"]),
                at(CliAction::ConsentGrant { yes: true })
            );
            assert_eq!(
                command(&["consent", "withdraw", "--data-dir", ABSOLUTE]),
                at(CliAction::ConsentWithdraw)
            );
            assert_eq!(command(&["status"]), Err(ArgsError::CommandNeedsDataDir));
            assert_eq!(
                command(&["status", "--yes", "--data-dir", ABSOLUTE]),
                Err(ArgsError::Unknown)
            );
            assert_eq!(
                command(&["consent", "withdraw", "--yes", "--data-dir", ABSOLUTE]),
                Err(ArgsError::Unknown)
            );
            assert_eq!(
                command(&["status", "--supervised", "--data-dir", ABSOLUTE]),
                Err(ArgsError::Unknown)
            );
            assert_eq!(command(&["consent"]), Err(ArgsError::Unknown));
            assert_eq!(command(&["config", "show"]), Err(ArgsError::Unknown));
            assert_eq!(
                command(&["status", "--json", "--json", "--data-dir", ABSOLUTE]),
                Err(ArgsError::Unknown)
            );
            assert_eq!(
                command(&["status", "--data-dir", "rel"]),
                Err(ArgsError::RelativeDataDir)
            );
        }
    }
}
