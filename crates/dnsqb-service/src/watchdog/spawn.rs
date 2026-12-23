//! §7.1 #5 — spawn a sibling binary by absolute path. The watchdog restarts a
//! peer with the `dnsqb-service` / `dnsqb-watcher` / `dnsqb-tray` executable
//! sitting next to the running one — **never** a `PATH` lookup (`PATH` is
//! attacker-influenceable input, not a constant — "Наскрізні вимоги"), and
//! never a path resolved against the current directory.
//!
//! [`resolve_sibling_path`] is pure — the current-exe path is a parameter.
//! [`spawn_sibling`] is the thin impure shell: it reads `current_exe()` and
//! spawns.
//!
//! **Детач (T-182).** On Windows the child is spawned with
//! `DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB` so that (a) a respawn never
//! flashes a console window (the binaries are `windows_subsystem = "windows"`
//! since T-181, but a console-subsystem debug build would otherwise still
//! attach one), and (b) outside a package the child is not torn down
//! together with the launcher's job object (a `v0.3.0` user lost the whole
//! stack by closing one window). If the job forbids breakaway the spawn
//! falls back to `DETACHED_PROCESS` alone.
//!
//! **Inside an MSIX package there is no breakaway (T-244).** The package job
//! was measured as `BREAKAWAY_OK` without `KILL_ON_JOB_CLOSE`, so it never
//! killed siblings; breaking away only hid them from `Add-AppxPackage
//! -ForceTargetApplicationShutdown`, and the surviving old version then kept
//! the new one from starting. See [`breakaway_wanted`].

use std::path::{Path, PathBuf};

use super::instance::Role;

/// `DETACHED_PROCESS` — the child gets no console, not even an inherited one.
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;

/// `CREATE_BREAKAWAY_FROM_JOB` — the child leaves the launcher's job object.
#[cfg(windows)]
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

/// Win32 `CreateProcess` flags for a detached sibling. `allow_breakaway`
/// false is the fallback used after a job refuses `CREATE_BREAKAWAY_FROM_JOB`
/// (`ERROR_ACCESS_DENIED`).
#[cfg(windows)]
const fn detached_flags(allow_breakaway: bool) -> u32 {
    if allow_breakaway {
        DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB
    } else {
        DETACHED_PROCESS
    }
}

/// The manifest every MSIX install directory carries next to the binaries.
const PACKAGE_MANIFEST: &str = "AppxManifest.xml";

/// Whether `exe_dir` is an MSIX package install directory (T-244).
fn is_packaged_layout(exe_dir: &Path) -> bool {
    exe_dir.join(PACKAGE_MANIFEST).is_file()
}

/// Whether a sibling should leave the launcher's job (T-244). Inside a
/// package the child must stay in the package job: `Add-AppxPackage
/// -ForceTargetApplicationShutdown` closes only that job's processes, and a
/// survivor holding the old version blocks the new one from starting
/// (`0x80070020`). The package job has no `KILL_ON_JOB_CLOSE`, so staying in
/// it costs nothing on a watcher crash.
const fn breakaway_wanted(packaged: bool) -> bool {
    !packaged
}

/// Why a sibling could not be spawned. Messages carry no paths — coarse only.
#[derive(Debug, thiserror::Error)]
pub enum SpawnError {
    /// The running executable's path is not absolute — refusing to resolve a
    /// sibling relative to the current directory.
    #[error("the current executable path is not absolute")]
    NotAbsolute,
    /// The running executable has no parent directory.
    #[error("the current executable has no parent directory")]
    NoParentDir,
    /// No sibling binary for that role sits next to the running executable.
    #[error("no sibling binary found for that role")]
    NotFound,
    /// `std::env::current_exe()` failed.
    #[error("could not resolve the current executable: {0}")]
    CurrentExe(#[source] std::io::Error),
    /// The spawn call itself failed.
    #[error("could not spawn the sibling process: {0}")]
    Spawn(#[source] std::io::Error),
}

/// The absolute path of the `role` binary sitting next to `current_exe`.
///
/// Pure. `current_exe` must be absolute (it is, from `std::env::current_exe()`
/// on every supported platform); a relative one is rejected rather than
/// resolved against the current directory. The `dnsqb-` prefix matches this
/// workspace's binary names (`crates/dnsqb-*/Cargo.toml`).
///
/// # Errors
///
/// [`SpawnError::NotAbsolute`] or [`SpawnError::NoParentDir`].
pub fn resolve_sibling_path(current_exe: &Path, role: Role) -> Result<PathBuf, SpawnError> {
    if !current_exe.is_absolute() {
        return Err(SpawnError::NotAbsolute);
    }
    let dir = current_exe.parent().ok_or(SpawnError::NoParentDir)?;
    Ok(dir.join(format!(
        "dnsqb-{}{}",
        role.as_str(),
        std::env::consts::EXE_SUFFIX
    )))
}

/// Spawn the `role` binary sitting next to the running executable.
///
/// # Errors
///
/// [`SpawnError::CurrentExe`] if the running exe path can't be resolved;
/// [`SpawnError::NotAbsolute`] / [`SpawnError::NoParentDir`] from
/// [`resolve_sibling_path`]; [`SpawnError::NotFound`] if no such file sits
/// there; [`SpawnError::Spawn`] if the OS refuses the spawn.
pub fn spawn_sibling(role: Role) -> Result<std::process::Child, SpawnError> {
    let current_exe = std::env::current_exe().map_err(SpawnError::CurrentExe)?;
    let target = resolve_sibling_path(&current_exe, role)?;
    if !target.is_file() {
        return Err(SpawnError::NotFound);
    }
    let packaged = target.parent().is_some_and(is_packaged_layout);
    spawn_detached(&target, breakaway_wanted(packaged)).map_err(SpawnError::Spawn)
}

/// Spawn `target` detached from this process's console (T-182) and, when
/// `allow_breakaway`, from its job.
///
/// Windows only carries `creation_flags`; on every other target this is a
/// plain spawn. With `allow_breakaway`, `CREATE_BREAKAWAY_FROM_JOB` is
/// attempted first and, if the job forbids it (`ERROR_ACCESS_DENIED`, raw OS
/// error 5), retried with `DETACHED_PROCESS` alone — a child that stays in
/// the job is still better than no child.
#[cfg(windows)]
fn spawn_detached(target: &Path, allow_breakaway: bool) -> std::io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;

    match sibling_command(target)
        .creation_flags(detached_flags(allow_breakaway))
        .spawn()
    {
        Err(err) if allow_breakaway && err.raw_os_error() == Some(5) => sibling_command(target)
            .creation_flags(detached_flags(false))
            .spawn(),
        other => other,
    }
}

#[cfg(not(windows))]
fn spawn_detached(target: &Path, _allow_breakaway: bool) -> std::io::Result<std::process::Child> {
    sibling_command(target).spawn()
}

/// A sibling never gets arguments: the server edition's supervised mode is
/// chosen on the command line (T-305 batch 5), so whatever the watcher or
/// the tray starts is always the desktop service.
fn sibling_command(target: &Path) -> std::process::Command {
    std::process::Command::new(target)
}

#[cfg(test)]
mod tests {
    use super::{resolve_sibling_path, sibling_command, spawn_sibling, SpawnError};
    use crate::watchdog::instance::Role;
    use std::path::Path;

    #[test]
    fn a_sibling_is_spawned_with_no_arguments() {
        let command = sibling_command(Path::new("dnsqb-service"));
        assert_eq!(command.get_args().count(), 0);
    }

    // Happy path: an absolute watcher path resolves to the service binary in the
    // same directory, with the platform's exe suffix.
    #[test]
    fn resolves_a_sibling_in_the_same_directory() {
        let dir = std::env::temp_dir();
        let watcher = dir.join(format!("dnsqb-watcher{}", std::env::consts::EXE_SUFFIX));
        let resolved = match resolve_sibling_path(&watcher, Role::Service) {
            Ok(path) => path,
            Err(err) => panic!("an absolute path must resolve: {err}"),
        };
        assert_eq!(resolved.parent(), Some(dir.as_path()));
        assert_eq!(
            resolved.file_name().and_then(|n| n.to_str()),
            Some(format!("dnsqb-service{}", std::env::consts::EXE_SUFFIX).as_str())
        );
    }

    // Boundary: each role maps to its own binary name.
    #[test]
    fn each_role_maps_to_its_own_binary() {
        let base = std::env::temp_dir().join(format!("dnsqb-x{}", std::env::consts::EXE_SUFFIX));
        for (role, stem) in [
            (Role::Service, "dnsqb-service"),
            (Role::Watcher, "dnsqb-watcher"),
            (Role::Tray, "dnsqb-tray"),
        ] {
            let resolved = match resolve_sibling_path(&base, role) {
                Ok(path) => path,
                Err(err) => panic!("{role:?}: {err}"),
            };
            let expected = format!("{stem}{}", std::env::consts::EXE_SUFFIX);
            assert_eq!(
                resolved.file_name().and_then(|n| n.to_str()),
                Some(expected.as_str())
            );
        }
    }

    // Error: a relative current-exe path is rejected, not resolved against the
    // working directory — the CWD-relative-spawn class §7.1 #5 excludes.
    #[test]
    fn a_relative_path_is_not_absolute() {
        match resolve_sibling_path(Path::new("dnsqb-watcher"), Role::Service) {
            Err(SpawnError::NotAbsolute) => {}
            other => panic!("expected NotAbsolute, got {other:?}"),
        }
    }

    // Error: an absolute path with no parent (a bare drive root on Windows).
    #[cfg(windows)]
    #[test]
    fn an_absolute_root_has_no_parent() {
        match resolve_sibling_path(Path::new("C:\\"), Role::Service) {
            Err(SpawnError::NoParentDir) => {}
            other => panic!("expected NoParentDir, got {other:?}"),
        }
    }

    // Misuse & fool: from the test binary (in `target/debug/deps/`), no
    // `dnsqb-service` executable sits alongside — NotFound, never a PATH or
    // CWD-relative spawn, never a bare Spawn error.
    #[test]
    fn spawn_from_the_test_binary_is_not_found() {
        match spawn_sibling(Role::Service) {
            Err(SpawnError::NotFound) => {}
            other => panic!("expected NotFound next to the test binary, got {other:?}"),
        }
    }

    // T-182: the detach flags carry the exact Win32 values (guards against a
    // transcription typo in the magic numbers) and the fallback drops only
    // the breakaway bit, keeping the console detach. Whether the child is
    // *actually* detached can't be asserted without spawning a real
    // long-lived process and inspecting its job membership — the same
    // real-external-resource line `spawn_sibling` itself stays behind.
    #[cfg(windows)]
    #[test]
    fn detached_flags_compose_the_documented_win32_values() {
        use super::{detached_flags, CREATE_BREAKAWAY_FROM_JOB, DETACHED_PROCESS};
        assert_eq!(DETACHED_PROCESS, 0x0000_0008);
        assert_eq!(CREATE_BREAKAWAY_FROM_JOB, 0x0100_0000);
        assert_eq!(detached_flags(true), 0x0100_0008);
        assert_eq!(detached_flags(false), 0x0000_0008);
        assert_eq!(
            detached_flags(true) & !CREATE_BREAKAWAY_FROM_JOB,
            detached_flags(false),
            "the fallback keeps every bit except breakaway"
        );
    }

    // T-244 happy path + boundary: inside a package the child stays in the
    // package job (no breakaway bit), outside it keeps T-182's breakaway.
    #[cfg(windows)]
    #[test]
    fn breakaway_is_dropped_only_inside_a_package() {
        use super::{breakaway_wanted, detached_flags, CREATE_BREAKAWAY_FROM_JOB};
        assert!(!breakaway_wanted(true));
        assert!(breakaway_wanted(false));
        assert_eq!(
            detached_flags(breakaway_wanted(true)) & CREATE_BREAKAWAY_FROM_JOB,
            0
        );
        assert_ne!(
            detached_flags(breakaway_wanted(false)) & CREATE_BREAKAWAY_FROM_JOB,
            0
        );
    }

    // T-244: a directory is a package install dir iff `AppxManifest.xml` is a
    // file in it. Misuse: a *directory* with that name does not count.
    #[test]
    fn appx_manifest_file_marks_a_packaged_layout() {
        use super::{is_packaged_layout, PACKAGE_MANIFEST};
        let plain = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("tempdir: {err}"),
        };
        assert!(!is_packaged_layout(plain.path()));

        let fake = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("tempdir: {err}"),
        };
        if let Err(err) = std::fs::create_dir(fake.path().join(PACKAGE_MANIFEST)) {
            panic!("create_dir: {err}");
        }
        assert!(!is_packaged_layout(fake.path()));

        if let Err(err) = std::fs::write(plain.path().join(PACKAGE_MANIFEST), "<Package/>") {
            panic!("write: {err}");
        }
        assert!(is_packaged_layout(plain.path()));
    }
}
