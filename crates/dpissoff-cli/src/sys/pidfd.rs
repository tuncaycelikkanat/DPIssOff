//! Race-safe Linux `pidfd` verification, signal delivery, and controlled child guards
//! (`REQ-V2-F09`, `REQ-V2-F10`, `REQ-V2-I03`, `T-V2-4.1`, `T-V2-4.2`).
//!
//! All syscalls (`pidfd_open(2)`, `pidfd_send_signal(2)`, `geteuid(2)`) use safe
//! `rustix` wrappers under `#![forbid(unsafe_code)]`.

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::os::fd::OwnedFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use dpissoff_core::session::{ProcessIdentity, ProcessVerification, parse_proc_stat};
use dpissoff_core::{CoreError, CoreResult, ensure_non_root_euid, parse_proc_status_euid};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, geteuid, pidfd_open, pidfd_send_signal};

const DEFAULT_KILL_REAP_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_DROP_TIMEOUT: Duration = Duration::from_millis(100);
const REAP_POLL_INTERVAL: Duration = Duration::from_millis(5);

const PROXY_ENV_VARS: [&str; 6] = [
    "ALL_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "all_proxy",
    "https_proxy",
    "http_proxy",
];

/// Supported process termination signals sent through a verified `pidfd` handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSignal {
    /// Graceful termination request (`SIGTERM`).
    Term,
    /// Unconditional termination (`SIGKILL`).
    Kill,
}

impl ProcessSignal {
    const fn into_rustix(self) -> Signal {
        match self {
            Self::Term => Signal::TERM,
            Self::Kill => Signal::KILL,
        }
    }
}

/// Static, non-leaking signal delivery failure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalError {
    /// Target process had already exited before signal delivery (`ESRCH`).
    ProcessExited,
    /// Caller lacks permission to signal the target process (`EPERM`).
    PermissionDenied,
    /// Kernel or target does not support `pidfd_send_signal` (`ENOSYS`/`EINVAL`).
    Unsupported,
    /// Unexpected signal delivery error.
    Failed,
}

impl fmt::Display for SignalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessExited => f.write_str("target process has already exited"),
            Self::PermissionDenied => f.write_str("permission denied signaling target process"),
            Self::Unsupported => f.write_str("pidfd signaling is unsupported on this kernel"),
            Self::Failed => f.write_str("failed to signal target process"),
        }
    }
}

impl std::error::Error for SignalError {}

/// Abstraction over a verified, signal-capable process handle (`pidfd` or mock).
pub trait SignallableProcess: Send + Sync {
    /// Sends `signal` to the process bound to this handle.
    fn send_signal(&self, signal: ProcessSignal) -> Result<(), SignalError>;
}

/// Kernel `pidfd` handle verified against both UID and `(pid, start_time_ticks)`.
#[derive(Debug)]
pub struct VerifiedProcessHandle {
    pidfd: OwnedFd,
}

impl SignallableProcess for VerifiedProcessHandle {
    fn send_signal(&self, signal: ProcessSignal) -> Result<(), SignalError> {
        match pidfd_send_signal(&self.pidfd, signal.into_rustix()) {
            Ok(()) => Ok(()),
            Err(Errno::SRCH) => Err(SignalError::ProcessExited),
            Err(Errno::PERM) => Err(SignalError::PermissionDenied),
            Err(Errno::NOSYS | Errno::NOTSUP | Errno::INVAL | Errno::BADF) => {
                Err(SignalError::Unsupported)
            }
            Err(_) => Err(SignalError::Failed),
        }
    }
}

/// Outcome of opening a verified process handle for a stored [`ProcessIdentity`].
#[derive(Debug)]
pub enum ProcessOpenOutcome<H> {
    /// Live, UID-matched process with matching `start_time_ticks` and pinned handle.
    Alive(H),
    /// Matching process instance exists only as an unreaped zombie/dead task.
    Zombie,
    /// Process no longer exists (`ESRCH` / missing procfs entry).
    Exited,
    /// PID currently belongs to a different process (`start_time_ticks` mismatch).
    PidReused {
        /// Observed `/proc/<pid>/stat` start time in clock ticks.
        observed_start_time_ticks: u64,
    },
    /// Inspection failed due to permissions, UID mismatch, or kernel/procfs error.
    Unverifiable,
}

impl<H> ProcessOpenOutcome<H> {
    /// Converts this outcome into a handle-free [`ProcessVerification`].
    #[must_use]
    pub fn as_verification(&self) -> ProcessVerification {
        match self {
            Self::Alive(_) => ProcessVerification::Alive,
            Self::Zombie => ProcessVerification::Zombie,
            Self::Exited => ProcessVerification::Exited,
            Self::PidReused {
                observed_start_time_ticks,
            } => ProcessVerification::PidReused {
                observed_start_time_ticks: *observed_start_time_ticks,
            },
            Self::Unverifiable => ProcessVerification::Unverifiable,
        }
    }
}

/// Inspects stored [`ProcessIdentity`] records and optionally opens a verified handle.
pub trait ProcessInspector: Send + Sync {
    /// Verified signal handle returned for live processes.
    type Handle: SignallableProcess;

    /// Verifies whether `expected` is still alive without needing to signal it.
    fn verify(&self, expected: ProcessIdentity) -> ProcessVerification {
        self.open_verified(expected).as_verification()
    }

    /// Pins and verifies `expected`, returning a [`SignallableProcess`] handle only if the
    /// live kernel process matches `expected_uid` and `(pid, start_time_ticks)`.
    fn open_verified(&self, expected: ProcessIdentity) -> ProcessOpenOutcome<Self::Handle>;
}

/// Linux procfs + `pidfd_open(2)` implementation enforcing non-root UID matching and
/// `(pid, start_time_ticks)` verification (`REQ-V2-I03`).
#[derive(Debug, Clone, Copy)]
pub struct LinuxProcessInspector {
    expected_uid: u32,
}

impl LinuxProcessInspector {
    /// Constructs an inspector pinned to the verified current non-root process EUID.
    pub fn from_current_process() -> CoreResult<Self> {
        let uid = geteuid().as_raw();
        ensure_non_root_euid(Some(uid))?;
        Ok(Self { expected_uid: uid })
    }

    /// Constructs an inspector enforcing a specific non-root owner UID.
    pub fn with_expected_uid(expected_uid: u32) -> CoreResult<Self> {
        ensure_non_root_euid(Some(expected_uid))?;
        Ok(Self { expected_uid })
    }

    /// Returns the expected owner UID enforced during verification.
    #[must_use]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }
}

impl ProcessInspector for LinuxProcessInspector {
    type Handle = VerifiedProcessHandle;

    fn open_verified(&self, expected: ProcessIdentity) -> ProcessOpenOutcome<Self::Handle> {
        if ensure_non_root_euid(Some(self.expected_uid)).is_err() {
            return ProcessOpenOutcome::Unverifiable;
        }

        let Some(pid) = u32_to_pid(expected.pid()) else {
            return ProcessOpenOutcome::Unverifiable;
        };

        // Pin the kernel `struct pid` before inspecting `/proc/<pid>/stat` so an
        // intervening exit/reuse cannot direct a signal to a newly spawned unrelated task.
        let pidfd = match pidfd_open(pid, PidfdFlags::NONBLOCK) {
            Ok(fd) => fd,
            Err(Errno::SRCH) => return ProcessOpenOutcome::Exited,
            Err(_) => return ProcessOpenOutcome::Unverifiable,
        };

        let stat_path = format!("/proc/{}/stat", expected.pid());
        let stat_raw = match fs::read_to_string(&stat_path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == ErrorKind::NotFound => return ProcessOpenOutcome::Exited,
            Err(_) => return ProcessOpenOutcome::Unverifiable,
        };

        let Some(stat_info) = parse_proc_stat(&stat_raw) else {
            return ProcessOpenOutcome::Unverifiable;
        };

        let status_path = format!("/proc/{}/status", expected.pid());
        let status_raw = match fs::read_to_string(&status_path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == ErrorKind::NotFound => return ProcessOpenOutcome::Exited,
            Err(_) => return ProcessOpenOutcome::Unverifiable,
        };
        if parse_proc_status_euid(&status_raw) != Some(self.expected_uid) {
            return ProcessOpenOutcome::Unverifiable;
        }

        if stat_info.pid != expected.pid()
            || stat_info.start_time_ticks != expected.start_time_ticks()
        {
            return ProcessOpenOutcome::PidReused {
                observed_start_time_ticks: stat_info.start_time_ticks,
            };
        }

        if !stat_info.is_alive_non_zombie() {
            return ProcessOpenOutcome::Zombie;
        }

        ProcessOpenOutcome::Alive(VerifiedProcessHandle { pidfd })
    }
}

/// Reads the live `(pid, start_time_ticks)` identity of the current process.
pub fn current_process_identity() -> CoreResult<ProcessIdentity> {
    inspect_process_identity(std::process::id())
}

/// Reads `/proc/<pid>/stat` to construct a validated [`ProcessIdentity`].
pub fn inspect_process_identity(pid: u32) -> CoreResult<ProcessIdentity> {
    if pid == 0 {
        return Err(CoreError::InvalidMetadata(
            "process pid must be positive non-zero".to_owned(),
        ));
    }
    let stat_path = format!("/proc/{pid}/stat");
    let stat_raw = fs::read_to_string(&stat_path).map_err(|_| {
        CoreError::RuntimeDirectory("failed to read /proc/<pid>/stat for process identity".into())
    })?;
    let stat_info = parse_proc_stat(&stat_raw).ok_or_else(|| {
        CoreError::InvalidMetadata("failed to parse /proc/<pid>/stat start_time_ticks".to_owned())
    })?;
    if stat_info.pid != pid {
        return Err(CoreError::InvalidMetadata(
            "procfs stat pid did not match requested process".to_owned(),
        ));
    }
    ProcessIdentity::try_new(pid, stat_info.start_time_ticks)
}

fn u32_to_pid(raw: u32) -> Option<Pid> {
    let signed = i32::try_from(raw).ok()?;
    if signed <= 0 {
        return None;
    }
    Pid::from_raw(signed)
}

/// Structured exit status classification for a reaped controlled child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExitOutcome {
    /// Child terminated normally with the reported exit code.
    Exited(i32),
    /// Child terminated via a Unix signal.
    Signaled(i32),
    /// Termination reason was neither an exit code nor a Unix signal.
    Unknown,
}

impl ChildExitOutcome {
    /// Converts a platform [`ExitStatus`] into a structured [`ChildExitOutcome`].
    #[must_use]
    pub fn from_exit_status(status: ExitStatus) -> Self {
        if let Some(code) = status.code() {
            return Self::Exited(code);
        }
        if let Some(sig) = status.signal() {
            return Self::Signaled(sig);
        }
        Self::Unknown
    }

    /// Returns `true` strictly when the child exited with status code `0`.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Exited(0))
    }
}

/// Owned child process guard capturing verified `(pid, start_time_ticks)` and a pinned
/// `pidfd` on spawn, stripping proxy env variables, and reaping/stopping on `Drop`.
#[derive(Debug)]
pub struct ControlledChildGuard {
    child: Option<Child>,
    identity: ProcessIdentity,
    handle: VerifiedProcessHandle,
}

impl ControlledChildGuard {
    /// Spawns an absolute executable path directly via `execve` semantics (never via a
    /// shell), clears proxy environment variables, and records its pinned [`ProcessIdentity`].
    pub fn spawn_absolute(exec: &Path, args: &[&str]) -> CoreResult<Self> {
        Self::spawn_absolute_with_http_proxy(exec, args, None)
    }

    /// Spawns an absolute executable path directly via `execve` semantics (never via a
    /// shell), strips all inherited proxy environment variables, and optionally injects a
    /// validated loopback HTTP proxy URL (`HTTPS_PROXY` / `HTTP_PROXY`) for opt-in apps.
    pub fn spawn_absolute_with_http_proxy(
        exec: &Path,
        args: &[&str],
        http_proxy: Option<&str>,
    ) -> CoreResult<Self> {
        if !exec.is_absolute() {
            return Err(CoreError::InvalidArgument(
                "executable path must be absolute".to_owned(),
            ));
        }
        let exec_str = exec.to_str().ok_or_else(|| {
            CoreError::InvalidArgument("executable path must be valid UTF-8".to_owned())
        })?;
        if exec_str.chars().any(char::is_control) {
            return Err(CoreError::InvalidArgument(
                "executable path contains invalid control characters".to_owned(),
            ));
        }
        for arg in args {
            if arg.contains('\0') {
                return Err(CoreError::InvalidArgument(
                    "process argument contains NUL byte".to_owned(),
                ));
            }
        }
        if let Some(proxy_url) = http_proxy {
            let valid_loopback_http = !proxy_url.chars().any(char::is_control)
                && proxy_url
                    .strip_prefix("http://")
                    .and_then(|host_port| host_port.parse::<std::net::SocketAddr>().ok())
                    .is_some_and(|addr| addr.ip().is_loopback() && addr.port() != 0);
            if !valid_loopback_http {
                return Err(CoreError::InvalidArgument(
                    "opt-in HTTP proxy env URL must target loopback http://127.0.0.1:<port> or http://[::1]:<port>".to_owned(),
                ));
            }
        }

        let mut cmd = Command::new(exec);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for var in PROXY_ENV_VARS {
            cmd.env_remove(var);
        }
        if let Some(proxy_url) = http_proxy {
            for var in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
                cmd.env(var, proxy_url);
            }
        }

        let mut child = cmd.spawn().map_err(|_| {
            CoreError::RuntimeDirectory("failed to spawn controlled child process".to_owned())
        })?;

        let pid = child.id();
        let pid_wrapped = match u32_to_pid(pid) {
            Some(p) => p,
            None => {
                abort_unreaped_child(&mut child);
                return Err(CoreError::RuntimeDirectory(
                    "spawned child returned invalid pid".to_owned(),
                ));
            }
        };

        let pidfd = match pidfd_open(pid_wrapped, PidfdFlags::NONBLOCK) {
            Ok(fd) => fd,
            Err(_) => {
                abort_unreaped_child(&mut child);
                return Err(CoreError::RuntimeDirectory(
                    "failed to open pidfd for spawned child process".to_owned(),
                ));
            }
        };

        let identity = match inspect_process_identity(pid) {
            Ok(id) => id,
            Err(err) => {
                abort_unreaped_child(&mut child);
                return Err(err);
            }
        };

        Ok(Self {
            child: Some(child),
            identity,
            handle: VerifiedProcessHandle { pidfd },
        })
    }

    /// Returns the captured [`ProcessIdentity`] (`pid`, `start_time_ticks`).
    #[must_use]
    pub const fn identity(&self) -> ProcessIdentity {
        self.identity
    }

    /// Returns a reference to the pinned [`VerifiedProcessHandle`].
    #[must_use]
    pub const fn handle(&self) -> &VerifiedProcessHandle {
        &self.handle
    }

    /// Returns `true` once the child process exit status has been collected and reaped.
    #[must_use]
    pub const fn is_reaped(&self) -> bool {
        self.child.is_none()
    }

    /// Polls whether the child has already exited and been reaped.
    pub fn try_wait(&mut self) -> CoreResult<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else {
            return Err(CoreError::RuntimeDirectory(
                "child process has already been reaped".to_owned(),
            ));
        };
        let status = child.try_wait().map_err(|_| {
            CoreError::RuntimeDirectory("failed to poll controlled child status".to_owned())
        })?;
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    /// Waits up to `timeout` for the child to exit naturally and reaps it cleanly.
    pub fn wait_bounded(&mut self, timeout: Duration) -> CoreResult<Option<ChildExitOutcome>> {
        let Some(child) = self.child.as_mut() else {
            return Err(CoreError::RuntimeDirectory(
                "child process has already been reaped".to_owned(),
            ));
        };
        let status = reap_child_bounded(child, timeout)?;
        if let Some(exit_status) = status {
            self.child = None;
            return Ok(Some(ChildExitOutcome::from_exit_status(exit_status)));
        }
        Ok(None)
    }

    /// Sends `SIGTERM` via `pidfd_send_signal`, waits up to `grace`, and escalates to
    /// `SIGKILL` with a bounded reap timeout so cleanup cannot block indefinitely.
    pub fn terminate_gracefully(&mut self, grace: Duration) -> CoreResult<ExitStatus> {
        terminate_child_with_signaler(
            &mut self.child,
            &self.handle,
            grace,
            DEFAULT_KILL_REAP_TIMEOUT,
        )
    }
}

impl Drop for ControlledChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop_child_with_signaler(
                &mut child,
                &self.handle,
                DEFAULT_DROP_TIMEOUT,
                DEFAULT_DROP_TIMEOUT,
            );
        }
    }
}

fn abort_unreaped_child(child: &mut Child) {
    let _ = child.kill();
    let _ = reap_child_bounded(child, DEFAULT_DROP_TIMEOUT);
}

fn reap_child_bounded(child: &mut Child, timeout: Duration) -> CoreResult<Option<ExitStatus>> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = child.try_wait().map_err(|_| {
            CoreError::RuntimeDirectory("failed to poll controlled child status".to_owned())
        })?;
        if status.is_some() {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(REAP_POLL_INTERVAL);
    }
}

fn terminate_child_with_signaler<S: SignallableProcess>(
    child_slot: &mut Option<Child>,
    signaler: &S,
    grace: Duration,
    kill_reap_timeout: Duration,
) -> CoreResult<ExitStatus> {
    let Some(child) = child_slot.as_mut() else {
        return Err(CoreError::RuntimeDirectory(
            "child process has already been reaped".to_owned(),
        ));
    };
    if let Some(status) = child
        .try_wait()
        .map_err(|_| CoreError::RuntimeDirectory("failed to poll controlled child status".into()))?
    {
        *child_slot = None;
        return Ok(status);
    }

    match signaler.send_signal(ProcessSignal::Term) {
        Ok(()) => {
            if let Some(status) = reap_child_bounded(child, grace)? {
                *child_slot = None;
                return Ok(status);
            }
        }
        Err(SignalError::ProcessExited) => {
            if let Some(status) = reap_child_bounded(child, kill_reap_timeout)? {
                *child_slot = None;
                return Ok(status);
            }
            return Err(CoreError::RuntimeDirectory(
                "exited controlled child process did not complete reap within bounded timeout"
                    .to_owned(),
            ));
        }
        Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {}
    }

    match signaler.send_signal(ProcessSignal::Kill) {
        Ok(()) | Err(SignalError::ProcessExited) => {
            if let Some(status) = reap_child_bounded(child, kill_reap_timeout)? {
                *child_slot = None;
                Ok(status)
            } else {
                Err(CoreError::RuntimeDirectory(
                    "controlled child process did not exit within bounded SIGKILL reap timeout"
                        .to_owned(),
                ))
            }
        }
        Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {
            Err(CoreError::RuntimeDirectory(
                "failed to deliver termination signal to controlled child process".to_owned(),
            ))
        }
    }
}

fn drop_child_with_signaler<S: SignallableProcess>(
    child: &mut Child,
    signaler: &S,
    term_grace: Duration,
    kill_reap_timeout: Duration,
) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }

    match signaler.send_signal(ProcessSignal::Term) {
        Ok(()) => {
            if matches!(reap_child_bounded(child, term_grace), Ok(Some(_))) {
                return;
            }
        }
        Err(SignalError::ProcessExited) => {
            let _ = reap_child_bounded(child, kill_reap_timeout);
            return;
        }
        Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {}
    }

    match signaler.send_signal(ProcessSignal::Kill) {
        Ok(()) | Err(SignalError::ProcessExited) => {
            let _ = reap_child_bounded(child, kill_reap_timeout);
        }
        Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {}
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::path::Path;

    use super::*;

    #[test]
    fn verifies_current_process_identity_and_fail_closed_uid_mismatch() -> Result<(), Box<dyn Error>>
    {
        let inspector = LinuxProcessInspector::from_current_process()?;
        let self_id = current_process_identity()?;
        assert_eq!(inspector.verify(self_id), ProcessVerification::Alive);

        let wrong_uid = inspector.expected_uid().saturating_add(1).max(1);
        let mismatch_inspector = LinuxProcessInspector::with_expected_uid(wrong_uid)?;
        assert_eq!(
            mismatch_inspector.verify(self_id),
            ProcessVerification::Unverifiable
        );

        assert!(matches!(
            LinuxProcessInspector::with_expected_uid(0),
            Err(CoreError::RootForbidden)
        ));

        for (err, expected_substr) in [
            (SignalError::ProcessExited, "exited"),
            (SignalError::PermissionDenied, "permission"),
            (SignalError::Unsupported, "unsupported"),
            (SignalError::Failed, "failed"),
        ] {
            let msg = err.to_string();
            assert!(!msg.chars().any(char::is_control));
            assert!(msg.contains(expected_substr));
        }

        Ok(())
    }

    #[test]
    fn controlled_child_pidfd_verifies_detects_reuse_and_terminates_cleanly()
    -> Result<(), Box<dyn Error>> {
        let inspector = LinuxProcessInspector::from_current_process()?;
        let mut child = ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/sleep"), &["30"])?;
        let identity = child.identity();

        assert!(matches!(
            inspector.open_verified(identity),
            ProcessOpenOutcome::Alive(_)
        ));

        // Simulated PID reuse (`start_time_ticks` mismatch) must fail closed without a signal.
        let reused_identity = ProcessIdentity::try_new(
            identity.pid(),
            identity.start_time_ticks().saturating_add(1),
        )?;
        assert!(matches!(
            inspector.open_verified(reused_identity),
            ProcessOpenOutcome::PidReused {
                observed_start_time_ticks
            } if observed_start_time_ticks == identity.start_time_ticks()
        ));

        // Real `SIGTERM` delivery via verified `pidfd` handle.
        match inspector.open_verified(identity) {
            ProcessOpenOutcome::Alive(handle) => {
                handle.send_signal(ProcessSignal::Term)?;
            }
            other => {
                return Err(format!("expected live handle, got {other:?}").into());
            }
        }

        let status = child.terminate_gracefully(Duration::from_millis(500))?;
        assert!(!status.success());

        // Once reaped, PID verification reports `Exited` (assuming no instant PID wrap).
        assert_eq!(inspector.verify(identity), ProcessVerification::Exited);

        Ok(())
    }

    #[test]
    fn controlled_child_drop_cleans_up_running_process() -> Result<(), Box<dyn Error>> {
        let inspector = LinuxProcessInspector::from_current_process()?;
        let identity = {
            let guard = ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/sleep"), &["30"])?;
            guard.identity()
        };
        assert_eq!(inspector.verify(identity), ProcessVerification::Exited);

        // Non-absolute path must be rejected without launching any shell.
        assert!(matches!(
            ControlledChildGuard::spawn_absolute(Path::new("sleep"), &["1"]),
            Err(CoreError::InvalidArgument(_))
        ));
        Ok(())
    }

    struct StubSignaler {
        term_res: Result<(), SignalError>,
        kill_res: Result<(), SignalError>,
    }

    impl SignallableProcess for StubSignaler {
        fn send_signal(&self, signal: ProcessSignal) -> Result<(), SignalError> {
            match signal {
                ProcessSignal::Term => self.term_res,
                ProcessSignal::Kill => self.kill_res,
            }
        }
    }

    #[test]
    fn controlled_child_termination_and_drop_handle_signal_errors_and_bounded_timeouts()
    -> Result<(), Box<dyn Error>> {
        // 1. Signal error (PermissionDenied) must fail fast without waiting `grace` or blocking.
        let child = Command::new("/usr/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut slot = Some(child);
        let denied = StubSignaler {
            term_res: Err(SignalError::PermissionDenied),
            kill_res: Err(SignalError::PermissionDenied),
        };
        let started = Instant::now();
        let res = terminate_child_with_signaler(
            &mut slot,
            &denied,
            Duration::from_secs(5),
            Duration::from_secs(5),
        );
        assert!(matches!(res, Err(CoreError::RuntimeDirectory(_))));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(slot.is_some());

        // Clean up the spawned child via `drop_child_with_signaler` failure path + real kill.
        if let Some(mut c) = slot.take() {
            let started_drop = Instant::now();
            drop_child_with_signaler(
                &mut c,
                &denied,
                Duration::from_secs(5),
                Duration::from_secs(5),
            );
            assert!(started_drop.elapsed() < Duration::from_secs(1));
            let _ = c.kill();
            let _ = reap_child_bounded(&mut c, Duration::from_millis(500));
        }

        // 2. Timeout waiting for `SIGKILL` reap also preserves `slot.is_some()` and fails honestly.
        let unkilled = Command::new("/usr/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut slot_timeout = Some(unkilled);
        let noop_sig = StubSignaler {
            term_res: Ok(()),
            kill_res: Ok(()),
        };
        let res_timeout = terminate_child_with_signaler(
            &mut slot_timeout,
            &noop_sig,
            Duration::from_millis(10),
            Duration::from_millis(10),
        );
        assert!(matches!(res_timeout, Err(CoreError::RuntimeDirectory(_))));
        assert!(slot_timeout.is_some());
        if let Some(mut c) = slot_timeout.take() {
            let _ = c.kill();
            let _ = reap_child_bounded(&mut c, Duration::from_millis(500));
        }

        // 3. Short-lived child hitting `SignalError::ProcessExited` skips `grace` and reaps
        //    within `kill_reap_timeout`, marking the child reaped.
        let short_child = Command::new("/usr/bin/sleep")
            .arg("0.03")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut slot_done = Some(short_child);
        let exited_sig = StubSignaler {
            term_res: Err(SignalError::ProcessExited),
            kill_res: Err(SignalError::ProcessExited),
        };
        let started_exited = Instant::now();
        let status = terminate_child_with_signaler(
            &mut slot_done,
            &exited_sig,
            Duration::from_secs(5),
            Duration::from_millis(500),
        )?;
        assert!(status.success());
        assert!(slot_done.is_none());
        assert!(started_exited.elapsed() < Duration::from_secs(1));

        // 4. `spawn_absolute_with_http_proxy` enforces loopback URLs and injects only HTTP(S)_PROXY.
        assert!(
            ControlledChildGuard::spawn_absolute_with_http_proxy(
                Path::new("/usr/bin/true"),
                &[],
                Some("http://192.0.2.1:8080"),
            )
            .is_err()
        );
        assert!(
            ControlledChildGuard::spawn_absolute_with_http_proxy(
                Path::new("/usr/bin/true"),
                &[],
                Some("http://127.0.0.1:4444\n"),
            )
            .is_err()
        );
        assert!(
            ControlledChildGuard::spawn_absolute_with_http_proxy(
                Path::new("/usr/bin/true"),
                &[],
                Some("http://127.0.0.1:8080@evil.com"),
            )
            .is_err()
        );
        assert!(
            ControlledChildGuard::spawn_absolute_with_http_proxy(
                Path::new("/usr/bin/true"),
                &[],
                Some("http://127.0.0.1:0"),
            )
            .is_err()
        );
        let mut injected = ControlledChildGuard::spawn_absolute_with_http_proxy(
            Path::new("/usr/bin/sleep"),
            &["5"],
            Some("http://127.0.0.1:44475"),
        )?;
        let pid = injected.identity().pid();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let environ = loop {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            let raw = std::fs::read(format!("/proc/{pid}/environ"))?;
            if comm.trim() == "sleep"
                && raw
                    .split(|&b| b == 0)
                    .any(|entry| entry == b"HTTPS_PROXY=http://127.0.0.1:44475")
            {
                break raw;
            }
            if std::time::Instant::now() >= deadline {
                break raw;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let entries: Vec<&str> = environ
            .split(|&b| b == 0)
            .filter_map(|raw| std::str::from_utf8(raw).ok())
            .collect();
        assert!(entries.contains(&"HTTPS_PROXY=http://127.0.0.1:44475"));
        assert!(entries.contains(&"HTTP_PROXY=http://127.0.0.1:44475"));
        assert!(entries.contains(&"https_proxy=http://127.0.0.1:44475"));
        assert!(entries.contains(&"http_proxy=http://127.0.0.1:44475"));
        assert!(
            !entries
                .iter()
                .any(|e| e.starts_with("ALL_PROXY=") || e.starts_with("all_proxy="))
        );
        let _ = injected.terminate_gracefully(Duration::from_millis(200))?;

        Ok(())
    }

    #[test]
    fn covers_pid_conversion_identity_errors_and_spawn_arg_guards() {
        assert!(u32_to_pid(0).is_none());
        assert!(u32_to_pid(u32::MAX).is_none());
        assert!(u32_to_pid(1).is_some());

        assert!(matches!(
            inspect_process_identity(0),
            Err(CoreError::InvalidMetadata(_))
        ));
        assert!(matches!(
            inspect_process_identity(999_999_999),
            Err(CoreError::RuntimeDirectory(_))
        ));

        assert!(matches!(
            ControlledChildGuard::spawn_absolute(Path::new("relative/bin"), &[]),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/bad\nbin"), &[]),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            ControlledChildGuard::spawn_absolute(Path::new("/usr/bin/true"), &["a\0b"]),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            ControlledChildGuard::spawn_absolute(Path::new("/nonexistent/dpissoff-bin"), &[]),
            Err(CoreError::RuntimeDirectory(_))
        ));

        // ChildExitOutcome::is_success
        assert!(ChildExitOutcome::Exited(0).is_success());
        assert!(!ChildExitOutcome::Exited(1).is_success());
        assert!(!ChildExitOutcome::Signaled(15).is_success());
        assert!(!ChildExitOutcome::Unknown.is_success());
    }
}
