//! Process-bound session lifecycle coordination, stale pruning, and RAII session guards
//! (`REQ-V2-F04`, `REQ-V2-F10`, `REQ-V2-I03`, `T-V2-4.2`).

use std::path::Path;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use dpissoff_core::session::{
    ProcessIdentity, ProcessVerification, SessionId, SessionMetadata, StaleReason,
};
use dpissoff_core::{CoreError, CoreResult};

use crate::runtime::SessionStorage;
use crate::sys::pidfd::{
    ChildExitOutcome, ControlledChildGuard, ProcessInspector, ProcessOpenOutcome, ProcessSignal,
    SignalError, SignallableProcess,
};

const KILL_CONFIRM_MIN_WAIT: Duration = Duration::from_millis(50);
const KILL_CONFIRM_MAX_WAIT: Duration = Duration::from_millis(250);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const DEFAULT_ROLLBACK_GRACE: Duration = Duration::from_millis(150);

/// Observed runtime health of a persisted session record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionHealth {
    /// Both `dpissoff` session owner and launched application are live and verified.
    Active,
    /// `dpissoff` owner is live, while the recorded target application process exited or changed.
    AppExited,
    /// Session metadata is stale or corrupt and eligible for safe pruning.
    Stale(StaleReason),
    /// Process or filesystem state could not be verified (fail closed; no destructive action).
    Unverifiable,
}

/// Snapshot of a single persisted session inspected during reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    /// Validated 8-hex session ID.
    pub session_id: SessionId,
    /// Parsed and validated metadata, if readable and schema-valid.
    pub metadata: Option<SessionMetadata>,
    /// Classified liveness/staleness state.
    pub health: SessionHealth,
    /// `true` if this reconciliation pass pruned the stale/corrupt session record.
    pub pruned: bool,
}

/// Summary produced by [`SessionManager::reconcile_sessions`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconcileReport {
    /// Inspected sessions sorted deterministically by `session_id`.
    pub sessions: Vec<SessionSnapshot>,
    /// Count of stale/corrupt session metadata files safely removed.
    pub pruned_sessions: usize,
    /// Count of orphaned `.tmp-*` files safely removed.
    pub pruned_temp_files: usize,
}

/// Outcome of [`SessionManager::terminate_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminateOutcome {
    /// No metadata file existed for `session_id`.
    NotFound,
    /// Recorded owner had already exited / been PID-reused / was corrupt; zero signals sent.
    AlreadyStalePruned(StaleReason),
    /// Verified `dpissoff` owner exited cleanly after `SIGTERM` via `pidfd`.
    TerminatedGracefully,
    /// Verified `dpissoff` owner ignored `SIGTERM` within grace period and exited after `SIGKILL`.
    TerminatedForced,
    /// Verification or signal delivery failed closed; session record preserved and not forcefully purged.
    Unverifiable,
}

/// Coordinates runtime session listing, stale pruning, PID-reuse-safe termination, and
/// orphaned temp-file cleanup across [`SessionStorage`] and [`ProcessInspector`].
#[derive(Debug, Clone)]
pub struct SessionManager<S, I> {
    storage: Arc<S>,
    inspector: I,
}

impl<S, I> SessionManager<S, I>
where
    S: SessionStorage,
    I: ProcessInspector,
{
    /// Creates a new [`SessionManager`].
    #[must_use]
    pub const fn new(storage: Arc<S>, inspector: I) -> Self {
        Self { storage, inspector }
    }

    /// Returns the underlying session storage handle.
    #[must_use]
    pub const fn storage(&self) -> &Arc<S> {
        &self.storage
    }

    /// Returns the process inspector used for PID + start-time verification.
    #[must_use]
    pub const fn inspector(&self) -> &I {
        &self.inspector
    }

    /// Inspects all persisted sessions (and optionally prunes stale/corrupt records and
    /// orphaned `.tmp-*` files) without ever emitting signals.
    pub fn reconcile_sessions(
        &self,
        prune_stale: bool,
        min_temp_age: Duration,
    ) -> CoreResult<ReconcileReport> {
        let pruned_temp_files = if prune_stale {
            self.storage.prune_orphaned_temp_files(min_temp_age)?
        } else {
            0
        };

        let ids = self.storage.list_session_ids()?;
        let mut sessions = Vec::with_capacity(ids.len());
        let mut pruned_sessions = 0_usize;

        for session_id in ids {
            match self.storage.read_session_if_exists(&session_id) {
                Ok(None) => {}
                Ok(Some(metadata)) => {
                    let owner_id = metadata.dpissoff_identity();
                    let (health, should_prune) = match self.inspector.verify(owner_id) {
                        ProcessVerification::Alive => {
                            let health = match self.inspector.verify(metadata.app_identity()) {
                                ProcessVerification::Alive => SessionHealth::Active,
                                ProcessVerification::Exited
                                | ProcessVerification::Zombie
                                | ProcessVerification::PidReused { .. } => SessionHealth::AppExited,
                                ProcessVerification::Unverifiable => SessionHealth::Unverifiable,
                            };
                            (health, false)
                        }
                        ProcessVerification::Exited | ProcessVerification::Zombie => {
                            (SessionHealth::Stale(StaleReason::OwnerExited), prune_stale)
                        }
                        ProcessVerification::PidReused { .. } => (
                            SessionHealth::Stale(StaleReason::OwnerPidReused),
                            prune_stale,
                        ),
                        ProcessVerification::Unverifiable => (SessionHealth::Unverifiable, false),
                    };

                    let pruned = if should_prune {
                        self.storage
                            .remove_session_if_identity_matches(&session_id, owner_id)?
                    } else {
                        false
                    };
                    if pruned {
                        pruned_sessions += 1;
                    }

                    sessions.push(SessionSnapshot {
                        session_id,
                        metadata: Some(metadata),
                        health,
                        pruned,
                    });
                }
                Err(CoreError::InvalidMetadata(_)) => {
                    let pruned = if prune_stale {
                        self.storage.remove_verified_corrupt_session(&session_id)?
                    } else {
                        false
                    };
                    if pruned {
                        pruned_sessions += 1;
                    }
                    sessions.push(SessionSnapshot {
                        session_id,
                        metadata: None,
                        health: SessionHealth::Stale(StaleReason::CorruptMetadata),
                        pruned,
                    });
                }
                Err(CoreError::FilesystemSecurity(_)) => {
                    sessions.push(SessionSnapshot {
                        session_id,
                        metadata: None,
                        health: SessionHealth::Unverifiable,
                        pruned: false,
                    });
                }
                Err(err) => return Err(err),
            }
        }

        Ok(ReconcileReport {
            sessions,
            pruned_sessions,
            pruned_temp_files,
        })
    }

    /// Stops a running session only after pinning `pidfd` and verifying UID +
    /// `(dpissoff_pid, dpissoff_start_time_ticks)`. Never signals on PID reuse, zombie,
    /// corrupt metadata, or unverifiable inspection states.
    pub fn terminate_session(
        &self,
        session_id: &SessionId,
        grace_timeout: Duration,
        escalate_sigkill: bool,
    ) -> CoreResult<TerminateOutcome> {
        let metadata = match self.storage.read_session_if_exists(session_id) {
            Ok(Some(meta)) => meta,
            Ok(None) => return Ok(TerminateOutcome::NotFound),
            Err(CoreError::InvalidMetadata(_)) => {
                let _ = self.storage.remove_verified_corrupt_session(session_id)?;
                return Ok(TerminateOutcome::AlreadyStalePruned(
                    StaleReason::CorruptMetadata,
                ));
            }
            Err(CoreError::FilesystemSecurity(_)) => {
                return Ok(TerminateOutcome::Unverifiable);
            }
            Err(err) => return Err(err),
        };

        let owner_id = metadata.dpissoff_identity();
        let handle = match self.inspector.open_verified(owner_id) {
            ProcessOpenOutcome::Alive(handle) => handle,
            ProcessOpenOutcome::Exited | ProcessOpenOutcome::Zombie => {
                let _ = self
                    .storage
                    .remove_session_if_identity_matches(session_id, owner_id)?;
                return Ok(TerminateOutcome::AlreadyStalePruned(
                    StaleReason::OwnerExited,
                ));
            }
            ProcessOpenOutcome::PidReused { .. } => {
                let _ = self
                    .storage
                    .remove_session_if_identity_matches(session_id, owner_id)?;
                return Ok(TerminateOutcome::AlreadyStalePruned(
                    StaleReason::OwnerPidReused,
                ));
            }
            ProcessOpenOutcome::Unverifiable => return Ok(TerminateOutcome::Unverifiable),
        };

        match handle.send_signal(ProcessSignal::Term) {
            Ok(()) => {}
            Err(SignalError::ProcessExited) => {
                let _ = self
                    .storage
                    .remove_session_if_identity_matches(session_id, owner_id)?;
                return Ok(TerminateOutcome::AlreadyStalePruned(
                    StaleReason::OwnerExited,
                ));
            }
            Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {
                return Ok(TerminateOutcome::Unverifiable);
            }
        }

        if self.wait_until_not_alive(owner_id, grace_timeout) {
            let _ = self
                .storage
                .remove_session_if_identity_matches(session_id, owner_id)?;
            return Ok(TerminateOutcome::TerminatedGracefully);
        }

        if !escalate_sigkill {
            return Ok(TerminateOutcome::Unverifiable);
        }

        match handle.send_signal(ProcessSignal::Kill) {
            Ok(()) | Err(SignalError::ProcessExited) => {}
            Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {
                return Ok(TerminateOutcome::Unverifiable);
            }
        }

        let kill_wait = grace_timeout.clamp(KILL_CONFIRM_MIN_WAIT, KILL_CONFIRM_MAX_WAIT);
        if self.wait_until_not_alive(owner_id, kill_wait) {
            let _ = self
                .storage
                .remove_session_if_identity_matches(session_id, owner_id)?;
            return Ok(TerminateOutcome::TerminatedForced);
        }

        Ok(TerminateOutcome::Unverifiable)
    }

    /// Terminates a persisted session AND its tracked distinct `app_identity()` (if different from
    /// `dpissoff_identity()`), preserving metadata fail-closed if the application process cannot
    /// be verified or refuses termination.
    pub fn terminate_session_with_app(
        &self,
        session_id: &SessionId,
        grace_timeout: Duration,
        escalate_sigkill: bool,
    ) -> CoreResult<TerminateOutcome> {
        let mut observed_distinct_owner: Option<ProcessIdentity> = None;
        let mut app_terminated = false;
        if let Ok(Some(meta)) = self.storage.read_session_if_exists(session_id) {
            let owner_id = meta.dpissoff_identity();
            let app_id = meta.app_identity();
            if app_id != owner_id {
                observed_distinct_owner = Some(owner_id);
                match self.inspector.open_verified(app_id) {
                    ProcessOpenOutcome::Alive(app_handle) => {
                        if !self.terminate_verified_handle(
                            app_id,
                            &app_handle,
                            grace_timeout,
                            escalate_sigkill,
                        ) {
                            return Ok(TerminateOutcome::Unverifiable);
                        }
                        app_terminated = true;
                    }
                    ProcessOpenOutcome::Unverifiable => {
                        return Ok(TerminateOutcome::Unverifiable);
                    }
                    ProcessOpenOutcome::Exited
                    | ProcessOpenOutcome::Zombie
                    | ProcessOpenOutcome::PidReused { .. } => {}
                }
            }
        }
        let outcome = self.terminate_session(session_id, grace_timeout, escalate_sigkill)?;
        if outcome == TerminateOutcome::NotFound {
            if let Some(owner_id) = observed_distinct_owner {
                return Ok(self.finalize_vanished_session_owner(
                    owner_id,
                    grace_timeout,
                    escalate_sigkill,
                    app_terminated,
                ));
            }
        }
        Ok(outcome)
    }

    /// Confirms that a snapshotted session owner (`dpissoff run` supervisor) exited cleanly—or
    /// terminates it via verified handle if still alive—when stopping its scope/app caused
    /// the supervisor to remove `<session-id>.json` concurrently.
    pub fn finalize_vanished_session_owner(
        &self,
        owner_id: ProcessIdentity,
        grace_timeout: Duration,
        escalate_sigkill: bool,
        terminated_target: bool,
    ) -> TerminateOutcome {
        if self.wait_until_not_alive(owner_id, grace_timeout) {
            return if terminated_target {
                TerminateOutcome::TerminatedGracefully
            } else {
                TerminateOutcome::AlreadyStalePruned(StaleReason::OwnerExited)
            };
        }
        match self.inspector.open_verified(owner_id) {
            ProcessOpenOutcome::Alive(owner_handle) => {
                if self.terminate_verified_handle(
                    owner_id,
                    &owner_handle,
                    grace_timeout,
                    escalate_sigkill,
                ) {
                    TerminateOutcome::TerminatedGracefully
                } else {
                    TerminateOutcome::Unverifiable
                }
            }
            ProcessOpenOutcome::Exited
            | ProcessOpenOutcome::Zombie
            | ProcessOpenOutcome::PidReused { .. } => {
                if terminated_target {
                    TerminateOutcome::TerminatedGracefully
                } else {
                    TerminateOutcome::AlreadyStalePruned(StaleReason::OwnerExited)
                }
            }
            ProcessOpenOutcome::Unverifiable => TerminateOutcome::Unverifiable,
        }
    }

    fn terminate_verified_handle(
        &self,
        target: ProcessIdentity,
        handle: &I::Handle,
        grace_timeout: Duration,
        escalate_sigkill: bool,
    ) -> bool {
        match handle.send_signal(ProcessSignal::Term) {
            Ok(()) => {}
            Err(SignalError::ProcessExited) => return true,
            Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {
                return false;
            }
        }
        if self.wait_until_not_alive(target, grace_timeout) {
            return true;
        }
        if !escalate_sigkill {
            return false;
        }
        match handle.send_signal(ProcessSignal::Kill) {
            Ok(()) | Err(SignalError::ProcessExited) => {}
            Err(SignalError::PermissionDenied | SignalError::Unsupported | SignalError::Failed) => {
                return false;
            }
        }
        let kill_wait = grace_timeout.clamp(KILL_CONFIRM_MIN_WAIT, KILL_CONFIRM_MAX_WAIT);
        self.wait_until_not_alive(target, kill_wait)
    }

    fn wait_until_not_alive(
        &self,
        owner_id: dpissoff_core::session::ProcessIdentity,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            match self.inspector.verify(owner_id) {
                ProcessVerification::Exited
                | ProcessVerification::Zombie
                | ProcessVerification::PidReused { .. } => return true,
                ProcessVerification::Alive => {}
                ProcessVerification::Unverifiable => return false,
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(POLL_INTERVAL);
        }
    }
}

/// RAII lifecycle guard owning a persisted session metadata record.
///
/// Guarantees identity-verified cleanup on explicit [`Self::finish`] or when dropped
/// early due to errors or task cancellation.
#[derive(Debug)]
pub struct ManagedSession<S: SessionStorage> {
    storage: Arc<S>,
    metadata: SessionMetadata,
    active: bool,
}

impl<S: SessionStorage> ManagedSession<S> {
    /// Wraps an already-persisted [`SessionMetadata`] entry for automatic cleanup on drop.
    #[must_use]
    pub const fn new(storage: Arc<S>, metadata: SessionMetadata) -> Self {
        Self {
            storage,
            metadata,
            active: true,
        }
    }

    /// Returns the currently tracked [`SessionMetadata`].
    #[must_use]
    pub const fn metadata(&self) -> &SessionMetadata {
        &self.metadata
    }

    /// Updates persisted session metadata after enforcing immutable identity continuity
    /// (`session_id`, `profile_name`, `dpissoff_identity`, `scope_unit`), then refreshes
    /// the guard's tracked snapshot.
    pub fn update(&mut self, updated: SessionMetadata) -> CoreResult<()> {
        if !self.active {
            return Err(CoreError::InvalidMetadata(
                "cannot update an inactive managed session".to_owned(),
            ));
        }
        if updated.session_id() != self.metadata.session_id()
            || updated.profile_name() != self.metadata.profile_name()
            || updated.dpissoff_identity() != self.metadata.dpissoff_identity()
            || updated.scope_unit() != self.metadata.scope_unit()
        {
            return Err(CoreError::InvalidMetadata(
                "managed session update rejected because immutable session identity changed"
                    .to_owned(),
            ));
        }
        let _ = self.storage.update_session(&updated)?;
        self.metadata = updated;
        Ok(())
    }

    /// Returns `true` if this guard will attempt cleanup when dropped.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Explicitly removes the session record if still owned by this session's identity and
    /// disarms the `Drop` guard.
    pub fn finish(mut self) -> CoreResult<()> {
        self.active = false;
        let _ = self.storage.remove_session_if_identity_matches(
            self.metadata.session_id(),
            self.metadata.dpissoff_identity(),
        )?;
        Ok(())
    }

    /// Disarms the `Drop` guard **without** deleting the persisted session metadata,
    /// preserving visibility when a paired child process failed to terminate cleanly.
    #[must_use]
    pub fn retain_metadata(mut self) -> SessionMetadata {
        self.active = false;
        self.metadata.clone()
    }

    /// Terminates and reaps `child` before removing the persisted session record.
    /// If child termination or reaping fails, disarms `Drop` via [`Self::retain_metadata`]
    /// so stale/live child ownership metadata is preserved instead of falsely wiped.
    pub fn finish_with_child(
        self,
        child: &mut ControlledChildGuard,
        grace: Duration,
    ) -> CoreResult<ExitStatus> {
        match child.terminate_gracefully(grace) {
            Ok(status) => {
                self.finish()?;
                Ok(status)
            }
            Err(err) => {
                let _retained = self.retain_metadata();
                Err(err)
            }
        }
    }
}

impl<S: SessionStorage> Drop for ManagedSession<S> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let _ = self.storage.remove_session_if_identity_matches(
                self.metadata.session_id(),
                self.metadata.dpissoff_identity(),
            );
        }
    }
}

/// Summary of a completed or cancelled [`ControlledProcessSession`] run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlledRunReport {
    /// Exit classification reported for the controlled child process.
    pub exit: ChildExitOutcome,
    /// `true` when termination was triggered via the cancellation flag.
    pub cancelled: bool,
    /// `true` when the persisted session metadata record was safely removed.
    pub metadata_removed: bool,
}

/// Coordinates a controlled child process alongside its persisted session metadata record,
/// enforcing startup rollback on persistence failure, structured exit reporting, and
/// fail-closed metadata preservation if child cleanup fails.
#[derive(Debug)]
pub struct ControlledProcessSession<S: SessionStorage> {
    child: Option<ControlledChildGuard>,
    session: Option<ManagedSession<S>>,
}

impl<S: SessionStorage> ControlledProcessSession<S> {
    /// Spawns `exec` without invoking a shell and binds it to persisted session metadata.
    /// If `build_and_persist` fails, the child process is terminated and reaped before
    /// returning the error (startup rollback).
    pub fn start<F>(
        storage: Arc<S>,
        exec: &Path,
        args: &[&str],
        build_and_persist: F,
    ) -> CoreResult<Self>
    where
        F: FnOnce(ProcessIdentity) -> CoreResult<SessionMetadata>,
    {
        let mut child = ControlledChildGuard::spawn_absolute(exec, args)?;
        match build_and_persist(child.identity()) {
            Ok(metadata) => Ok(Self {
                child: Some(child),
                session: Some(ManagedSession::new(storage, metadata)),
            }),
            Err(err) => {
                let rollback_res = child.terminate_gracefully(DEFAULT_ROLLBACK_GRACE);
                Err(rollback_or_combine(err, rollback_res))
            }
        }
    }

    /// Returns the tracked session metadata snapshot if the session is still active.
    #[must_use]
    pub fn metadata(&self) -> Option<&SessionMetadata> {
        self.session.as_ref().map(ManagedSession::metadata)
    }

    /// Returns the captured `(pid, start_time_ticks)` identity of the child if active.
    #[must_use]
    pub fn child_identity(&self) -> Option<ProcessIdentity> {
        self.child.as_ref().map(ControlledChildGuard::identity)
    }

    /// Updates persisted session metadata after enforcing immutable identity continuity.
    pub fn update_metadata(&mut self, updated: SessionMetadata) -> CoreResult<()> {
        let Some(session) = self.session.as_mut() else {
            return Err(CoreError::InvalidMetadata(
                "cannot update inactive controlled process session".to_owned(),
            ));
        };
        session.update(updated)
    }

    /// Non-blockingly polls whether the controlled child has already exited and been reaped.
    pub fn poll_exit(&mut self) -> CoreResult<Option<ChildExitOutcome>> {
        let Some(child) = self.child.as_mut() else {
            return Err(CoreError::RuntimeDirectory(
                "controlled child is no longer active".to_owned(),
            ));
        };
        Ok(child.try_wait()?.map(ChildExitOutcome::from_exit_status))
    }

    /// Polls until the child exits naturally or `cancel` becomes `true`.
    /// Removes persisted session metadata only after the child is confirmed reaped.
    pub fn wait_until_exit_or_cancel(
        mut self,
        cancel: &AtomicBool,
        poll_interval: Duration,
        shutdown_grace: Duration,
    ) -> CoreResult<ControlledRunReport> {
        let step = poll_interval.max(Duration::from_millis(1));
        let Some(mut child) = self.child.take() else {
            return Err(CoreError::RuntimeDirectory(
                "controlled child is missing from session".to_owned(),
            ));
        };
        let Some(session) = self.session.take() else {
            let _ = child.terminate_gracefully(shutdown_grace);
            return Err(CoreError::InvalidMetadata(
                "managed session metadata handle is missing".to_owned(),
            ));
        };

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    session.finish()?;
                    return Ok(ControlledRunReport {
                        exit: ChildExitOutcome::from_exit_status(status),
                        cancelled: false,
                        metadata_removed: true,
                    });
                }
                Ok(None) => {}
                Err(err) => {
                    if let Err(term_err) = child.terminate_gracefully(shutdown_grace) {
                        let _retained = session.retain_metadata();
                        return Err(term_err);
                    }
                    let _retained = session.retain_metadata();
                    return Err(err);
                }
            }

            if cancel.load(Ordering::Acquire) {
                let status = session.finish_with_child(&mut child, shutdown_grace)?;
                return Ok(ControlledRunReport {
                    exit: ChildExitOutcome::from_exit_status(status),
                    cancelled: true,
                    metadata_removed: true,
                });
            }

            thread::sleep(step);
        }
    }

    /// Explicitly terminates the controlled child with `grace` and removes metadata only if
    /// termination succeeds; retains metadata fail-closed if child termination fails.
    pub fn terminate(mut self, grace: Duration) -> CoreResult<ControlledRunReport> {
        let Some(mut child) = self.child.take() else {
            return Err(CoreError::RuntimeDirectory(
                "controlled child is missing from session".to_owned(),
            ));
        };
        let Some(session) = self.session.take() else {
            let _ = child.terminate_gracefully(grace);
            return Err(CoreError::InvalidMetadata(
                "managed session metadata handle is missing".to_owned(),
            ));
        };

        let status = session.finish_with_child(&mut child, grace)?;
        Ok(ControlledRunReport {
            exit: ChildExitOutcome::from_exit_status(status),
            cancelled: false,
            metadata_removed: true,
        })
    }
}

impl<S: SessionStorage> Drop for ControlledProcessSession<S> {
    fn drop(&mut self) {
        if let (Some(mut child), Some(session)) = (self.child.take(), self.session.take()) {
            if !child.is_reaped() && child.terminate_gracefully(DEFAULT_ROLLBACK_GRACE).is_err() {
                let _retained = session.retain_metadata();
            }
        }
    }
}

fn rollback_or_combine(startup_err: CoreError, rollback_res: CoreResult<ExitStatus>) -> CoreError {
    match rollback_res {
        Ok(_) => startup_err,
        Err(rollback_err) => CoreError::RuntimeDirectory(format!(
            "session startup failed ({startup_err}) and child rollback failed ({rollback_err})"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dpissoff_core::config::CONFIG_SCHEMA_VERSION;
    use dpissoff_core::profile::ProfileName;
    use dpissoff_core::session::{ProcessIdentity, RawSessionMetadata};

    use super::*;

    #[derive(Debug)]
    enum MockSlot {
        Valid(SessionMetadata),
        Corrupt,
        SecurityViolation,
    }

    #[derive(Debug, Default)]
    struct MockStorage {
        slots: Mutex<BTreeMap<SessionId, MockSlot>>,
        temp_pruned: AtomicUsize,
    }

    impl MockStorage {
        fn insert_valid(&self, meta: SessionMetadata) -> Result<(), Box<dyn Error>> {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| "mock storage mutex poisoned")?;
            guard.insert(meta.session_id().clone(), MockSlot::Valid(meta));
            Ok(())
        }

        fn insert_slot(&self, id: SessionId, slot: MockSlot) -> Result<(), Box<dyn Error>> {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| "mock storage mutex poisoned")?;
            guard.insert(id, slot);
            Ok(())
        }
    }

    impl SessionStorage for MockStorage {
        fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
            let guard = self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            Ok(guard.keys().cloned().collect())
        }

        fn read_session_if_exists(
            &self,
            session_id: &SessionId,
        ) -> CoreResult<Option<SessionMetadata>> {
            let guard = self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            match guard.get(session_id) {
                None => Ok(None),
                Some(MockSlot::Valid(meta)) => Ok(Some(meta.clone())),
                Some(MockSlot::Corrupt) => {
                    Err(CoreError::InvalidMetadata("corrupt metadata".to_owned()))
                }
                Some(MockSlot::SecurityViolation) => Err(CoreError::FilesystemSecurity(
                    "untrusted file ownership".to_owned(),
                )),
            }
        }

        fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            let id = metadata.session_id().clone();
            match guard.get(&id) {
                Some(MockSlot::Valid(existing)) => {
                    if existing.profile_name() != metadata.profile_name()
                        || existing.dpissoff_identity() != metadata.dpissoff_identity()
                        || existing.scope_unit() != metadata.scope_unit()
                    {
                        return Err(CoreError::InvalidMetadata("identity mismatch".to_owned()));
                    }
                    guard.insert(id, MockSlot::Valid(metadata.clone()));
                    Ok(PathBuf::from("mock"))
                }
                Some(_) => Err(CoreError::FilesystemSecurity("bad slot".to_owned())),
                None => Err(CoreError::InvalidMetadata("missing".to_owned())),
            }
        }

        fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            Ok(guard.remove(session_id).is_some())
        }

        fn remove_session_if_identity_matches(
            &self,
            session_id: &SessionId,
            expected_owner: ProcessIdentity,
        ) -> CoreResult<bool> {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            let matches_owner = matches!(
                guard.get(session_id),
                Some(MockSlot::Valid(existing)) if existing.dpissoff_identity() == expected_owner
            );
            if matches_owner {
                guard.remove(session_id);
                Ok(true)
            } else {
                Ok(false)
            }
        }

        fn remove_verified_corrupt_session(&self, session_id: &SessionId) -> CoreResult<bool> {
            let mut guard = self
                .slots
                .lock()
                .map_err(|_| CoreError::RuntimeDirectory("mutex poisoned".to_owned()))?;
            if matches!(guard.get(session_id), Some(MockSlot::Corrupt)) {
                guard.remove(session_id);
                Ok(true)
            } else {
                Ok(false)
            }
        }

        fn prune_orphaned_temp_files(&self, _min_age: Duration) -> CoreResult<usize> {
            Ok(self.temp_pruned.swap(0, Ordering::AcqRel))
        }
    }

    #[derive(Debug, Clone)]
    struct MockProcState {
        verification: ProcessVerification,
        exit_on_term: bool,
        exit_on_kill: bool,
    }

    struct MockInspector {
        states: Mutex<BTreeMap<(u32, u64), MockProcState>>,
        sent_signals: Mutex<Vec<(ProcessIdentity, ProcessSignal)>>,
    }

    impl MockInspector {
        fn new() -> Self {
            Self {
                states: Mutex::new(BTreeMap::new()),
                sent_signals: Mutex::new(Vec::new()),
            }
        }

        fn set_state(
            &self,
            id: ProcessIdentity,
            state: MockProcState,
        ) -> Result<(), Box<dyn Error>> {
            let mut guard = self.states.lock().map_err(|_| "mutex poisoned")?;
            guard.insert((id.pid(), id.start_time_ticks()), state);
            Ok(())
        }

        fn signals(&self) -> Result<Vec<(ProcessIdentity, ProcessSignal)>, Box<dyn Error>> {
            let guard = self.sent_signals.lock().map_err(|_| "mutex poisoned")?;
            Ok(guard.clone())
        }
    }

    struct ArcMockInspector(Arc<MockInspector>);

    struct ArcMockHandle {
        id: ProcessIdentity,
        inspector: Arc<MockInspector>,
    }

    impl SignallableProcess for ArcMockHandle {
        fn send_signal(&self, signal: ProcessSignal) -> Result<(), SignalError> {
            let mut sigs = self
                .inspector
                .sent_signals
                .lock()
                .map_err(|_| SignalError::Failed)?;
            sigs.push((self.id, signal));
            drop(sigs);

            let mut states = self
                .inspector
                .states
                .lock()
                .map_err(|_| SignalError::Failed)?;
            if let Some(entry) = states.get_mut(&(self.id.pid(), self.id.start_time_ticks())) {
                let should_exit = match signal {
                    ProcessSignal::Term => entry.exit_on_term,
                    ProcessSignal::Kill => entry.exit_on_kill,
                };
                if should_exit {
                    entry.verification = ProcessVerification::Exited;
                }
            }
            Ok(())
        }
    }

    impl ProcessInspector for ArcMockInspector {
        type Handle = ArcMockHandle;

        fn open_verified(&self, expected: ProcessIdentity) -> ProcessOpenOutcome<Self::Handle> {
            let Ok(guard) = self.0.states.lock() else {
                return ProcessOpenOutcome::Unverifiable;
            };
            match guard
                .get(&(expected.pid(), expected.start_time_ticks()))
                .map(|s| s.verification)
            {
                Some(ProcessVerification::Alive) => ProcessOpenOutcome::Alive(ArcMockHandle {
                    id: expected,
                    inspector: Arc::clone(&self.0),
                }),
                Some(ProcessVerification::Zombie) => ProcessOpenOutcome::Zombie,
                Some(ProcessVerification::Exited) | None => ProcessOpenOutcome::Exited,
                Some(ProcessVerification::PidReused {
                    observed_start_time_ticks,
                }) => ProcessOpenOutcome::PidReused {
                    observed_start_time_ticks,
                },
                Some(ProcessVerification::Unverifiable) => ProcessOpenOutcome::Unverifiable,
            }
        }
    }

    fn sample_meta(
        id_hex: &str,
        owner_pid: u32,
        owner_ticks: u64,
        app_pid: u32,
        app_ticks: u64,
    ) -> CoreResult<SessionMetadata> {
        let id = SessionId::parse(id_hex)?;
        let profile = ProfileName::parse("discord")?;
        SessionMetadata::try_new(RawSessionMetadata {
            version: CONFIG_SCHEMA_VERSION,
            scope_unit: id.scope_unit(&profile),
            session_id: id,
            profile_name: profile.as_str().to_owned(),
            dpissoff_pid: owner_pid,
            dpissoff_start_time_ticks: owner_ticks,
            app_pid,
            app_start_time_ticks: app_ticks,
            listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40_000)),
            listen_v6: None,
            started_at_unix: 1_760_000_000,
        })
    }

    #[test]
    fn reconcile_and_terminate_enforce_pid_reuse_zero_signal_and_fail_closed()
    -> Result<(), Box<dyn Error>> {
        let storage = Arc::new(MockStorage::default());
        storage.temp_pruned.store(2, Ordering::Release);
        let mock_proc = Arc::new(MockInspector::new());

        let m_active = sample_meta("11111111", 100, 1000, 101, 1001)?;
        let m_app_exited = sample_meta("22222222", 200, 2000, 201, 2001)?;
        let m_owner_zombie = sample_meta("33333333", 300, 3000, 301, 3001)?;
        let m_reused = sample_meta("44444444", 400, 4000, 401, 4001)?;
        let m_unverifiable = sample_meta("55555555", 500, 5000, 501, 5001)?;
        let id_corrupt = SessionId::parse("66666666")?;
        let id_sec = SessionId::parse("77777777")?;

        for m in [
            &m_active,
            &m_app_exited,
            &m_owner_zombie,
            &m_reused,
            &m_unverifiable,
        ] {
            storage.insert_valid(m.clone())?;
        }
        storage.insert_slot(id_corrupt.clone(), MockSlot::Corrupt)?;
        storage.insert_slot(id_sec.clone(), MockSlot::SecurityViolation)?;

        mock_proc.set_state(
            m_active.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: true,
                exit_on_kill: true,
            },
        )?;
        mock_proc.set_state(
            m_active.app_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: true,
                exit_on_kill: true,
            },
        )?;
        mock_proc.set_state(
            m_app_exited.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: false,
                exit_on_kill: true,
            },
        )?;
        mock_proc.set_state(
            m_owner_zombie.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Zombie,
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        mock_proc.set_state(
            m_reused.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::PidReused {
                    observed_start_time_ticks: 9999,
                },
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        mock_proc.set_state(
            m_unverifiable.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Unverifiable,
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;

        let manager = SessionManager::new(
            Arc::clone(&storage),
            ArcMockInspector(Arc::clone(&mock_proc)),
        );

        // Non-mutating reconcile first: reports stale without deleting.
        let dry = manager.reconcile_sessions(false, Duration::from_secs(60))?;
        assert_eq!(dry.pruned_sessions, 0);
        assert_eq!(dry.pruned_temp_files, 0);
        assert_eq!(dry.sessions.len(), 7);
        assert!(mock_proc.signals()?.is_empty());

        // Pruning reconcile deletes ONLY zombie/reused/corrupt, preserving active, app_exited, and unverifiable.
        let pruned = manager.reconcile_sessions(true, Duration::from_secs(60))?;
        assert_eq!(pruned.pruned_sessions, 3);
        assert_eq!(pruned.pruned_temp_files, 2);
        assert!(mock_proc.signals()?.is_empty());
        assert_eq!(
            storage.list_session_ids()?,
            vec![
                m_active.session_id().clone(),
                m_app_exited.session_id().clone(),
                m_unverifiable.session_id().clone(),
                id_sec.clone(),
            ]
        );

        // Terminate PID-reused session directly -> zero signals and record pruned.
        let m_reused_2 = sample_meta("88888888", 400, 4000, 401, 4001)?;
        storage.insert_valid(m_reused_2.clone())?;
        assert_eq!(
            manager.terminate_session(m_reused_2.session_id(), Duration::from_millis(50), true)?,
            TerminateOutcome::AlreadyStalePruned(StaleReason::OwnerPidReused)
        );
        assert!(mock_proc.signals()?.is_empty());
        assert!(
            storage
                .read_session_if_exists(m_reused_2.session_id())?
                .is_none()
        );

        // Unverifiable & security-violating sessions fail closed with zero signals and remain intact.
        assert_eq!(
            manager.terminate_session(
                m_unverifiable.session_id(),
                Duration::from_millis(20),
                true
            )?,
            TerminateOutcome::Unverifiable
        );
        assert_eq!(
            manager.terminate_session(&id_sec, Duration::from_millis(20), true)?,
            TerminateOutcome::Unverifiable
        );
        assert!(mock_proc.signals()?.is_empty());

        // Graceful SIGTERM termination.
        assert_eq!(
            manager.terminate_session(m_active.session_id(), Duration::from_millis(50), true)?,
            TerminateOutcome::TerminatedGracefully
        );
        assert_eq!(
            mock_proc.signals()?,
            vec![(m_active.dpissoff_identity(), ProcessSignal::Term)]
        );
        assert!(
            storage
                .read_session_if_exists(m_active.session_id())?
                .is_none()
        );

        // Stubborn session ignores SIGTERM -> escalates to SIGKILL.
        assert_eq!(
            manager.terminate_session(
                m_app_exited.session_id(),
                Duration::from_millis(20),
                true
            )?,
            TerminateOutcome::TerminatedForced
        );
        assert_eq!(
            mock_proc.signals()?,
            vec![
                (m_active.dpissoff_identity(), ProcessSignal::Term),
                (m_app_exited.dpissoff_identity(), ProcessSignal::Term),
                (m_app_exited.dpissoff_identity(), ProcessSignal::Kill),
            ]
        );
        assert!(
            storage
                .read_session_if_exists(m_app_exited.session_id())?
                .is_none()
        );

        assert_eq!(
            manager.terminate_session(
                &SessionId::parse("99999999")?,
                Duration::from_millis(10),
                true
            )?,
            TerminateOutcome::NotFound
        );

        Ok(())
    }

    #[test]
    fn managed_session_guard_updates_cleans_on_drop_and_respects_identity()
    -> Result<(), Box<dyn Error>> {
        let storage = Arc::new(MockStorage::default());
        let initial = sample_meta("aaaaaaaa", 100, 1000, 101, 1001)?;
        storage.insert_valid(initial.clone())?;

        {
            let mut guard = ManagedSession::new(Arc::clone(&storage), initial.clone());
            let mut updated_raw = guard.metadata().to_raw();
            updated_raw.listen_v4 = Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41_234));
            let updated = SessionMetadata::try_new(updated_raw)?;
            guard.update(updated)?;
            assert_eq!(
                storage
                    .read_session_if_exists(initial.session_id())?
                    .map(|m| m.listen_v4().map(|a| a.port())),
                Some(Some(41_234))
            );
        }
        assert!(
            storage
                .read_session_if_exists(initial.session_id())?
                .is_none()
        );

        // Replacement record with same SessionId but different owner PID must NOT be deleted on Drop.
        storage.insert_valid(initial.clone())?;
        let guard = ManagedSession::new(Arc::clone(&storage), initial.clone());
        let replacement = sample_meta("aaaaaaaa", 999, 9999, 998, 9998)?;
        storage.insert_valid(replacement.clone())?;
        drop(guard);
        assert_eq!(
            storage.read_session_if_exists(initial.session_id())?,
            Some(replacement)
        );

        // Attempting `ManagedSession::update` with another session's ID or changed immutable
        // identity must fail closed BEFORE touching storage, leaving other sessions intact.
        let owned = sample_meta("bbbbbbbb", 100, 1000, 101, 1001)?;
        let victim = sample_meta("cccccccc", 200, 2000, 201, 2001)?;
        storage.insert_valid(owned.clone())?;
        storage.insert_valid(victim.clone())?;

        {
            let mut checked_guard = ManagedSession::new(Arc::clone(&storage), owned.clone());
            assert!(matches!(
                checked_guard.update(victim.clone()),
                Err(CoreError::InvalidMetadata(_))
            ));

            let mut changed_pid = owned.to_raw();
            changed_pid.dpissoff_pid = 999;
            assert!(matches!(
                checked_guard.update(SessionMetadata::try_new(changed_pid)?),
                Err(CoreError::InvalidMetadata(_))
            ));

            let mut changed_ticks = owned.to_raw();
            changed_ticks.dpissoff_start_time_ticks = 9999;
            assert!(matches!(
                checked_guard.update(SessionMetadata::try_new(changed_ticks)?),
                Err(CoreError::InvalidMetadata(_))
            ));

            let other_profile = ProfileName::parse("firefox")?;
            let mut changed_profile = owned.to_raw();
            changed_profile.profile_name = other_profile.as_str().to_owned();
            changed_profile.scope_unit = owned.session_id().scope_unit(&other_profile);
            assert!(matches!(
                checked_guard.update(SessionMetadata::try_new(changed_profile)?),
                Err(CoreError::InvalidMetadata(_))
            ));

            assert_eq!(checked_guard.metadata(), &owned);
            assert_eq!(
                storage.read_session_if_exists(victim.session_id())?,
                Some(victim.clone())
            );
        }
        assert!(
            storage
                .read_session_if_exists(owned.session_id())?
                .is_none()
        );
        assert_eq!(
            storage.read_session_if_exists(victim.session_id())?,
            Some(victim)
        );

        // `retain_metadata` preserves persisted record across Drop; `finish_with_child`
        // preserves metadata on failed termination and removes it on successful termination.
        let retained_meta = sample_meta("dddddddd", 300, 3000, 301, 3001)?;
        storage.insert_valid(retained_meta.clone())?;
        let retain_guard = ManagedSession::new(Arc::clone(&storage), retained_meta.clone());
        assert!(retain_guard.is_active());
        let out_meta = retain_guard.retain_metadata();
        assert_eq!(out_meta, retained_meta);
        assert_eq!(
            storage.read_session_if_exists(retained_meta.session_id())?,
            Some(retained_meta)
        );

        // Stubborn session refusing SIGTERM and SIGKILL must return `Unverifiable` and keep record.
        let unkillable = sample_meta("eeeeeeee", 444, 4444, 445, 4445)?;
        storage.insert_valid(unkillable.clone())?;
        let mock_proc2 = Arc::new(MockInspector::new());
        mock_proc2.set_state(
            unkillable.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        let mgr2 = SessionManager::new(Arc::clone(&storage), ArcMockInspector(mock_proc2));
        assert_eq!(
            mgr2.terminate_session(unkillable.session_id(), Duration::from_millis(10), true)?,
            TerminateOutcome::Unverifiable
        );
        assert!(
            storage
                .read_session_if_exists(unkillable.session_id())?
                .is_some()
        );

        // `rollback_or_combine` preserves original startup error when rollback succeeds and
        // surfaces rollback failures honestly (M5-L03).
        let ok_status = std::process::Command::new("/usr/bin/true").status()?;
        let preserved = rollback_or_combine(
            CoreError::InvalidMetadata("persist failed".to_owned()),
            Ok(ok_status),
        );
        assert_eq!(
            preserved,
            CoreError::InvalidMetadata("persist failed".to_owned())
        );

        let combined = rollback_or_combine(
            CoreError::InvalidMetadata("persist failed".to_owned()),
            Err(CoreError::RuntimeDirectory("reap timeout".to_owned())),
        );
        let combined_msg = combined.to_string();
        assert!(combined_msg.contains("persist failed"));
        assert!(combined_msg.contains("child rollback failed"));
        assert!(combined_msg.contains("reap timeout"));

        // `terminate_session_with_app` terminates distinct `app_identity` and preserves metadata
        // fail-closed if the app refuses termination.
        let distinct_fail = sample_meta("ffffffff", 555, 5555, 556, 5556)?;
        storage.insert_valid(distinct_fail.clone())?;
        let mock_proc3 = Arc::new(MockInspector::new());
        mock_proc3.set_state(
            distinct_fail.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: true,
                exit_on_kill: true,
            },
        )?;
        mock_proc3.set_state(
            distinct_fail.app_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        let mgr3 = SessionManager::new(
            Arc::clone(&storage),
            ArcMockInspector(Arc::clone(&mock_proc3)),
        );
        assert_eq!(
            mgr3.terminate_session_with_app(
                distinct_fail.session_id(),
                Duration::from_millis(10),
                true
            )?,
            TerminateOutcome::Unverifiable
        );
        assert!(
            storage
                .read_session_if_exists(distinct_fail.session_id())?
                .is_some()
        );

        mock_proc3.set_state(
            distinct_fail.app_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: true,
                exit_on_kill: true,
            },
        )?;
        assert_eq!(
            mgr3.terminate_session_with_app(
                distinct_fail.session_id(),
                Duration::from_millis(10),
                true
            )?,
            TerminateOutcome::TerminatedGracefully
        );
        assert!(
            storage
                .read_session_if_exists(distinct_fail.session_id())?
                .is_none()
        );

        // Racing storage simulating live supervisor removing metadata right after `app_id` dies.
        struct RacingStorage {
            inner: Arc<MockStorage>,
            proc: Arc<MockInspector>,
            race_sid: SessionId,
            race_owner: ProcessIdentity,
            reads: AtomicUsize,
        }
        impl SessionStorage for RacingStorage {
            fn list_session_ids(&self) -> CoreResult<Vec<SessionId>> {
                self.inner.list_session_ids()
            }
            fn read_session_if_exists(
                &self,
                session_id: &SessionId,
            ) -> CoreResult<Option<SessionMetadata>> {
                let n = self.reads.fetch_add(1, Ordering::SeqCst);
                if session_id == &self.race_sid && n == 1 {
                    let _ = self
                        .inner
                        .remove_session_if_identity_matches(session_id, self.race_owner);
                    let _ = self.proc.set_state(
                        self.race_owner,
                        MockProcState {
                            verification: ProcessVerification::Exited,
                            exit_on_term: true,
                            exit_on_kill: true,
                        },
                    );
                }
                self.inner.read_session_if_exists(session_id)
            }
            fn update_session(&self, metadata: &SessionMetadata) -> CoreResult<PathBuf> {
                self.inner.update_session(metadata)
            }
            fn remove_session_if_exists(&self, session_id: &SessionId) -> CoreResult<bool> {
                self.inner.remove_session_if_exists(session_id)
            }
            fn remove_session_if_identity_matches(
                &self,
                session_id: &SessionId,
                expected_owner: ProcessIdentity,
            ) -> CoreResult<bool> {
                self.inner
                    .remove_session_if_identity_matches(session_id, expected_owner)
            }
            fn remove_verified_corrupt_session(&self, session_id: &SessionId) -> CoreResult<bool> {
                self.inner.remove_verified_corrupt_session(session_id)
            }
            fn prune_orphaned_temp_files(&self, min_age: Duration) -> CoreResult<usize> {
                self.inner.prune_orphaned_temp_files(min_age)
            }
        }

        let raced_meta = sample_meta("11223344", 601, 6001, 602, 6002)?;
        storage.insert_valid(raced_meta.clone())?;
        let mock_proc4 = Arc::new(MockInspector::new());
        mock_proc4.set_state(
            raced_meta.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: true,
                exit_on_kill: true,
            },
        )?;
        mock_proc4.set_state(
            raced_meta.app_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: true,
                exit_on_kill: true,
            },
        )?;
        let raced_storage = Arc::new(RacingStorage {
            inner: Arc::clone(&storage),
            proc: Arc::clone(&mock_proc4),
            race_sid: raced_meta.session_id().clone(),
            race_owner: raced_meta.dpissoff_identity(),
            reads: AtomicUsize::new(0),
        });
        let mgr4 = SessionManager::new(raced_storage, ArcMockInspector(Arc::clone(&mock_proc4)));
        assert_eq!(
            mgr4.terminate_session_with_app(
                raced_meta.session_id(),
                Duration::from_millis(20),
                true
            )?,
            TerminateOutcome::TerminatedGracefully
        );

        // `finalize_vanished_session_owner` handles live, refusing, and unverifiable owners.
        let live_owner = ProcessIdentity::try_new(701, 7001)?;
        mock_proc4.set_state(
            live_owner,
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: true,
                exit_on_kill: true,
            },
        )?;
        assert_eq!(
            mgr4.finalize_vanished_session_owner(
                live_owner,
                Duration::from_millis(10),
                true,
                false
            ),
            TerminateOutcome::TerminatedGracefully
        );
        let stubborn_owner = ProcessIdentity::try_new(702, 7002)?;
        mock_proc4.set_state(
            stubborn_owner,
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        assert_eq!(
            mgr4.finalize_vanished_session_owner(
                stubborn_owner,
                Duration::from_millis(10),
                true,
                true
            ),
            TerminateOutcome::Unverifiable
        );
        let unv_owner = ProcessIdentity::try_new(703, 7003)?;
        mock_proc4.set_state(
            unv_owner,
            MockProcState {
                verification: ProcessVerification::Unverifiable,
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        assert_eq!(
            mgr4.finalize_vanished_session_owner(unv_owner, Duration::from_millis(10), true, true),
            TerminateOutcome::Unverifiable
        );

        Ok(())
    }

    #[test]
    fn terminate_and_managed_session_cover_remaining_error_and_stale_branches()
    -> Result<(), Box<dyn Error>> {
        let storage = Arc::new(MockStorage::default());
        let mock_proc = Arc::new(MockInspector::new());
        let mgr = SessionManager::new(
            Arc::clone(&storage),
            ArcMockInspector(Arc::clone(&mock_proc)),
        );

        // NotFound, CorruptMetadata, SecurityViolation
        let missing = SessionId::parse("00001111")?;
        assert_eq!(
            mgr.terminate_session(&missing, Duration::from_millis(10), true)?,
            TerminateOutcome::NotFound
        );
        let corrupt = SessionId::parse("00002222")?;
        storage.insert_slot(corrupt.clone(), MockSlot::Corrupt)?;
        assert_eq!(
            mgr.terminate_session(&corrupt, Duration::from_millis(10), true)?,
            TerminateOutcome::AlreadyStalePruned(StaleReason::CorruptMetadata)
        );
        let sec = SessionId::parse("00003333")?;
        storage.insert_slot(sec.clone(), MockSlot::SecurityViolation)?;
        assert_eq!(
            mgr.terminate_session(&sec, Duration::from_millis(10), true)?,
            TerminateOutcome::Unverifiable
        );

        // PidReused owner pruned cleanly
        let reused_meta = sample_meta("00004444", 801, 8001, 801, 8001)?;
        storage.insert_valid(reused_meta.clone())?;
        mock_proc.set_state(
            reused_meta.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::PidReused {
                    observed_start_time_ticks: 9999,
                },
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        assert_eq!(
            mgr.terminate_session(reused_meta.session_id(), Duration::from_millis(10), true)?,
            TerminateOutcome::AlreadyStalePruned(StaleReason::OwnerPidReused)
        );

        // Alive owner refusing SIGTERM with escalate_sigkill=false -> Unverifiable
        let stubborn = sample_meta("00005555", 802, 8002, 802, 8002)?;
        storage.insert_valid(stubborn.clone())?;
        mock_proc.set_state(
            stubborn.dpissoff_identity(),
            MockProcState {
                verification: ProcessVerification::Alive,
                exit_on_term: false,
                exit_on_kill: false,
            },
        )?;
        assert_eq!(
            mgr.terminate_session(stubborn.session_id(), Duration::from_millis(10), false)?,
            TerminateOutcome::Unverifiable
        );

        // ManagedSession update identity mismatch & valid update + finish
        let mut managed = ManagedSession::new(Arc::clone(&storage), stubborn.clone());
        let wrong_meta = SessionMetadata::try_new(RawSessionMetadata {
            version: CONFIG_SCHEMA_VERSION,
            session_id: SessionId::parse("00005555")?,
            profile_name: "other".to_owned(),
            dpissoff_pid: 802,
            dpissoff_start_time_ticks: 8002,
            scope_unit: "dpissoff-other-00005555.scope".to_owned(),
            app_pid: 802,
            app_start_time_ticks: 8002,
            listen_v4: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000)),
            listen_v6: None,
            started_at_unix: 1_700_000_000,
        })?;
        assert!(matches!(
            managed.update(wrong_meta),
            Err(CoreError::InvalidMetadata(_))
        ));
        let ok_upd = sample_meta("00005555", 802, 8002, 803, 8003)?;
        managed.update(ok_upd)?;
        managed.finish()?;

        Ok(())
    }
}
