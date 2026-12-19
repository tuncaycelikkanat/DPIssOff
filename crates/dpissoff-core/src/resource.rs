//! Bounded resource and timeout budget model (`REQ-V2-S06`, `docs/ARCHITECTURE.md`).

use crate::error::{CoreError, CoreResult};

/// Default per-session connection cap (`C_def`).
pub const DEFAULT_MAX_CONNECTIONS: u16 = 256;
/// Minimum allowed per-session connection cap.
pub const MIN_CONNECTIONS: u16 = 1;
/// Hard per-session connection ceiling (`C_max`).
pub const ABSOLUTE_MAX_CONNECTIONS: u16 = 1024;

/// Fixed initial TCP stream peek buffer size (`16 KiB`).
pub const PEEK_BUFFER_BYTES: usize = 16 * 1024;
/// Fixed Tokio blocking pool ceiling (`max_blocking_threads`).
pub const MAX_BLOCKING_THREADS: usize = 16;
/// Fixed concurrent `getaddrinfo` semaphore limit (`FD_dns`).
pub const DNS_CONCURRENCY_LIMIT: usize = 16;
/// Fixed SOCKS5 handshake phase cap.
pub const MAX_PENDING_HANDSHAKES: u16 = 64;

/// Reserved base file descriptors (`FD_base <= 24`, `FD_dns <= 16`, headroom = 24).
pub const BASE_RESERVED_FDS: u32 = 64;
/// File descriptors required per proxied connection (client socket + upstream socket).
pub const FDS_PER_CONNECTION: u32 = 2;

/// Default SOCKS5 greeting/connect handshake timeout in milliseconds.
pub const DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
/// Minimum SOCKS5 handshake timeout in milliseconds.
pub const MIN_SOCKS5_HANDSHAKE_TIMEOUT_MS: u64 = 500;
/// Maximum SOCKS5 handshake timeout in milliseconds.
pub const MAX_SOCKS5_HANDSHAKE_TIMEOUT_MS: u64 = 15_000;

/// Default DNS resolution timeout in milliseconds.
pub const DEFAULT_DNS_TIMEOUT_MS: u64 = 5_000;
/// Minimum DNS resolution timeout in milliseconds.
pub const MIN_DNS_TIMEOUT_MS: u64 = 500;
/// Maximum DNS resolution timeout in milliseconds.
pub const MAX_DNS_TIMEOUT_MS: u64 = 15_000;

/// Default upstream TCP connect timeout in milliseconds.
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS: u64 = 10_000;
/// Minimum upstream TCP connect timeout in milliseconds.
pub const MIN_UPSTREAM_CONNECT_TIMEOUT_MS: u64 = 1_000;
/// Maximum upstream TCP connect timeout in milliseconds.
pub const MAX_UPSTREAM_CONNECT_TIMEOUT_MS: u64 = 30_000;

/// Default initial payload peek timeout in milliseconds.
pub const DEFAULT_INITIAL_PEEK_TIMEOUT_MS: u64 = 2_000;
/// Minimum initial payload peek timeout in milliseconds.
pub const MIN_INITIAL_PEEK_TIMEOUT_MS: u64 = 200;
/// Maximum initial payload peek timeout in milliseconds.
pub const MAX_INITIAL_PEEK_TIMEOUT_MS: u64 = 10_000;

/// Default TCP half-close drain timeout in milliseconds.
pub const DEFAULT_HALF_CLOSE_TIMEOUT_MS: u64 = 30_000;
/// Minimum TCP half-close drain timeout in milliseconds.
pub const MIN_HALF_CLOSE_TIMEOUT_MS: u64 = 5_000;
/// Maximum TCP half-close drain timeout in milliseconds.
pub const MAX_HALF_CLOSE_TIMEOUT_MS: u64 = 120_000;

/// Default bidirectional idle timeout in milliseconds.
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 300_000;
/// Minimum bidirectional idle timeout in milliseconds.
pub const MIN_IDLE_TIMEOUT_MS: u64 = 10_000;
/// Maximum bidirectional idle timeout in milliseconds.
pub const MAX_IDLE_TIMEOUT_MS: u64 = 3_600_000;

/// Validated set of all six session/connection timeouts (`REQ-V2-S06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutBudget {
    socks5_handshake_ms: u64,
    dns_ms: u64,
    upstream_connect_ms: u64,
    initial_peek_ms: u64,
    half_close_ms: u64,
    idle_ms: u64,
}

impl Default for TimeoutBudget {
    fn default() -> Self {
        Self {
            socks5_handshake_ms: DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT_MS,
            dns_ms: DEFAULT_DNS_TIMEOUT_MS,
            upstream_connect_ms: DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
            initial_peek_ms: DEFAULT_INITIAL_PEEK_TIMEOUT_MS,
            half_close_ms: DEFAULT_HALF_CLOSE_TIMEOUT_MS,
            idle_ms: DEFAULT_IDLE_TIMEOUT_MS,
        }
    }
}

impl TimeoutBudget {
    /// Validates and constructs a bounded [`TimeoutBudget`].
    pub fn try_new(
        socks5_handshake_ms: u64,
        dns_ms: u64,
        upstream_connect_ms: u64,
        initial_peek_ms: u64,
        half_close_ms: u64,
        idle_ms: u64,
    ) -> CoreResult<Self> {
        validate_ms_range(
            "socks5_handshake_timeout_ms",
            socks5_handshake_ms,
            MIN_SOCKS5_HANDSHAKE_TIMEOUT_MS,
            MAX_SOCKS5_HANDSHAKE_TIMEOUT_MS,
        )?;
        validate_ms_range(
            "dns_timeout_ms",
            dns_ms,
            MIN_DNS_TIMEOUT_MS,
            MAX_DNS_TIMEOUT_MS,
        )?;
        validate_ms_range(
            "upstream_connect_timeout_ms",
            upstream_connect_ms,
            MIN_UPSTREAM_CONNECT_TIMEOUT_MS,
            MAX_UPSTREAM_CONNECT_TIMEOUT_MS,
        )?;
        validate_ms_range(
            "initial_peek_timeout_ms",
            initial_peek_ms,
            MIN_INITIAL_PEEK_TIMEOUT_MS,
            MAX_INITIAL_PEEK_TIMEOUT_MS,
        )?;
        validate_ms_range(
            "half_close_timeout_ms",
            half_close_ms,
            MIN_HALF_CLOSE_TIMEOUT_MS,
            MAX_HALF_CLOSE_TIMEOUT_MS,
        )?;
        validate_ms_range(
            "idle_timeout_ms",
            idle_ms,
            MIN_IDLE_TIMEOUT_MS,
            MAX_IDLE_TIMEOUT_MS,
        )?;
        Ok(Self {
            socks5_handshake_ms,
            dns_ms,
            upstream_connect_ms,
            initial_peek_ms,
            half_close_ms,
            idle_ms,
        })
    }

    /// SOCKS5 handshake timeout in milliseconds.
    #[must_use]
    pub const fn socks5_handshake_ms(&self) -> u64 {
        self.socks5_handshake_ms
    }

    /// DNS resolution timeout in milliseconds.
    #[must_use]
    pub const fn dns_ms(&self) -> u64 {
        self.dns_ms
    }

    /// Upstream TCP connect timeout in milliseconds.
    #[must_use]
    pub const fn upstream_connect_ms(&self) -> u64 {
        self.upstream_connect_ms
    }

    /// Initial payload peek timeout in milliseconds.
    #[must_use]
    pub const fn initial_peek_ms(&self) -> u64 {
        self.initial_peek_ms
    }

    /// TCP half-close drain timeout in milliseconds.
    #[must_use]
    pub const fn half_close_ms(&self) -> u64 {
        self.half_close_ms
    }

    /// Bidirectional idle timeout in milliseconds.
    #[must_use]
    pub const fn idle_ms(&self) -> u64 {
        self.idle_ms
    }
}

/// Validated session resource limits derived from configuration and architecture caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudget {
    max_connections: u16,
    peek_buffer_bytes: usize,
    max_blocking_threads: usize,
    dns_concurrency_limit: usize,
    max_pending_handshakes: u16,
    timeouts: TimeoutBudget,
}

impl Default for ResourceBudget {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            peek_buffer_bytes: PEEK_BUFFER_BYTES,
            max_blocking_threads: MAX_BLOCKING_THREADS,
            dns_concurrency_limit: DNS_CONCURRENCY_LIMIT,
            max_pending_handshakes: MAX_PENDING_HANDSHAKES,
            timeouts: TimeoutBudget::default(),
        }
    }
}

/// Result of reconciling configured `max_connections` against a process `RLIMIT_NOFILE` soft limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofileAdjustment {
    /// Effective connection limit that fits within `soft_nofile`.
    pub effective_max_connections: u16,
    /// Total file descriptors required at `effective_max_connections`.
    pub required_fds: u32,
    /// Observed soft `RLIMIT_NOFILE` value used for calculation.
    pub soft_nofile: u64,
    /// `true` when `effective_max_connections` had to be clamped below the configured value.
    pub clamped: bool,
}

impl ResourceBudget {
    /// Validates `max_connections` within `1..=1024` and attaches a validated [`TimeoutBudget`].
    pub fn try_new(max_connections: u16, timeouts: TimeoutBudget) -> CoreResult<Self> {
        validate_max_connections(max_connections)?;
        Ok(Self {
            max_connections,
            peek_buffer_bytes: PEEK_BUFFER_BYTES,
            max_blocking_threads: MAX_BLOCKING_THREADS,
            dns_concurrency_limit: DNS_CONCURRENCY_LIMIT,
            max_pending_handshakes: MAX_PENDING_HANDSHAKES,
            timeouts,
        })
    }

    /// Configured per-session connection cap (`1..=1024`).
    #[must_use]
    pub const fn max_connections(&self) -> u16 {
        self.max_connections
    }

    /// Fixed initial peek buffer size (`16 KiB`).
    #[must_use]
    pub const fn peek_buffer_bytes(&self) -> usize {
        self.peek_buffer_bytes
    }

    /// Fixed Tokio blocking thread ceiling (`16`).
    #[must_use]
    pub const fn max_blocking_threads(&self) -> usize {
        self.max_blocking_threads
    }

    /// Fixed concurrent DNS lookup limit (`16`).
    #[must_use]
    pub const fn dns_concurrency_limit(&self) -> usize {
        self.dns_concurrency_limit
    }

    /// Fixed SOCKS5 pending handshake ceiling (`64`).
    #[must_use]
    pub const fn max_pending_handshakes(&self) -> u16 {
        self.max_pending_handshakes
    }

    /// Validated timeout values for this budget.
    #[must_use]
    pub const fn timeouts(&self) -> &TimeoutBudget {
        &self.timeouts
    }

    /// Computes total required file descriptors (`BASE_RESERVED_FDS + 2 * max_connections`).
    pub fn required_fds(&self) -> CoreResult<u32> {
        required_fds_for_connections(self.max_connections)
    }

    /// Computes effective `max_connections` given a soft `RLIMIT_NOFILE` limit using
    /// `(RLIMIT_soft - 64) / 2`, clamping downward when `soft_nofile` is constrained.
    pub fn adjust_for_nofile(&self, soft_nofile: u64) -> CoreResult<NofileAdjustment> {
        effective_max_connections_for_nofile(self.max_connections, soft_nofile)
    }
}

/// Validates that `max_connections` is within canonical bounds (`1..=1024`).
pub fn validate_max_connections(max_connections: u16) -> CoreResult<()> {
    if !(MIN_CONNECTIONS..=ABSOLUTE_MAX_CONNECTIONS).contains(&max_connections) {
        return Err(CoreError::InvalidResourceBudget(format!(
            "max_connections ({max_connections}) must be between {MIN_CONNECTIONS} and {ABSOLUTE_MAX_CONNECTIONS}"
        )));
    }
    Ok(())
}

/// Computes `BASE_RESERVED_FDS + FDS_PER_CONNECTION * max_connections` with checked arithmetic.
pub fn required_fds_for_connections(max_connections: u16) -> CoreResult<u32> {
    validate_max_connections(max_connections)?;
    let conn_fds = u32::from(max_connections)
        .checked_mul(FDS_PER_CONNECTION)
        .ok_or_else(|| {
            CoreError::InvalidResourceBudget("connection FD count overflow".to_owned())
        })?;
    BASE_RESERVED_FDS.checked_add(conn_fds).ok_or_else(|| {
        CoreError::InvalidResourceBudget("total required FD count overflow".to_owned())
    })
}

/// Computes `(soft_nofile - BASE_RESERVED_FDS) / 2` and clamps `configured_max` downward if needed.
/// Returns [`CoreError::InvalidResourceBudget`] if fewer than `1` connection can be supported.
pub fn effective_max_connections_for_nofile(
    configured_max: u16,
    soft_nofile: u64,
) -> CoreResult<NofileAdjustment> {
    validate_max_connections(configured_max)?;
    let available =
        soft_nofile.saturating_sub(u64::from(BASE_RESERVED_FDS)) / u64::from(FDS_PER_CONNECTION);
    if available < u64::from(MIN_CONNECTIONS) {
        return Err(CoreError::InvalidResourceBudget(format!(
            "soft RLIMIT_NOFILE ({soft_nofile}) cannot satisfy reserved base FDs ({BASE_RESERVED_FDS}) plus at least one connection"
        )));
    }

    let clamped_u64 = available.min(u64::from(configured_max));
    let effective_max_connections = u16::try_from(clamped_u64).map_err(|_| {
        CoreError::InvalidResourceBudget("effective max_connections exceeds u16".to_owned())
    })?;
    let required_fds = required_fds_for_connections(effective_max_connections)?;

    Ok(NofileAdjustment {
        effective_max_connections,
        required_fds,
        soft_nofile,
        clamped: effective_max_connections < configured_max,
    })
}

fn validate_ms_range(field: &str, value: u64, min: u64, max: u64) -> CoreResult<()> {
    if !(min..=max).contains(&value) {
        return Err(CoreError::InvalidResourceBudget(format!(
            "{field} ({value} ms) must be within {min}..={max} ms"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_budget_matches_architecture_spec() -> CoreResult<()> {
        let budget = ResourceBudget::default();
        assert_eq!(budget.max_connections(), 256);
        assert_eq!(budget.peek_buffer_bytes(), 16 * 1024);
        assert_eq!(budget.max_blocking_threads(), 16);
        assert_eq!(budget.dns_concurrency_limit(), 16);
        assert_eq!(budget.max_pending_handshakes(), 64);
        assert_eq!(budget.required_fds()?, 576);
        assert_eq!(budget.timeouts().socks5_handshake_ms(), 5_000);
        assert_eq!(budget.timeouts().dns_ms(), 5_000);
        assert_eq!(budget.timeouts().upstream_connect_ms(), 10_000);
        assert_eq!(budget.timeouts().initial_peek_ms(), 2_000);
        assert_eq!(budget.timeouts().half_close_ms(), 30_000);
        assert_eq!(budget.timeouts().idle_ms(), 300_000);
        Ok(())
    }

    #[test]
    fn max_connections_boundary_validation() -> CoreResult<()> {
        assert!(ResourceBudget::try_new(0, TimeoutBudget::default()).is_err());
        assert!(ResourceBudget::try_new(1025, TimeoutBudget::default()).is_err());
        let min = ResourceBudget::try_new(1, TimeoutBudget::default())?;
        assert_eq!(min.required_fds()?, 66);
        let max = ResourceBudget::try_new(1024, TimeoutBudget::default())?;
        assert_eq!(max.required_fds()?, 2112);
        Ok(())
    }

    #[test]
    fn nofile_calculation_handles_clamping_minimum_and_u64_max() -> CoreResult<()> {
        assert!(effective_max_connections_for_nofile(256, 0).is_err());
        assert!(effective_max_connections_for_nofile(256, 65).is_err());

        let exact_one = effective_max_connections_for_nofile(256, 66)?;
        assert_eq!(exact_one.effective_max_connections, 1);
        assert_eq!(exact_one.required_fds, 66);
        assert!(exact_one.clamped);

        let arch_default = effective_max_connections_for_nofile(256, 1024)?;
        assert_eq!(arch_default.effective_max_connections, 256);
        assert_eq!(arch_default.required_fds, 576);
        assert!(!arch_default.clamped);

        let clamped_mid = effective_max_connections_for_nofile(1024, 1024)?;
        assert_eq!(clamped_mid.effective_max_connections, 480);
        assert_eq!(clamped_mid.required_fds, 1024);
        assert!(clamped_mid.clamped);

        let high = effective_max_connections_for_nofile(1024, u64::MAX)?;
        assert_eq!(high.effective_max_connections, 1024);
        assert!(!high.clamped);
        Ok(())
    }

    #[test]
    fn timeout_bounds_reject_out_of_range_values() -> CoreResult<()> {
        assert!(TimeoutBudget::try_new(499, 5_000, 10_000, 2_000, 30_000, 300_000).is_err());
        assert!(TimeoutBudget::try_new(15_001, 5_000, 10_000, 2_000, 30_000, 300_000).is_err());
        assert!(TimeoutBudget::try_new(5_000, 5_000, 10_000, 2_000, 30_000, 9_999).is_err());
        assert!(TimeoutBudget::try_new(5_000, 5_000, 10_000, 2_000, 30_000, 3_600_001).is_err());
        let valid = TimeoutBudget::try_new(500, 500, 1_000, 200, 5_000, 10_000)?;
        assert_eq!(valid.socks5_handshake_ms(), 500);
        assert_eq!(valid.idle_ms(), 10_000);
        Ok(())
    }
}
