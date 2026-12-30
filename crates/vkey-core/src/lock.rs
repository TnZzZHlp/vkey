use crate::config::LockTimeout;
use std::time::{Duration, Instant};

/// Tracks last activity timestamp and determines when the vault should auto-lock.
#[derive(Debug, Clone)]
pub struct LockPolicy {
    timeout: LockTimeout,
    last_activity: Instant,
}

impl LockPolicy {
    pub fn new(timeout: LockTimeout, now: Instant) -> Self {
        Self {
            timeout,
            last_activity: now,
        }
    }

    pub fn set_timeout(&mut self, timeout: LockTimeout) {
        self.timeout = timeout;
    }

    pub fn timeout(&self) -> LockTimeout {
        self.timeout
    }

    /// Refreshes activity timestamp on unlock, UI IPC interaction, or SSH sign request.
    pub fn touch(&mut self, now: Instant) {
        self.last_activity = now;
    }

    pub fn should_lock(&self, now: Instant) -> bool {
        let Some(secs) = self.timeout.as_seconds() else {
            return false;
        };
        now.saturating_duration_since(self.last_activity) >= Duration::from_secs(secs)
    }

    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        let secs = self.timeout.as_seconds()?;
        let limit = Duration::from_secs(secs);
        let elapsed = now.saturating_duration_since(self.last_activity);
        Some(limit.saturating_sub(elapsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_triggers_and_touch_resets() {
        let t0 = Instant::now();
        let mut policy = LockPolicy::new(LockTimeout::Minutes(5), t0);
        assert!(!policy.should_lock(t0 + Duration::from_secs(299)));
        assert!(policy.should_lock(t0 + Duration::from_secs(300)));

        policy.touch(t0 + Duration::from_secs(250));
        assert!(!policy.should_lock(t0 + Duration::from_secs(549)));
        assert!(policy.should_lock(t0 + Duration::from_secs(550)));
    }

    #[test]
    fn never_lock_never_expires() {
        let t0 = Instant::now();
        let policy = LockPolicy::new(LockTimeout::Never, t0);
        assert!(!policy.should_lock(t0 + Duration::from_secs(86_400 * 365)));
        assert_eq!(policy.remaining(t0), None);
    }
}
