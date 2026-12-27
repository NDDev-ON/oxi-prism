//! System wall-clock adapter implementing `ClockPort`.

use std::time::{SystemTime, UNIX_EPOCH};

use oxi_prism_core::ports::ClockPort;

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl SystemClock {
    pub fn current_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

impl ClockPort for SystemClock {
    fn now_unix_secs(&self) -> u64 {
        Self::current_unix_secs()
    }
}
