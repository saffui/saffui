use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::ports::clock::Clock;

/// A clock that stands still until a test moves it.
pub struct FixedClock {
    now: Mutex<OffsetDateTime>,
    /// How long it ran, which only goes forward.
    ran: Mutex<Duration>,
}

impl Default for FixedClock {
    /// Noon on the first day of 2026, with a fraction a database would truncate.
    fn default() -> Self {
        let noon = OffsetDateTime::from_unix_timestamp_nanos(1_767_268_800_123_456_789)
            .expect("an instant in range");
        Self {
            now: Mutex::new(noon),
            ran: Mutex::default(),
        }
    }
}

impl FixedClock {
    /// Moves the clock forward.
    pub fn advance(&self, by: Duration) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) += by;
        *self.ran.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }

    /// Sets the time of day back.
    pub fn set_back(&self, by: Duration) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) -= by;
    }

    /// Lets `by` pass while the time of day is set back as much: it reads
    /// the same as before.
    pub fn pass_while_set_back(&self, by: Duration) {
        *self.ran.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }
}

/// The clock of the machine: what a storage that judges by its own clock is
/// tested with.
pub struct MachineClock(Instant);

impl Default for MachineClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Clock for MachineClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn read_monotonic(&self) -> Duration {
        self.0.elapsed()
    }
}

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn read_monotonic(&self) -> Duration {
        *self.ran.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
