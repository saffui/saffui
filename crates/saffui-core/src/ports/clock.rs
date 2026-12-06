use std::time::Duration;

use time::OffsetDateTime;

/// The time is a port: a rule never reads the clock, it is given an instant.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;

    /// How long this clock has run: it never goes back, whatever the time of
    /// day does. What lasts is measured by it, or by the clock of the process
    /// where no test moves time, never by two instants of [`Clock::now`].
    fn read_monotonic(&self) -> Duration;
}
