//! Wait handler ported from pgBackRest `src/common/wait.c` and `wait.h`.
//!
//! Used for operations that may fail due to an error or some unexpected condition such as a
//! missing file. When [`Wait::more`] is called it waits (based on a Fibonacci backoff) before
//! returning, to give the error or condition time to clear. Even when the wait time has expired
//! before [`Wait::more`] is called, there are still two retries to compensate for operations that
//! use up the entire time limit. Any number of retries are allowed within the time limit.
//!
//! The clock is upstream's `timeMSec()` (epoch milliseconds), not a monotonic instant, because the
//! backoff arithmetic is written against it (`wait.c:66-110`).

use crate_system::time as crate_common_time;
use crate_system::time::TimeMSec;

/// `MSEC_PER_SEC` (`src/common/time.h:19`).
const MSEC_PER_SEC: TimeMSec = 1000;

/// Wait handler (`Wait`, `wait.c:13-21`).
#[derive(Clone, Debug)]
pub struct Wait {
    /// Total time to wait, in milliseconds (`waitTime`).
    wait_time: TimeMSec,
    /// Next sleep time, in milliseconds (`sleepTime`).
    sleep_time: TimeMSec,
    /// Previous time slept, in milliseconds (`sleepPrevTime`).
    sleep_prev_time: TimeMSec,
    /// Time the wait began in epoch milliseconds (`beginTime`).
    begin_time: TimeMSec,
    /// Retries remaining (`retry`).
    retry: u32,
}

impl Wait {
    /// A new wait handler (`waitNew()`, `wait.c:25-58`).
    ///
    /// # Panics
    /// When `wait_time` exceeds `999999000`, matching the upstream assert.
    #[must_use]
    pub fn new(wait_time: TimeMSec) -> Self {
        assert!(
            wait_time <= 999_999_000,
            "assertion 'waitTime <= 999999000' failed"
        );

        // Calculate first sleep time -- start with 1/10th of a second for anything >= 1 second,
        // unless the wait time is really small -- in that case divide wait time by 10.
        let sleep_time = if wait_time >= MSEC_PER_SEC {
            MSEC_PER_SEC / 10
        } else {
            wait_time / 10
        };

        Self {
            wait_time,
            sleep_time,
            sleep_prev_time: 0,
            begin_time: crate_common_time::time_m_sec(),
            retry: 2,
        }
    }

    /// The total time to wait, in milliseconds.
    #[must_use]
    pub fn wait_time(&self) -> TimeMSec {
        self.wait_time
    }

    /// Return the remaining time left (`waitRemains()`, `wait.c:61-113`).
    pub fn remains(&mut self) -> TimeMSec {
        let mut result = 0;

        // If sleep is 0 then the wait time has already ended.
        if self.sleep_time > 0 {
            let elapsed_time = crate_common_time::time_m_sec() - self.begin_time;

            if elapsed_time < self.wait_time {
                // Calculate remaining time.
                result = self.wait_time - elapsed_time;

                // Calculate sleep time as a sum of current and last (a Fibonacci-type sequence).
                let mut sleep_time = self.sleep_time + self.sleep_prev_time;

                // Make sure sleep time does not go beyond remaining time (this won't be negative
                // because of the if condition above).
                if sleep_time > result {
                    sleep_time = result;
                }

                self.sleep_prev_time = self.sleep_time;
                self.sleep_time = sleep_time;
            } else if self.retry != 0 {
                result = self.sleep_time;
            } else {
                self.sleep_time = 0;
            }

            if self.retry > 0 {
                self.retry -= 1;
            }
        }

        result
    }

    /// Wait and return true if the caller has more time or retries left (`waitMore()`,
    /// `wait.c:116-133`).
    pub fn more(&mut self) -> bool {
        if self.remains() > 0 {
            crate_common_time::sleep_m_sec(self.sleep_time);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "assertion 'waitTime <= 999999000' failed")]
    fn wait_new_rejects_too_long() {
        let _ = Wait::new(9_999_999_000);
    }

    #[test]
    fn zero_wait_returns_false_immediately() {
        let mut wait = Wait::new(0);
        assert_eq!(wait.wait_time(), 0);
        assert!(!wait.more());
    }

    #[test]
    fn sleeps_until_the_wait_time_is_used() {
        let begin = crate_common_time::time_m_sec();
        let mut wait = Wait::new(200);

        // The first two calls are the two guaranteed retries, then the time-based loop.
        assert!(wait.more());
        assert!(wait.more());
        assert!(wait.more());
        while wait.more() {}

        let elapsed = crate_common_time::time_m_sec() - begin;
        assert!(elapsed >= wait.wait_time(), "slept at least the wait time");
        assert!(elapsed < wait.wait_time() + 100, "slept within the window");
    }

    #[test]
    fn retries_after_time_expired() {
        let mut wait = Wait::new(100);
        crate_common_time::sleep_m_sec(100);

        assert!(wait.more(), "time expired, first retry");
        assert!(wait.more(), "time expired, second retry");
        assert!(!wait.more(), "time expired, retries expired");
    }

    #[test]
    fn remains_decreases() {
        let mut wait = Wait::new(500);
        assert!(wait.remains() <= 500);
        assert!(wait.remains() > 400);

        crate_common_time::sleep_m_sec(100);
        assert!(wait.remains() <= 400);
        assert!(wait.remains() > 300);
    }
}
