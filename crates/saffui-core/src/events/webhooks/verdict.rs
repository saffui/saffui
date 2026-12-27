//! What an attempt at a webhook means, and how long the next one waits.

use time::format_description::{self, BorrowedFormatItem};
use time::{Duration, OffsetDateTime, PrimitiveDateTime};

use super::MOST_FAILURES;
use crate::ports::delivery::{CallFailure, WebhookAnswer};

/// How long the next attempt waits after each failure in a row: after one
/// more, none follows.
pub const RETRY_WAITS: [Duration; MOST_FAILURES as usize - 1] = [
    Duration::seconds(5),
    Duration::minutes(5),
    Duration::minutes(30),
    Duration::hours(2),
    Duration::hours(5),
    Duration::hours(10),
    Duration::hours(14),
    Duration::hours(20),
    LONGEST_WAIT,
];

/// The longest wait, whatever is drawn and whatever a receiver asks for.
const LONGEST_WAIT: Duration = Duration::hours(24);

/// How a date of HTTP is written today (RFC 9110, section 5.6.7).
const IMF_FIXDATE: &str =
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT";

/// What came of one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The event was taken.
    Taken { status: u16 },
    /// The receiver is there no more, and asks to be left alone.
    Gone { status: u16 },
    /// The event was not taken, and the receiver may ask for a delay.
    Refused {
        status: u16,
        retry_after: Option<Duration>,
    },
    /// Nothing was answered, whyever: outside the node, one verdict.
    Unreachable(CallFailure),
    /// The node itself made no attempt: it counts for nothing.
    GivenBack(CallFailure),
}

/// Judges what came of a call that ended `now`.
#[must_use]
pub fn judge_call(answered: Result<WebhookAnswer, CallFailure>, now: OffsetDateTime) -> Verdict {
    match answered {
        Ok(WebhookAnswer {
            status,
            retry_after,
        }) => match status {
            200..300 => Verdict::Taken { status },
            410 => Verdict::Gone { status },
            _ => Verdict::Refused {
                status,
                retry_after: retry_after.and_then(|written| read_retry_after(&written, now)),
            },
        },
        Err(failure) => match failure {
            CallFailure::Busy | CallFailure::Abandoned | CallFailure::Crowded(_) => {
                Verdict::GivenBack(failure)
            }
            CallFailure::Unreadable
            | CallFailure::AddressRefused
            | CallFailure::NameUnknown
            | CallFailure::Link(_)
            | CallFailure::HybridLink(_)
            | CallFailure::HybridTimedOut
            | CallFailure::Handshake(_)
            | CallFailure::Protocol
            | CallFailure::TimedOut => Verdict::Unreachable(failure),
        },
    }
}

/// Reads how long a receiver asks to be left alone: seconds, or a date as it
/// is written today. Anything else is no delay (RFC 9110, section 10.2.3).
fn read_retry_after(written: &str, now: OffsetDateTime) -> Option<Duration> {
    if !written.is_empty() && written.bytes().all(|byte| byte.is_ascii_digit()) {
        // More of them than a number holds is as long as may be.
        let seconds = written.parse().unwrap_or(i64::MAX);
        return Some(Duration::seconds(seconds).min(LONGEST_WAIT));
    }
    let format: Vec<BorrowedFormatItem<'_>> =
        format_description::parse_borrowed::<2>(IMF_FIXDATE).ok()?;
    let date = PrimitiveDateTime::parse(written, &format)
        .ok()?
        .assume_utc();
    let wait = date - now;
    Some(wait.clamp(Duration::ZERO, LONGEST_WAIT))
}

/// How long the next attempt waits after each failure in a row it may be, as
/// `drawn` moves them all: by a fifth at most, so that what failed at once is
/// not tried at once; never less than the receiver asked for.
#[must_use]
pub fn plan_waits(
    drawn: u32,
    retry_after: Option<Duration>,
) -> [Duration; MOST_FAILURES as usize - 1] {
    let moved = 0.8 + 0.4 * f64::from(drawn) / f64::from(u32::MAX);
    RETRY_WAITS.map(|wait| {
        let asked = retry_after.unwrap_or(Duration::ZERO);
        (wait * moved).max(asked).min(LONGEST_WAIT)
    })
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use time::{Duration, OffsetDateTime};

    use super::{RETRY_WAITS, Verdict, judge_call, plan_waits, read_retry_after};
    use crate::ports::delivery::{CallFailure, WebhookAnswer};
    use crate::ports::transport::HandshakeFailure;

    /// Sunday the sixth of November 1994, at 08:49:37.
    const NOW: i64 = 784_111_777;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW).expect("an instant")
    }

    fn answer(status: u16, retry_after: Option<&str>) -> Verdict {
        let answer = WebhookAnswer {
            status,
            retry_after: retry_after.map(str::to_owned),
        };
        judge_call(Ok(answer), now())
    }

    #[test]
    fn an_event_is_taken_by_a_status_of_success_gone_by_410_and_refused_by_any_other() {
        for status in 100..1_000 {
            let expected = match status {
                200..=299 => Verdict::Taken { status },
                410 => Verdict::Gone { status },
                _ => Verdict::Refused {
                    status,
                    retry_after: None,
                },
            };
            assert_eq!(answer(status, None), expected);
        }
        // What a delay says changes none of the three.
        assert_eq!(answer(204, Some("5")), Verdict::Taken { status: 204 });
        assert_eq!(answer(410, Some("5")), Verdict::Gone { status: 410 });
        for status in [301, 400, 429, 500, 502, 503, 504] {
            let expected = Verdict::Refused {
                status,
                retry_after: Some(Duration::seconds(5)),
            };
            assert_eq!(answer(status, Some("5")), expected);
            assert_eq!(
                answer(status, Some("soon")),
                Verdict::Refused {
                    status,
                    retry_after: None
                }
            );
        }
    }

    #[test]
    fn a_call_nothing_answered_counts_unless_the_node_itself_made_none() {
        for failure in [
            CallFailure::Unreadable,
            CallFailure::AddressRefused,
            CallFailure::NameUnknown,
            CallFailure::Link(ErrorKind::ConnectionRefused),
            CallFailure::HybridLink(ErrorKind::UnexpectedEof),
            CallFailure::HybridTimedOut,
            CallFailure::Handshake(HandshakeFailure::Untrusted),
            CallFailure::Protocol,
            CallFailure::TimedOut,
        ] {
            let verdict = judge_call(Err(failure), now());
            assert_eq!(verdict, Verdict::Unreachable(failure));
        }
        for failure in [CallFailure::Busy, CallFailure::Abandoned] {
            let verdict = judge_call(Err(failure), now());
            assert_eq!(verdict, Verdict::GivenBack(failure));
        }
    }

    #[test]
    fn a_delay_is_read_in_seconds_or_as_a_date_of_today_and_is_a_day_at_most() {
        for (written, seconds) in [
            ("0", 0),
            ("1", 1),
            ("007", 7),
            ("120", 120),
            ("86399", 86_399),
            ("86400", 86_400),
            ("86401", 86_400),
            ("99999999999999999999999999", 86_400),
            ("Sun, 06 Nov 1994 08:49:38 GMT", 1),
            ("Sun, 06 Nov 1994 08:51:37 GMT", 120),
            ("Mon, 07 Nov 1994 08:49:37 GMT", 86_400),
            ("Mon, 07 Nov 1994 08:49:38 GMT", 86_400),
            ("Fri, 31 Dec 9999 23:59:59 GMT", 86_400),
            // Past already: the next waits no longer for it.
            ("Sun, 06 Nov 1994 08:49:37 GMT", 0),
            ("Sun, 06 Nov 1994 08:49:36 GMT", 0),
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
        ] {
            let read = read_retry_after(written, now());
            assert_eq!(read, Some(Duration::seconds(seconds)), "{written}");
        }
        for written in [
            "",
            " ",
            "+5",
            "-5",
            "5.0",
            "5 ",
            " 5",
            "5s",
            "0x5",
            "\u{665}",
            "soon",
            "Sun, 06 Nov 1994 08:49:38",
            "Sun, 06 Nov 1994 08:49:38 UTC",
            "Sun, 06 Nov 1994 08:49:38 +0000",
            "sun, 06 nov 1994 08:49:38 gmt",
            "Sun, 6 Nov 1994 08:49:38 GMT",
            "06 Nov 1994 08:49:38 GMT",
            "Sun, 31 Feb 1994 08:49:38 GMT",
            "Sun, 06 Nov 1994 24:49:38 GMT",
            // The two forms of another age.
            "Sunday, 06-Nov-94 08:49:38 GMT",
            "Sun Nov  6 08:49:38 1994",
            "1994-11-06T08:49:38Z",
        ] {
            assert_eq!(read_retry_after(written, now()), None, "{written:?}");
        }
    }

    const HOUR: i64 = 3_600;
    const SCHEDULE: [i64; 9] = [
        5,
        300,
        1_800,
        2 * HOUR,
        5 * HOUR,
        10 * HOUR,
        14 * HOUR,
        20 * HOUR,
        24 * HOUR,
    ];

    #[test]
    fn the_waits_are_those_of_the_schedule_a_fifth_less_or_more_as_is_drawn_and_a_day_at_most() {
        assert_eq!(RETRY_WAITS.map(Duration::whole_seconds), SCHEDULE);
        let shortest = plan_waits(0, None);
        let longest = plan_waits(u32::MAX, None);
        for (place, seconds) in SCHEDULE.into_iter().enumerate() {
            let a_fifth_more = Duration::milliseconds(seconds * 1_200);
            let day = Duration::hours(24);
            assert_eq!(
                shortest[place].whole_milliseconds(),
                i128::from(seconds * 800)
            );
            assert_eq!(longest[place], a_fifth_more.min(day), "{seconds}");
        }
        // Each as likely as any other.
        let drawn = |part: u32| plan_waits(u32::MAX / 4 * part, None)[1].as_seconds_f64();
        for (part, seconds) in [(0, 240.0), (1, 270.0), (2, 300.0), (3, 330.0), (4, 360.0)] {
            assert!((drawn(part) - seconds).abs() < 0.001, "{}", drawn(part));
        }
    }

    #[test]
    fn a_wait_is_never_shorter_than_what_the_receiver_asked_for_nor_longer_than_a_day() {
        let asked = Duration::minutes(10);
        for drawn in [0, u32::MAX / 2, u32::MAX] {
            let plain = plan_waits(drawn, None);
            let waits = plan_waits(drawn, Some(asked));
            for (wait, plain) in waits.into_iter().zip(plain) {
                assert_eq!(wait, plain.max(asked));
            }
            let day = Duration::hours(24);
            for asked in [day, Duration::days(30)] {
                assert_eq!(plan_waits(drawn, Some(asked)), [day; 9]);
            }
            assert_eq!(plan_waits(drawn, Some(Duration::ZERO)), plain);
        }
    }
}
