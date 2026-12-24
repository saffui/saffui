//! A mailer and a caller of webhooks that send nothing, a pass that nothing
//! hurries, and what a test holds the markup of a mail to.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::app::App;
use crate::error::Failure;
use crate::events::mail::render_mail;
use crate::events::relay::{Parts, PassBounds, Relay, RelayReport, run_relay_pass};
use crate::ports::delivery::{
    CallFailure, DeliveryFailure, Mail, MailAddress, MailLanguage, Mailer, WebhookAnswer,
    WebhookCaller, WebhookRequest,
};

/// What the double says a message may take: that of a message by default.
const BUDGET: Duration = Duration::from_mins(2);

/// Keeps what it is handed, and answers as a test told it to, then that it
/// took the message.
#[derive(Default)]
pub struct RecordingMailer {
    handed: Mutex<Vec<Mail>>,
    answers: Mutex<VecDeque<Result<(), DeliveryFailure>>>,
}

impl RecordingMailer {
    /// Answers the next message that has no answer yet with `answer`.
    pub fn answer_next(&self, answer: Result<(), DeliveryFailure>) {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(answer);
    }

    /// Every message handed over, taken or not, in order.
    #[must_use]
    pub fn read_handed(&self) -> Vec<Mail> {
        self.handed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Mailer for RecordingMailer {
    fn budget(&self) -> Duration {
        BUDGET
    }

    async fn send_mail(&self, mail: Mail) -> Result<(), DeliveryFailure> {
        self.handed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(mail);
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(Ok(()))
    }
}

/// How long the double says a call may take: as the real one.
pub const CALL_BUDGET: Duration = Duration::from_secs(15);

/// Keeps what it is asked to post, and answers as a test told it to, then
/// that it was taken.
#[derive(Default)]
pub struct RecordingCaller {
    posted: Mutex<Vec<WebhookRequest>>,
    answers: Mutex<VecDeque<Result<WebhookAnswer, CallFailure>>>,
}

impl RecordingCaller {
    /// Answers the next call that has no answer yet with `status`.
    pub fn answer_next(&self, status: u16) {
        self.end_next(Ok(WebhookAnswer {
            status,
            retry_after: None,
        }));
    }

    /// Ends the next call that has no end yet so.
    pub fn end_next(&self, answered: Result<WebhookAnswer, CallFailure>) {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(answered);
    }

    /// Every call made, taken or not, in order.
    #[must_use]
    pub fn take_posted(&self) -> Vec<WebhookRequest> {
        std::mem::take(&mut *self.posted.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

#[async_trait]
impl WebhookCaller for RecordingCaller {
    fn budget(&self) -> Duration {
        CALL_BUDGET
    }

    async fn post_webhook(&self, request: WebhookRequest) -> Result<WebhookAnswer, CallFailure> {
        self.posted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request);
        let taken = WebhookAnswer {
            status: 204,
            retry_after: None,
        };
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(Ok(taken))
    }
}

/// Runs one pass of the relay, with a minute before it, a node that goes on
/// and every realm to have its part.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn run_unhurried_pass(
    app: &App,
    relay: &dyn Relay,
    mailer: Option<&dyn Mailer>,
) -> Result<RelayReport, Failure> {
    let bounds = PassBounds {
        budget: Duration::from_mins(1),
        stopping: &AtomicBool::new(false),
    };
    run_relay_pass(app, relay, mailer, bounds, &mut Parts::default()).await
}

/// Every tag the layout of a mail writes, whole: no other element, and no
/// other attribute or value.
const LISTED_TAGS: [&str; 15] = [
    "!DOCTYPE html",
    "html lang=\"en\"",
    "html lang=\"fr\"",
    "/html",
    "head",
    "/head",
    "meta charset=\"utf-8\"",
    "title",
    "/title",
    "body",
    "/body",
    "h1",
    "/h1",
    "p",
    "/p",
];

/// The first tag of `html` that the layout of a mail does not write, or a
/// bracket outside any tag. A test holds rendered markup to what is listed,
/// and not to a list of what it must not hold.
#[must_use]
pub fn find_unlisted_markup(html: &str) -> Option<String> {
    let mut rest = html;
    while let Some(start) = rest.find(['<', '>']) {
        let from = &rest[start..];
        let Some((tag, after)) = from.strip_prefix('<').and_then(|tag| tag.split_once('>')) else {
            return Some(from.to_owned());
        };
        if !LISTED_TAGS.contains(&tag) {
            return Some(format!("<{tag}>"));
        }
        rest = after;
    }
    None
}

/// A mail in French with its markup, as a relay hands one over.
#[must_use]
pub fn render_alternative_mail(id: Uuid, created_at: OffsetDateTime, to: MailAddress) -> Mail {
    let paragraphs = ["Un".to_owned(), "Deux".to_owned(), "Trois".to_owned()];
    let (subject, body) = render_mail(MailLanguage::Fr, "Un sujet", paragraphs).into_parts();
    Mail {
        id,
        created_at,
        to,
        subject: subject.to_owned(),
        body,
    }
}
