//! The far end: enough of SNS to answer one Location, and what a test or
//! the System Tests put on loopback.
//!
//! Not SNS. One session holds the messages published to every topic it is
//! asked about in memory, admits every `Publish` through the admission it
//! is handed — the mechanism's inward side, or the capability's stand-in
//! in a test (ADR-0068) — and answers in the shapes SNS answers — the
//! message id, the subscription ARN, the error with its code. One handed
//! none takes every request. A `ConfirmSubscription` arrives unsigned
//! with its token in the query, as the `SubscribeURL` SNS hands out carries
//! it. Delivering to an endpoint is [`Session::deliver`], which a test
//! calls where SNS would push on its own.

use std::collections::BTreeMap;
use std::fmt;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use transport::Taken;
use transport::admit::Admit;
use transport::error::Result;

use crate::client::{SERVICE, VERSION};
use crate::subscription::{self, Delivery};
use aws::query::{self, parameter};
use codec::percent::encode;
use http::server;
use net::http::{Request, Response};

/// What the client did, as [`Session::serve_one`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client published a message; here is the Stream, its origin the
    /// topic ARN and the id it was given.
    Published(Taken),
    /// The client confirmed a subscription to `topic_arn`.
    Confirmed {
        topic_arn: String,
        subscription_arn: String,
    },
    /// The client was answered with this error code.
    Refused(String),
}

/// The far end: one region's topics, their messages held in memory.
pub struct Session {
    region: String,
    /// What admits each signed request; none takes every one.
    admit: Option<Arc<dyn Admit>>,
    topics: BTreeMap<String, Vec<(String, String)>>,
    next: usize,
    timeout: Option<Duration>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("region", &self.region)
            .field("admitting", &self.admit.is_some())
            .field("topics", &self.topics.len())
            .field("next", &self.next)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Session {
    /// Answer requests signed in `region`, each admitted through `admit`
    /// where one is handed, every one taken where none is.
    #[must_use]
    pub fn new(region: &str, admit: Option<Arc<dyn Admit>>) -> Self {
        Self {
            region: region.to_string(),
            admit,
            topics: BTreeMap::new(),
            next: 1,
            timeout: None,
        }
    }

    /// Give up on a client that stops mid-request after `timeout`; wait as
    /// long as the connection does where it is `None`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Every message published so far, keyed `topic_arn#id`: the bytes of
    /// its text, as a Stream carries them.
    #[must_use]
    pub fn messages(&self) -> BTreeMap<String, Vec<u8>> {
        self.topics
            .iter()
            .flat_map(|(topic, held)| {
                held.iter()
                    .map(move |(id, message)| (origin(topic, id), message.clone().into_bytes()))
            })
            .collect()
    }

    /// The `SubscribeURL` this session hands an endpoint for `topic_arn`,
    /// at a session listening at `endpoint` — `http://host:port`.
    #[must_use]
    pub fn subscribe_url(endpoint: &str, topic_arn: &str) -> String {
        format!(
            "{endpoint}/?Action=ConfirmSubscription&TopicArn={}&Token=xmip",
            encode(topic_arn, false)
        )
    }

    /// Deliver to the endpoint at `endpoint_url`, as SNS pushes to a
    /// subscription.
    ///
    /// # Errors
    /// As [`subscription::push`].
    pub fn deliver(&self, endpoint_url: &str, delivery: &Delivery) -> Result<()> {
        subscription::push(endpoint_url, delivery, self.timeout)
    }

    /// Accept one connection on `listener`, answer its one request, and say
    /// what it was.
    ///
    /// # Errors
    /// Where the connection could not be accepted, broke, or sent nothing.
    pub fn serve_one(&mut self, listener: &TcpListener) -> Result<Event> {
        server::serve_one_at_far_end(listener, self.timeout, |request| self.answer(request))
    }

    fn answer(&mut self, request: &Request) -> (Event, Response) {
        if request.query_value("Action") == Some("ConfirmSubscription") {
            return Self::confirm(request);
        }
        let admit = self.admit.as_deref();
        if let Some(failure) = aws::signing::not_admitted(admit, SERVICE, &self.region, request) {
            return refused(403, "SignatureDoesNotMatch", &failure.message);
        }
        let parameters = query::parameters(request);
        if parameter(&parameters, "Version") != Some(VERSION) {
            return refused(
                400,
                "InvalidParameterValue",
                "a version this session does not speak",
            );
        }
        match parameter(&parameters, "Action") {
            Some("Publish") => self.publish(&parameters),
            _ => refused(400, "InvalidAction", "not a call this session answers"),
        }
    }

    fn confirm(request: &Request) -> (Event, Response) {
        let topic_arn = request.query_value("TopicArn").unwrap_or_default();
        if request.query_value("Token") != Some("xmip") || topic_arn.is_empty() {
            return refused(
                400,
                "InvalidParameter",
                "a token this session did not hand out",
            );
        }
        let subscription_arn = format!("{topic_arn}:xmip-subscription");
        let response = answer(format_args!(
            "<ConfirmSubscriptionResponse><ConfirmSubscriptionResult>\
             <SubscriptionArn>{}</SubscriptionArn>\
             </ConfirmSubscriptionResult></ConfirmSubscriptionResponse>",
            codec::xml::escape(&subscription_arn)
        ));
        (
            Event::Confirmed {
                topic_arn: topic_arn.to_string(),
                subscription_arn,
            },
            response,
        )
    }

    fn publish(&mut self, parameters: &[(String, String)]) -> (Event, Response) {
        let Some(topic) = parameter(parameters, "TopicArn") else {
            return refused(400, "MissingParameter", "a request naming no TopicArn");
        };
        let Some(body) = parameter(parameters, "Message") else {
            return refused(400, "MissingParameter", "a request with no Message");
        };
        if let Some(why) = query::refusal(body.as_bytes()) {
            return refused(400, "InvalidParameter", &why);
        }
        let Some(following) = self.next.checked_add(1) else {
            return refused(500, "InternalError", "every message id is spent");
        };
        let id = format!("{:08x}-xmip", self.next);
        self.next = following;
        let response = answer(format_args!(
            "<PublishResponse><PublishResult><MessageId>{id}</MessageId>\
             </PublishResult></PublishResponse>"
        ));
        let event = Event::Published(Taken::new(origin(topic, &id), body.as_bytes()));
        let held = (id, body.to_string());
        // The topic's name is copied once, on its first message.
        match self.topics.get_mut(topic) {
            Some(messages) => messages.push(held),
            None => {
                self.topics.insert(topic.to_string(), vec![held]);
            }
        }
        (event, response)
    }
}

/// The message `id` on `topic_arn`, as an origin says it.
#[must_use]
pub fn origin(topic_arn: &str, id: &str) -> String {
    format!("{topic_arn}#{id}")
}

/// `xml` behind its declaration, written once into the answer's body.
fn answer(xml: impl fmt::Display) -> Response {
    Response {
        body: format!("<?xml version=\"1.0\"?>{xml}").into_bytes(),
        ..Response::new(200).header(codec::header::CONTENT_TYPE, codec::mime::TEXT_XML)
    }
}

fn refused(status: u16, code: &str, message: &str) -> (Event, Response) {
    (
        Event::Refused(code.to_string()),
        query::error(status, code, message),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws::fixture::signed_by;

    const TOPIC: &str = "arn:aws:sns:eu-north-1:123456789012:orders";

    fn signed(parameters: &[(&str, &str)]) -> Request {
        let mut all = vec![("Version", VERSION), ("TopicArn", TOPIC)];
        all.extend_from_slice(parameters);
        signed_by(query::request("/", &all), SERVICE, "secret")
    }

    #[test]
    fn a_session_handed_no_admission_takes_every_request() {
        let mut open = Session::new("r", None);
        let all = [
            ("Version", VERSION),
            ("TopicArn", TOPIC),
            ("Action", "Publish"),
            ("Message", "a"),
        ];
        let (_, response) = open.answer(&query::request("/", &all));
        assert_eq!(response.status, 200);
    }

    #[test]
    fn a_session_answers_in_snss_shapes_and_refuses_a_bad_signature() {
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKID", "secret");
        let mut session = Session::new("r", Some(gate));
        let (event, response) =
            session.answer(&signed(&[("Action", "Publish"), ("Message", "a<b")]));
        assert_eq!(response.status, 200);
        assert!(
            response
                .text()
                .expect("text")
                .contains("<MessageId>00000001-xmip</MessageId>")
        );
        let origin = format!("{TOPIC}#00000001-xmip");
        assert_eq!(
            event,
            Event::Published(Taken::new(origin.clone(), b"a<b".to_vec()))
        );
        assert_eq!(
            session.messages().get(&origin).map(Vec::as_slice),
            Some(&b"a<b"[..])
        );
        let empty = signed(&[("Action", "Publish"), ("Message", "")]);
        let (event, _) = session.answer(&empty);
        assert_eq!(event, Event::Refused("InvalidParameter".to_string()));
        let (_, response) = session.answer(&signed(&[("Action", "Subscribe")]));
        assert_eq!(response.status, 400);
        let other = signed_by(query::request("/", &[]), SERVICE, "wrong");
        let (event, response) = session.answer(&other);
        assert_eq!(event, Event::Refused("SignatureDoesNotMatch".to_string()));
        assert_eq!(response.status, 403);
    }

    #[test]
    fn a_confirmation_arrives_unsigned_with_its_token_and_is_answered_with_an_arn() {
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKID", "secret");
        let mut session = Session::new("r", Some(gate));
        let url = Session::subscribe_url("http://sns.local", TOPIC);
        let confirm = Request::new("GET", "/")
            .query("Action", "ConfirmSubscription")
            .query("TopicArn", TOPIC)
            .query("Token", "xmip");
        let (event, response) = session.answer(&confirm);
        assert!(url.contains("Token=xmip"));
        assert_eq!(response.status, 200);
        assert!(response.text().expect("text").contains("<SubscriptionArn>"));
        assert_eq!(
            event,
            Event::Confirmed {
                topic_arn: TOPIC.to_string(),
                subscription_arn: format!("{TOPIC}:xmip-subscription"),
            }
        );
        let stale = Request::new("GET", "/")
            .query("Action", "ConfirmSubscription")
            .query("TopicArn", TOPIC)
            .query("Token", "other");
        let (event, response) = session.answer(&stale);
        assert_eq!(event, Event::Refused("InvalidParameter".to_string()));
        assert_eq!(response.status, 400);
    }
}
