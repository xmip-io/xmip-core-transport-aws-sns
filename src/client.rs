//! Xmip's side: the two calls a Location makes — publish to a topic, and
//! confirm the subscription SNS offers — each one request over one
//! connection.
//!
//! The endpoint is the service, not the topic: `https://sns.eu-north-1.
//! amazonaws.com` at AWS, `http://127.0.0.1:9911` for a stand-in. A
//! topic is named in the `TopicArn` parameter, and a request is a signed
//! `POST` to `/`. A confirmation is the one unsigned call: SNS hands the
//! endpoint a `SubscribeURL` carrying a token, and fetching it is the proof.

use std::fmt;
use std::time::Duration;

use transport::Presenting;
use transport::error::Result;

use aws::query::{self, text};
use aws::signing::Signer;
use http::endpoint::{Connections, Offer};
use net::Endpoint;
use net::http::{Request, Response};

/// The Query API version every request names.
pub const VERSION: &str = "2010-03-31";

/// The service both ends sign and admit a request for, the scope's second
/// half beside the region.
pub const SERVICE: &str = "sns";

/// One SNS endpoint as a Location speaks to it, each publish signed.
pub struct Client {
    endpoint: Endpoint,
    signer: Signer,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared with the transport
    /// that made this client.
    connections: Connections,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .field("signer", &self.signer)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Speak to the SNS endpoint at `endpoint` — `http://host:port` or
    /// `https://host:port` — in `region`, each request signed by the
    /// identity `presenting` holds, for `access_key` where it is the
    /// Location's own secret; unsigned where none is handed.
    ///
    /// # Errors
    /// Where `endpoint` is not an HTTP URL.
    pub fn new(
        endpoint: &str,
        region: &str,
        access_key: &str,
        presenting: Option<Presenting>,
    ) -> Result<Self> {
        let endpoint = Endpoint::parse(endpoint)?;
        let signer = http::signed::Signer::new(presenting, access_key, &endpoint, "aws-sns");
        Ok(Self {
            endpoint,
            signer: Signer::new(SERVICE, region, signer),
            timeout: None,
            connections: Connections::new(),
        })
    }

    /// Give up on an endpoint that stops answering after `timeout`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Keep connections among `connections`, which the transport holds
    /// across every client it makes.
    #[must_use]
    pub fn sharing(mut self, connections: Connections) -> Self {
        self.connections = connections;
        self
    }

    /// Publish `bytes` as one message to the topic at `topic_arn`, and
    /// learn its id.
    ///
    /// SNS carries a message as text, so this is where the bytes become
    /// text: UTF-8 of the characters XML permits, or refused — never
    /// replaced.
    ///
    /// # Errors
    /// Where the bytes are not a message body, or the endpoint refused or
    /// could not be reached.
    pub fn publish(&self, topic_arn: &str, bytes: &[u8]) -> Result<String> {
        let body = text(bytes).map_err(|e| e.at("SNS carries a message as text"))?;
        let parameters = [
            ("Action", "Publish"),
            ("Version", VERSION),
            ("TopicArn", topic_arn),
            ("Message", body),
        ];
        let request = query::request("/", &parameters).header("Host", &self.endpoint.authority());
        let signed = self.signer.sign(request)?;
        let answer = self.call(&self.endpoint, &signed)?;
        Ok(codec::xml::text(answer.text()?, "MessageId")?.unwrap_or_default())
    }

    /// Confirm a subscription by fetching the `SubscribeURL` SNS delivered,
    /// as SNS asks: one unsigned `GET`, the token in its query. The
    /// subscription ARN comes back.
    ///
    /// # Errors
    /// Where the URL is not an HTTP URL, or the endpoint refused or could
    /// not be reached.
    pub fn confirm(&self, subscribe_url: &str) -> Result<String> {
        let endpoint = Endpoint::parse(subscribe_url)?;
        let request = Request::new("GET", endpoint.path()).header("Host", &endpoint.authority());
        let answer = self.call(&endpoint, &request)?;
        Ok(codec::xml::text(answer.text()?, "SubscriptionArn")?.unwrap_or_default())
    }

    fn call(&self, endpoint: &Endpoint, request: &Request) -> Result<Response> {
        let answer = self
            .connections
            .exchange(endpoint, self.timeout, Offer::Http11, request)?;
        query::judge("SNS", answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Event, Session};
    use std::assert_matches;
    use std::sync::Arc;
    use transport::secured::Kept;
    use transport::socket;
    use xcore::SecretKind;

    const TOPIC: &str = "arn:aws:sns:eu-north-1:123456789012:orders";

    /// Both ends sign and admit by the capability's stand-in (ADR-0068).
    #[test]
    fn the_two_calls_reach_a_session_and_come_back_shaped_as_sns_shapes_them() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let (kept, secret) = (Arc::new(Kept::default()), Kept::drawn());
        kept.set("partner-x.sns", SecretKind::Password, &secret);
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKID", &secret);
        let far_end = std::thread::spawn(move || {
            let mut session =
                Session::new("eu-north-1", Some(gate)).timing_out_after(Duration::from_secs(2));
            let events: Vec<Event> = (0..4)
                .map(|_| session.serve_one(&listener).expect("served"))
                .collect();
            (session, events)
        });
        let endpoint = format!("http://{address}");
        let presenting = kept.presenting_in("partner-x.sns", aws::signing::OWN);
        let client = Client::new(&endpoint, "eu-north-1", "AKID", Some(presenting))
            .expect("endpoint")
            .timing_out_after(Duration::from_secs(2));
        let id = client.publish(TOPIC, b"UNA:+.? '").expect("published");
        assert!(!id.is_empty(), "an id came back");
        client
            .publish(TOPIC, "r\u{e4}k <&> \"b\"".as_bytes())
            .expect("published");
        let arn = client
            .confirm(&Session::subscribe_url(&endpoint, TOPIC))
            .expect("confirmed");
        assert_eq!(arn, format!("{TOPIC}:xmip-subscription"));
        let wrong = format!("{endpoint}/?Action=ConfirmSubscription&Token=other");
        let refused = client.confirm(&wrong).expect_err("a token not handed out");
        assert!(
            refused.message.contains("400 InvalidParameter"),
            "{refused}"
        );
        assert!(!refused.retryable);
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(session.messages().len(), 2);
        assert_eq!(
            session
                .messages()
                .get(&format!("{TOPIC}#{id}"))
                .map(Vec::as_slice),
            Some(&b"UNA:+.? '"[..])
        );
        assert_matches!(&events[2], Event::Confirmed { topic_arn, .. } if topic_arn == TOPIC);
        assert_eq!(events[3], Event::Refused("InvalidParameter".to_string()));
    }

    #[test]
    fn what_is_not_a_message_body_or_an_endpoint_is_refused_before_a_wire_is_touched() {
        let client = Client::new("http://127.0.0.1:1", "r", "a", None).expect("endpoint");
        let refused = client.publish(TOPIC, b"\x00").expect_err("not text");
        assert!(!refused.retryable);
        assert!(refused.message.contains("U+0000"));
        let refused = client
            .publish(TOPIC, &[b'a', 0xff, 0xfe])
            .expect_err("not UTF-8");
        assert!(!refused.retryable);
        assert!(
            refused
                .message
                .starts_with("SNS carries a message as text: "),
            "{refused}"
        );
        assert!(refused.message.contains("UTF-8"), "{refused}");
        assert!(Client::new("sns.local", "r", "a", None).is_err());
        assert!(
            !client
                .confirm("sns.local/?x")
                .expect_err("no scheme")
                .retryable
        );
        assert!(client.publish(TOPIC, b"x").expect_err("nobody").retryable);
    }
}
