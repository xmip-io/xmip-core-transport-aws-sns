#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads bytes a Party sent: a length or offset that does not fit is refused, \
                  never a panic; a test indexes what it checked, and its panic is its failure"
    )
)]

//! Streams that travel as SNS messages. One message is one Stream, its id
//! kept beside it.
//!
//! SNS is the fan-out of every organization that lives in AWS: a topic, and
//! subscriptions that deliver what is published to it. A Send Location
//! publishes a Stream as one message to a topic; a Receive Location is the
//! HTTP endpoint a subscription delivers to. It verifies the signature and
//! topic, confirms tokens at its own configured endpoint and takes each
//! notification as a Stream. Publishing is Signature Version 4 over the
//! Query API on plain HTTP/1.1 — `https://` with the `tls` feature, which
//! is the http technology's TLS (ADR-0033); delivery is SNS calling in.
//!
//! ```text
//! client.rs        Xmip's side: publish, confirm
//! subscription.rs  the delivery wire format
//! verification.rs  the configured SNS trust anchor and signed fields
//! session.rs       the far end a test or the System Tests run on loopback
//! loopback.rs      the transport as its own far end, through that session
//! ```
//!
//! The endpoint and HTTP itself come from the http technology, the
//! percent-encoding from `net`; the Query API and what Signature Version 4
//! asks of a request from the AWS crate, the flat XML scan from the
//! capability (ADR-0044). Each publish is signed by the presenter of the
//! identity the Location is handed — xmip-core-authenticate-aws-sigv4's,
//! handed in by the build — and a far end admits through the admission it
//! is handed (`http::signed`; ADR-0068, amendment 2026-12-04): the API signer
//! belongs to that mechanism. Until 2026-09-14 the Query API and the signer came
//! from the aws-sqs technology, a sideways import the record forbids; what
//! AWS speaks is shared through the AWS crate (the owner's ruling of
//! 2026-09-22). Until 2026-12-04 the signer was `aws::sigv4`, both sides.
//!
//! A payload is bytes (ADR-0038, amendment 2026-09-26), and SNS carries a
//! message as text — one to 256 KiB of the characters XML permits, UTF-8.
//! Only the wire is text: the transport takes bytes and hands bytes up, and
//! turns them into text where a publish or a delivery is written. What is
//! not that text is refused there with the reason, never replaced and
//! called delivered. [`ceiling`] and [`aws::query::refusal`] say both rules.
//!
//! A topic is not an artifact anyone claims, so [`Transport::claims`]
//! answers `None`. The origin URI is the topic ARN with the message id as
//! its fragment. A send target is a topic ARN, or empty for this
//! transport's own topic.
//!
//! The transport is its own far end (ADR-0051): its `Loopback` stands the
//! session up at the endpoint's authority as SNS, takes the one publish,
//! and delivers it to the subscription this transport listens as.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
mod loopback;
#[cfg(feature = "default")]
pub mod session;
#[cfg(feature = "default")]
pub mod subscription;
#[cfg(feature = "default")]
mod verification;

#[cfg(feature = "default")]
use std::net::TcpListener;
#[cfg(feature = "default")]
use std::sync::Arc;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::{Client, VERSION};
#[cfg(feature = "default")]
use http::{endpoint::Connections, inbound::Inbound, server};
#[cfg(feature = "default")]
pub use loopback::LOOPBACK_TOPIC;
#[cfg(feature = "default")]
use net::ceiling;
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
pub use subscription::Delivery;
#[cfg(feature = "default")]
use transport::admit::Admit;
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::socket;
#[cfg(feature = "default")]
use transport::{Arrived, Configured, Directions, Taken, Transport, configured::Keeping};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// The largest message SNS carries: 256 KiB.
#[cfg(feature = "default")]
#[must_use]
pub const fn ceiling() -> usize {
    256 * 1024
}

/// A topic, as a Location publishes to it and a subscription's endpoint
/// takes what it delivers.
#[cfg(feature = "default")]
#[derive(Clone)]
pub struct SnsTransport {
    endpoint: String,
    region: String,
    topic_arn: String,
    signing_key: Vec<u8>,
    access_key: String,
    bind: String,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared by every client this
    /// makes.
    connections: Connections,
    /// The subscription's listener a Receive Location keeps, and the
    /// connections SNS keeps on it.
    inbound: Inbound,
    /// The identity each publish is signed by, the secret a Location names
    /// read at each publish (ADR-0019, amendment 2026-10-29; ADR-0015,
    /// amendment 2026-11-25); unsigned where none is handed.
    presenting: Option<transport::Presenting>,
    /// What the far end this transport stands admits each request
    /// through; none takes every request.
    admit: Option<Arc<dyn Admit>>,
}

#[cfg(feature = "default")]
impl std::fmt::Debug for SnsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnsTransport")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("topic_arn", &self.topic_arn)
            .field("access_key", &self.access_key)
            .field("bind", &self.bind)
            .field("timeout", &self.timeout)
            .field("inbound", &self.inbound)
            .field("presenting", &self.presenting)
            .field("admitting", &self.admit.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "default")]
impl SnsTransport {
    /// Speak to the SNS endpoint at `endpoint` — `https://sns.<region>.
    /// amazonaws.com` at AWS, `http://host:port` for a stand-in — in
    /// `region`, about the topic at `topic_arn`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, region: &str, topic_arn: &str) -> Self {
        Self {
            endpoint: endpoint.into(),
            region: region.to_string(),
            topic_arn: topic_arn.to_string(),
            signing_key: Vec::new(),
            access_key: String::new(),
            bind: "127.0.0.1:0".to_string(),
            timeout: None,
            connections: Connections::new(),
            inbound: Inbound::new(),
            presenting: None,
            admit: None,
        }
    }

    /// Sign as this access key ID.
    #[must_use]
    pub fn with_access_key(mut self, access_key: &str) -> Self {
        self.access_key = access_key.to_string();
        self
    }

    /// The far end this transport stands ([`SnsTransport::session`])
    /// admits each request through `admit`; one handed none takes every
    /// request, as an open topic does.
    #[must_use]
    pub fn admitting(mut self, admit: Arc<dyn Admit>) -> Self {
        self.admit = Some(admit);
        self
    }

    /// Listen for deliveries at `bind` — the address the subscription's
    /// endpoint URL resolves to.
    #[must_use]
    pub fn listening_at(mut self, bind: &str) -> Self {
        self.bind = bind.to_string();
        self
    }

    /// The client this transport publishes through, signing by the identity
    /// it is handed, its secret read as each publish is signed.
    ///
    /// # Errors
    /// Where the endpoint is not an HTTP URL. A publish's signing fails as
    /// it is made, in words (`http::signed::Signer::sign`).
    pub fn client(&self) -> Result<Client> {
        let presenting = self.presenting.clone();
        let client = Client::new(&self.endpoint, &self.region, &self.access_key, presenting)?;
        Ok(client
            .sharing(self.connections.clone())
            .timing_out_after(self.timeout))
    }

    /// A far end that admits each request through what this transport is
    /// handed ([`SnsTransport::admitting`]), for a test or the System Tests
    /// to run on loopback.
    #[must_use]
    pub fn session(&self) -> Session {
        Session::new(&self.region, self.admit.clone()).timing_out_after(self.timeout)
    }

    /// Trust a vetted SNS signing public key (base64 PKCS#1 DER).
    /// No delivery can supply or replace this key.
    ///
    /// # Errors
    /// The configured public key cannot verify SNS signatures.
    pub fn with_signing_key(mut self, key: &str) -> Result<Self> {
        self.signing_key = verification::key(key)?;
        Ok(self)
    }

    /// Bind the endpoint and report the address actually assigned.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        socket::bind_tcp(&self.bind)
    }

    /// Take one delivery off an already-bound listener and answer it at
    /// once, as a far end does: a notification as the Stream it carries;
    /// a confirmation, confirmed at the configured endpoint, as nothing yet.
    ///
    /// # Errors
    /// Where the connection failed, the delivery was not one, or a
    /// confirmation could not be fetched.
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Vec<Taken>> {
        let clock = Arc::clone(self.connections.clock());
        let delivery = server::serve_one(listener, self.timeout, clock, |request| {
            let result = self.verified(request);
            let status = if result.is_ok() { 200 } else { 403 };
            (result, net::http::Response::new(status))
        })??;
        let carried = self.carried(delivery)?;
        Ok(carried
            .map(|(origin, message)| Taken::new(origin, message))
            .into_iter()
            .collect())
    }

    fn verified(&self, request: &net::http::Request) -> Result<Delivery> {
        verification::delivery(request, &self.signing_key, &self.topic_arn, &self.endpoint)
    }

    /// What a delivery carries: a notification's origin and message; a
    /// confirmation, confirmed at the configured endpoint, as nothing yet.
    fn carried(&self, delivery: Delivery) -> Result<Option<(String, Vec<u8>)>> {
        match delivery {
            Delivery::Notification {
                topic_arn,
                message_id,
                message,
            } => Ok(Some((session::origin(&topic_arn, &message_id), message))),
            // The confirmation is unsigned: a Receive Location is connected
            // to, and presents no secret, as HTTP's does not.
            Delivery::Confirmation { subscribe_url, .. } => {
                self.client()?.confirm(&subscribe_url)?;
                Ok(None)
            }
            Delivery::Other(_) => Ok(None),
        }
    }

    /// The topic a target names, or this transport's own where it names
    /// none (`transport::destination::named`).
    fn resolve<'a>(&'a self, target: &'a str) -> &'a str {
        transport::destination::named(target).unwrap_or(&self.topic_arn)
    }
}

#[cfg(feature = "default")]
impl Transport for SnsTransport {
    fn name(&self) -> &'static str {
        "aws-sns"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    /// The callers turned away at their own connection (`transport::serving`).
    fn turned_away(&self) -> transport::Turned {
        self.inbound.turned_away()
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::answer::ONE_AT_A_TIME
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("the listener waits for a delivery")
    }

    /// One delivery: the notification it carried, or nothing where it was
    /// a confirmation, now confirmed. Taken from whichever connection SNS
    /// posts on first, on the listener its open bound and kept.
    ///
    /// SNS waits for its answer to a notification until the verdict
    /// (`http::server::status`): `202` on acceptance; `401`, `403` or
    /// `422` on refusal, which SNS's delivery policy does not retry (a
    /// `4xx` is final to it); `503` on failure, which SNS retries by the
    /// subscription's delivery policy. The confirmation is answered at once.
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        let (delivery, reply) = self.inbound.next(self.timeout, |request, peer| {
            use http::inbound::Heard;
            use net::http::Response;
            let sender = server::Sender::of(&request, peer);
            match self.verified(&request) {
                Ok(notification @ Delivery::Notification { .. }) => {
                    Heard::Waiting(Some((notification, sender)))
                }
                Ok(delivery) => match self.carried(delivery) {
                    Ok(_) => Heard::Answered(None, Response::new(200)),
                    Err(why) => Heard::Refused(why, Response::new(503)),
                },
                Err(why) => Heard::Refused(why, Response::new(403)),
            }
        })?;
        let Some((delivery, sender)) = delivery else {
            return Ok(Vec::new());
        };
        let Delivery::Notification {
            topic_arn,
            message_id,
            ..
        } = &delivery
        else {
            return Ok(Vec::new());
        };
        let record = (topic_arn.clone(), message_id.clone());
        let Some((origin, message)) = self.carried(delivery)? else {
            return Ok(Vec::new());
        };
        let reply = reply.ok_or_else(|| protocol_error("a notification answered unheard"))?;
        Ok(vec![
            sender.on(
                Arrived::whole(origin, message, reply.acknowledgement(server::verdict))
                    .with_record(&["sns", &record.0, &record.1]),
            ),
        ])
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered(
            "one SNS message carries the whole body, signed with its digest",
        )
    }

    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        ceiling::within(outgoing.len(), ceiling(), "one SNS message carries")?;
        let bytes: &[u8] = &outgoing.gather()?;
        self.client()?
            .publish(self.resolve(target), bytes)
            .map(|_| ())
    }
}

#[cfg(feature = "default")]
impl Configured for SnsTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// Signature Version 4 goes in `Authorization`.
    const FRAMES: &'static [transport::Frame] = aws::signing::FRAMES;

    /// The Location's own secret is a secret access key, signing each
    /// request by Signature Version 4.
    const OWN: &'static [transport::Form] = aws::signing::OWN;

    /// The `topic_arn` setting: the address names only the endpoint.
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        // The secret access key comes through the Location's secret.
        let topic_arn = settings.optional_text("topic_arn").unwrap_or_default();
        let mut transport = Self::new(address, settings.text("region"), topic_arn);
        transport.access_key = aws::access_key::configured(settings);
        if let Some(listen) = settings.optional_text("listen") {
            transport = transport
                .listening_at(listen)
                .with_signing_key(settings.text("signing_public_key"))?;
        }
        Ok(transport)
    }

    /// The secret access key the Location's secret holds, signed with at
    /// each publish as its `access_key_id`; refused where it names none.
    fn presenting(mut self, presenting: transport::Presenting) -> Result<Self> {
        let presenting = aws::access_key::signing_as(&self.access_key, presenting)?;
        self.presenting = Some(presenting);
        Ok(self)
    }

    /// The subscription's endpoint every receive takes from, bound where
    /// a Receive Location listens ([`SnsTransport::bind`]), and each
    /// caller's turn on it.
    const KEPT: Option<Keeping<Self>> = Some(Keeping {
        kept: |me| &me.inbound,
        kept_mut: |me| &mut me.inbound,
        bind: Self::bind,
    });

    /// Each caller's turn on a Receive Location, and an HTTP/2 peer's frames
    /// in a span both ways, counted on `clock`.
    fn timed_by(mut self, clock: &Arc<dyn xcore::Clock>) -> Self {
        self.inbound = self.inbound.timed_by(clock);
        self.connections = self.connections.timed_by(clock);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws::query::refusal;
    use std::assert_matches;
    use transport::loopback::Loopback;
    use transport::secured::Kept;
    use xcore::settings::Applies;

    const TOPIC: &str = "arn:aws:sns:eu-north-1:123456789012:orders";

    /// Both ends of one topic, the near end presenting `secret` by the
    /// capability's stand-in and the far end admitting what it presents
    /// (ADR-0068).
    fn node(endpoint: &str, secret: &str) -> SnsTransport {
        let kept = Arc::new(Kept::default());
        kept.set("partner-x.sns", xcore::SecretKind::Password, secret);
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKID", secret);
        SnsTransport::new(endpoint, "eu-north-1", TOPIC)
            .with_signing_key(&verification::fixture_key().expect("public key"))
            .expect("trusted")
            .with_access_key("AKID")
            .admitting(gate)
            .timing_out_after(Duration::from_secs(2))
            .presenting(kept.presenting_in("partner-x.sns", aws::signing::OWN))
            .expect("presents its secret")
    }

    #[test]
    fn sns_declares_its_settings_and_reads_through_them() {
        use xcore::settings::given;
        SnsTransport::SETTINGS.assert_sound();
        let endpoint = "https://sns.eu-north-1.amazonaws.com";
        let sent = SnsTransport::open(
            endpoint,
            Applies::Send,
            &[
                given("region", "eu-north-1"),
                given("topic_arn", TOPIC),
                given("timeout", "5s"),
            ],
        )
        .expect("built");
        assert_eq!(
            (sent.endpoint.as_str(), sent.topic_arn.as_str()),
            (endpoint, TOPIC)
        );
        assert_eq!(sent.timeout, Some(Duration::from_secs(5)));
        let received = SnsTransport::open(
            endpoint,
            Applies::Receive,
            &[
                given("region", "eu-north-1"),
                given("listen", "0.0.0.0:8443"),
                given("topic_arn", TOPIC),
                given(
                    "signing_public_key",
                    verification::fixture_key().expect("key"),
                ),
            ],
        )
        .expect("built");
        assert_eq!(received.bind, "0.0.0.0:8443");
        let Err(refused) = SnsTransport::open(
            endpoint,
            Applies::Receive,
            &[
                given("region", "eu-north-1"),
                given("topic_arn", TOPIC),
                given(
                    "signing_public_key",
                    verification::fixture_key().expect("key"),
                ),
            ],
        ) else {
            panic!("a Receive Location says where it listens");
        };
        assert!(refused.message.contains("\"listen\""), "{refused}");
    }

    #[test]
    fn a_send_location_publishes_to_its_topic_and_a_target_naming_another_wins() {
        use xcore::settings::given;
        let location = "aws-sns://sns.eu-north-1.amazonaws.com";
        let given = [given("region", "eu-north-1"), given("topic_arn", TOPIC)];
        let sent = SnsTransport::open(location, Applies::Send, &given).expect("built");
        assert_eq!(sent.resolve(SnsTransport::own_target(location)), TOPIC);
        let other = "arn:aws:sns:eu-north-1:123456789012:invoices";
        assert_eq!(sent.resolve(other), other);
    }

    #[test]
    fn every_receive_takes_from_the_listener_the_first_bound() {
        let endpoint = node("http://127.0.0.1:1", "secret");
        let address = endpoint.inbound.bound(|| endpoint.bind()).expect("bound");
        let url = format!("http://{address}/sns");
        let sns = std::thread::spawn(move || {
            let wrong = Delivery::Notification {
                topic_arn: "other".into(),
                message_id: "ignored".into(),
                message: b"ignored".to_vec(),
            };
            let refused = subscription::push(&url, &wrong, Some(Duration::from_secs(2)))
                .expect_err("wrong topic");
            assert!(refused.message.contains("403"));
            for round in 0..5u8 {
                let delivery = Delivery::Notification {
                    topic_arn: TOPIC.to_string(),
                    message_id: format!("{round}-xmip"),
                    message: format!("round {round}").into_bytes(),
                };
                subscription::push(&url, &delivery, Some(Duration::from_secs(2))).expect("pushed");
            }
        });
        for round in 0..5u8 {
            let mut arrived = endpoint.receive().expect("received");
            let taken = arrived.remove(0).taken().expect("taken");
            assert_eq!(taken.bytes, format!("round {round}").as_bytes());
        }
        sns.join().expect("sns");
        assert_eq!(endpoint.turned_away().callers.len(), 1);
    }

    #[test]
    fn a_failed_notification_is_answered_503_and_delivered_again_a_refused_one_4xx() {
        let endpoint = node("http://127.0.0.1:1", "secret");
        let address = endpoint.inbound.bound(|| endpoint.bind()).expect("bound");
        let url = format!("http://{address}/sns");
        let sns = std::thread::spawn(move || {
            let delivery = Delivery::Notification {
                topic_arn: TOPIC.to_string(),
                message_id: "1-xmip".to_string(),
                message: b"once".to_vec(),
            };
            let timeout = Some(Duration::from_secs(2));
            let failed = subscription::push(&url, &delivery, timeout).expect_err("failed");
            subscription::push(&url, &delivery, timeout).expect("delivered again, taken");
            let refused = subscription::push(&url, &delivery, timeout).expect_err("refused");
            (failed, refused)
        });
        let mut arrived = endpoint.receive().expect("received");
        let first = arrived.remove(0);
        assert!(first.defers());
        assert!(!sns.is_finished(), "no answer before the verdict");
        assert!(first.source_record().is_some());
        first.failed().expect("failed");
        let mut arrived = endpoint.receive().expect("again");
        assert_eq!(arrived.remove(0).taken().expect("taken").bytes, b"once");
        endpoint
            .receive()
            .expect("the third")
            .remove(0)
            .refused(transport::Refusal::Unacceptable)
            .expect("refused");
        let (failed, refused) = sns.join().expect("sns");
        assert!(failed.retryable, "{failed}");
        assert!(failed.message.contains("503"), "{failed}");
        assert!(!refused.retryable, "SNS does not retry it: {refused}");
        assert!(refused.message.contains("422"), "{refused}");
    }

    #[test]
    fn what_is_published_is_delivered_to_the_confirmed_endpoint_and_received() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let sns = format!("http://{address}");
        let near = node(&sns, "secret");
        let (endpoint, endpoint_address) = near.bind().expect("bind the endpoint");
        let endpoint_url = format!("http://{endpoint_address}/sns");
        let mut session = near.session();
        let far_end = std::thread::spawn(move || {
            // One publish; then SNS offers the subscription, the endpoint
            // confirms it, and SNS delivers what was published.
            let published = session.serve_one(&listener).expect("served");
            let offer = Delivery::Confirmation {
                topic_arn: TOPIC.to_string(),
                subscribe_url: Session::subscribe_url(&sns, TOPIC),
            };
            session.deliver(&endpoint_url, &offer).expect("offered");
            let confirmed = session.serve_one(&listener).expect("served");
            let (origin, message) = session.messages().into_iter().next().expect("one message");
            let notification = Delivery::Notification {
                topic_arn: TOPIC.to_string(),
                message_id: origin.rsplit('#').next().unwrap_or_default().to_string(),
                message,
            };
            session
                .deliver(&endpoint_url, &notification)
                .expect("delivered");
            (published, confirmed)
        });
        near.send("", "r\u{e4}k <&> \"b\"\r\n".as_bytes())
            .expect("its own topic");
        assert_eq!(
            near.accept_one(&endpoint).expect("offered"),
            [] as [Taken; 0]
        );
        let arrived = near.accept_one(&endpoint).expect("delivered");
        assert_eq!(arrived.len(), 1);
        assert_eq!(arrived[0].bytes, "r\u{e4}k <&> \"b\"\r\n".as_bytes());
        assert!(arrived[0].origin_uri.starts_with(&format!("{TOPIC}#")));
        let (published, confirmed) = far_end.join().expect("thread");
        assert_eq!(
            published,
            Event::Published(Taken::new(
                arrived[0].origin_uri.clone(),
                arrived[0].bytes.clone()
            ))
        );
        assert_matches!(confirmed, Event::Confirmed { topic_arn, .. } if topic_arn == TOPIC);
    }

    #[test]
    fn a_wrong_secret_is_refused_with_snss_own_status_and_code() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let mut session = node("http://x", "secret").session();
        let far_end = std::thread::spawn(move || session.serve_one(&listener).expect("served"));
        let failure = node(&format!("http://{address}"), "wrong")
            .send(TOPIC, b"x")
            .expect_err("refused");
        assert!(
            failure.message.contains("403 SignatureDoesNotMatch"),
            "{failure}"
        );
        assert!(!failure.retryable);
        assert_eq!(
            far_end.join().expect("thread"),
            Event::Refused("SignatureDoesNotMatch".to_string())
        );
    }

    #[test]
    fn a_topic_is_not_claimed_and_an_unreachable_endpoint_is_retryable() {
        let near = node("http://127.0.0.1:1", "secret");
        assert!(near.claims().is_none());
        assert_eq!(near.name(), "aws-sns");
        assert!(near.directions().receives() && near.directions().sends());
        assert!(
            near.send("", b"x")
                .expect_err("nothing listening")
                .retryable
        );
        assert!(
            !node("sns.local", "s")
                .send("", b"x")
                .expect_err("no scheme")
                .retryable
        );
        assert!(
            node("http://x", "s")
                .listening_at("not an address")
                .receive()
                .is_err()
        );
    }

    #[test]
    fn what_sns_does_not_carry_is_refused_before_the_wire_with_the_reason() {
        let near = node("http://127.0.0.1:1", "secret");
        let over = vec![b'x'; ceiling() + 1];
        let failure = near.send("", &over).expect_err("over the ceiling");
        assert!(!failure.retryable);
        assert!(failure.message.contains("262144"), "{failure}");
        let failure = near.send("", b"").expect_err("empty");
        assert!(!failure.retryable);
        assert!(failure.message.contains("at least one"), "{failure}");
        let failure = near.send("", &[b'r', 0xe4, b'k']).expect_err("Latin-1");
        assert!(!failure.retryable, "{failure}");
        assert!(
            failure.message.contains("SNS carries a message as text")
                && failure.message.contains("UTF-8"),
            "{failure}"
        );
        assert_matches!(refusal(&[0xff]), Some(_));
        assert_eq!(refusal(b"text"), None);
    }

    /// The capability's edge payloads (`transport::payload`), and one at the
    /// brim: SNS carries the text among them and refuses the rest, which the
    /// test checks either way.
    fn edge_payloads() -> Vec<(&'static str, Vec<u8>)> {
        let mut edges = transport::payload::edge_payloads();
        edges.push(("the brim", vec![b'x'; ceiling()]));
        edges
    }

    #[test]
    fn a_loopback_round_publishes_and_takes_the_delivery_at_the_subscription() {
        let sns = SnsTransport::loopback();
        let arrived = sns
            .round("r\u{e4}k <&> \"b\"\r\n".as_bytes())
            .expect("round");
        assert_eq!(arrived.bytes, "r\u{e4}k <&> \"b\"\r\n".as_bytes());
        assert!(
            arrived
                .origin_uri
                .starts_with(&format!("{LOOPBACK_TOPIC}#")),
            "{}",
            arrived.origin_uri
        );
        assert_eq!(sns.name(), "aws-sns");
    }

    #[test]
    fn the_loopback_returns_the_text_edge_payloads_whole_and_refuses_the_rest() {
        let sns = SnsTransport::loopback();
        assert_eq!(sns.ceiling(), Some(256 * 1024));
        let mut carried = 0;
        for (name, payload) in edge_payloads() {
            match sns.refuses(&payload) {
                None => {
                    let arrived = sns.round(&payload).expect(name);
                    assert_eq!(arrived.bytes, payload, "{name}");
                    carried += 1;
                }
                Some(why) => {
                    let failure = sns.round(&payload).expect_err(name);
                    assert!(failure.message.starts_with("send failed:"), "{failure}");
                    assert!(failure.message.contains(&why), "{name}: {failure}");
                }
            }
        }
        assert_eq!(carried, 3, "one byte, the CRLF storm and the brim");
        let over = vec![b'x'; ceiling() + 1];
        let failure = sns.round(&over).expect_err("over the brim");
        assert!(failure.message.contains("262144"), "{failure}");
    }

    /// A Location publishes as its `access_key_id` with the secret access
    /// key the secret it names holds, read at each request (ADR-0015,
    /// amendment 2026-11-25).
    #[test]
    fn a_location_signs_with_the_secret_it_names_as_its_access_key_id() {
        use xcore::settings::given;
        let drawn = Kept::drawn();
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{address}");
        let given = [
            given("region", "eu-north-1"),
            given("topic_arn", TOPIC),
            given("access_key_id", "AKIDPROBE"),
        ];
        let kept = Arc::new(Kept::default());
        let near = SnsTransport::open(&endpoint, Applies::Send, &given)
            .expect("built")
            .timing_out_after(Duration::from_secs(2))
            .presenting(kept.presenting_in("partner-x.sns", SnsTransport::OWN))
            .expect("presents its secret");
        let unset = near.send("", b"UNA").expect_err("not set");
        assert!(
            unset.retryable && unset.message.contains("is not set"),
            "{unset}"
        );

        kept.set("partner-x.sns", xcore::SecretKind::Password, &drawn);
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKIDPROBE", &drawn);
        let mut far =
            Session::new("eu-north-1", Some(gate)).timing_out_after(Some(Duration::from_secs(2)));
        let far_end = std::thread::spawn(move || far.serve_one(&listener).expect("served"));
        near.send("", b"UNA").expect("signed with the secret");
        assert_matches!(
            far_end.join().expect("thread"),
            Event::Published(taken) if taken.bytes == b"UNA"
        );

        let unnamed = SnsTransport::open(&endpoint, Applies::Send, &given[..2]).expect("built");
        let Err(refused) = unnamed.presenting(kept.presenting("partner-x.sns")) else {
            panic!("no access key ID to sign as");
        };
        assert!(!refused.retryable);
        assert!(refused.message.contains("\"access_key_id\""), "{refused}");
    }
}
