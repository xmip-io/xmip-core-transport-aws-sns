# xmip-core-transport-aws-sns

Amazon SNS (Simple Notification Service) transport: a topic, and subscriptions that deliver what is published to it. One message is one Stream, its id kept beside it. A Send Location publishes a Stream as one message to a topic, over the Query API signed by Signature Version 4; a Receive Location is the HTTP endpoint a subscription delivers to: it verifies the topic and signature before confirming a subscription or taking a notification as a Stream. A topic's ARN (Amazon Resource Name) is a Location. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

The Query API and what Signature Version 4 asks of a request come from [xmip-core-transport-aws](https://github.com/xmip-io/xmip-core-transport-aws), the home of what AWS (Amazon Web Services) speaks over HTTP (ADR-0044, amendment 2026-09-24); the endpoint and HTTP itself from [xmip-core-transport-http](https://github.com/xmip-io/xmip-core-transport-http).

## Sending and receiving

A Send Location publishes to the topic its `topic_arn` setting names, its address naming only the endpoint (`Configured::own_target` is `transport::destination::OWN`, read through `transport::destination::named`); a target naming another topic ARN still wins (ADR-0064, amendment 2026-11-10). Requests go on connections kept between them (`http::endpoint::Connections`, offering HTTP/1.1). SNS is handed no deduplication key with a publish, so a send is at least once.

A Stream is bytes and SNS carries a message as text, one to 256 KiB of the characters XML permits, UTF-8 (ADR-0038, amendment 2026-09-26): the transport takes and hands up bytes, and turns them into text only on the wire. A payload that is not that text, or is over the ceiling (`ceiling`), is refused at publish with the reason, never replaced (`aws::query::refusal`).

A Receive Location keeps its listener at its `listen` address, bound as its transport is opened (`Configured::listening`), and the connections SNS keeps open on it (`http::inbound::Inbound`): each receive takes the next request from whichever connection posts first. A `SubscriptionConfirmation` is the handshake, not a Stream: Xmip verifies the signed token and sends it only to the configured endpoint. Neither `SigningCertURL` nor `SubscribeURL` selects a network destination. Any other request that is no delivery is answered at once and its caller turned away; the receive goes on for the other connections (ADR-0018, amendment 2026-11-13). The origin URI is the topic ARN, its fragment the message id. A topic is not claimed.

### Receiving signed deliveries

Provision the signing public key independently of incoming deliveries. Verify
the certificate and its origin before extracting the public key. Signature
versions 1 and 2 use the SNS field order. A wrong topic, unsigned delivery or
invalid signature receives HTTP 403. The listener continues serving other
callers.

### Rotating the signing key

`signing_public_key` trusts as many keys as it names, separated by commas. A
key followed by `until` and an RFC 3339 date and time is trusted up to that
moment on the node's clock; one with no end is trusted until it is removed.
No key is fetched, so an offline site rotates the same way:

1. **Stage.** When the service announces or shows a new signing certificate,
   vet it and add its key beside the one in use:
   `signing_public_key = "<old> until 2027-03-01T00:00:00Z, <new>"`. Deliveries
   signed with either are taken.
2. **Expire.** From that moment a delivery signed with the old key is answered
   `403`, and its audit says until when the key was trusted.
3. **Remove.** Take the old key out of the setting.

A delivery signed with a key that was never staged is answered `403`, which
SNS does not deliver again.

## Acknowledgement

SNS waits on its connection for the answer to a notification until the runtime's whole receive cycle has ended (runtime-model section 5; `http::server::status`):

- **Accepted**: `202`.
- **Refused**: `401`, `403` or `422`, a `4xx` SNS's delivery policy does not retry, so the notification is not delivered again.
- **Failed**: `503`, which SNS retries by the subscription's delivery policy, so the notification is delivered again.

No round trip is added: the answer is the one SNS always waited for, only later.

## Security

- **The wire.** A publish to an `https://` endpoint goes over Xmip's TLS (Transport Layer Security), [xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls), by the http technology's `tls` feature; a stand-in's `http://` endpoint is in the clear. A receive listens in the clear (`SnsTransport::bind`, `transport::socket::bind_tcp`), whatever the feature.
- **What it presents.** A Send Location signs each publish by Signature Version 4 in `Authorization` (`Configured::FRAMES`, `aws::signing::FRAMES`), under the `sns` scope (`client::SERVICE`) and the Location's `region`, through [xmip-core-authenticate-aws-sigv4](https://github.com/xmip-io/xmip-core-authenticate-aws-sigv4). Whose secret signs, and when, is [the AWS crate's](https://github.com/xmip-io/xmip-core-transport-aws#signing) to say. A Receive Location is delivered to and presents nothing; its confirmation is the one unsigned call.
- **The far end** (`Session`, `SnsTransport::admitting`) answers a publish its admission refuses `403 SignatureDoesNotMatch`; a confirmation is never signed.
- **Not spoken yet.** TLS on its delivery endpoint (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme, `aws-sns`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). `access_key_id` is declared by the AWS crate.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `region` | both | required | the AWS region requests are signed for |
| `access_key_id` | both | optional | the access key ID requests are signed as |
| `topic_arn` | both | required | the only topic admitted on receive and the default topic on send |
| `signing_public_key` | receive | required | the trusted RSA public keys, separated by commas: each base64 PKCS#1 DER from a vetted SNS signing certificate, then optionally `until` and an RFC 3339 date and time |
| `listen` | receive | required | the host and port deliveries are listened for at |
| `timeout` | both | optional | how long an endpoint that stops answering is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
