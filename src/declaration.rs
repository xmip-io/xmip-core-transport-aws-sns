//! This technology's declaration: the transport guide's "The declaration",
//! `module/core/capability/transport/doc/adding-a-transport.md`.
//! `access_key_id` is the AWS crate's, taken by that crate's own
//! `declaration` feature.

use xcore::settings::{Applies, Kind, Presence, Setting, Settings};

/// Every setting a Location takes beyond its address, the SNS endpoint,
/// `https://sns.<region>.amazonaws.com`: published to on send, confirmed
/// through on receive. The access key ID is `access_key_id`; its secret
/// access key is the Location's `secret`, never a setting.
pub const SETTINGS: &Settings = &Settings {
    technology: env!("CARGO_PKG_NAME"),
    settings: &[
        Setting {
            name: "region",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The AWS region requests are signed for, eu-north-1.",
            applies: Applies::Both,
        },
        aws::access_key::ACCESS_KEY_ID,
        Setting {
            name: "topic_arn",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The only topic admitted on receive and the default topic on send.",
            applies: Applies::Both,
        },
        Setting {
            name: "signing_public_key",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The SNS signing RSA public keys trusted, separated by commas: each \
                      base64 PKCS#1 DER, then, where it has an end, until and an RFC \
                      3339 date and time.",
            applies: Applies::Receive,
        },
        Setting {
            name: "listen",
            kind: Kind::Address,
            presence: Presence::Required,
            meaning: "Where a Receive Location listens for deliveries: the host and port \
                      the subscription's endpoint URL resolves to.",
            applies: Applies::Receive,
        },
        transport::configured::timeout(
            Applies::Both,
            None,
            "How long an endpoint that stops answering is waited on; unbounded \
             when left out.",
        ),
    ],
};

/// This technology's schemes, as [`transport::Configured::SCHEMES`] defines
/// them.
pub const SCHEMES: &[&str] = &["aws-sns"];
