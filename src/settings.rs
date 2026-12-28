//! How an SNS Location is built from what it is configured with: the
//! declaration, [`crate::declaration`], which [`SnsTransport`] reads its
//! settings through (ADR-0064, amendments 2026-09-26 and 2026-11-26).

use std::sync::Arc;

use transport::Configured;
use transport::configured::Keeping;
use transport::error::Result;
use xcore::settings::{Read, Settings};

use crate::{SnsTransport, declaration};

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
                .with_signing_keys(settings.text("signing_public_key"))?;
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
