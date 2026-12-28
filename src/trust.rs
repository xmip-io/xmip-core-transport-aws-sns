//! The signing keys a Receive Location trusts, as its site vets them: each
//! provisioned in the Location's configuration, never by a delivery.
//!
//! More than one is trusted at once, so the key that replaces another is
//! staged before the service signs with it, and each may be given its end:
//! a delivery signed with a key past it is refused. Nothing is fetched, so
//! an offline site rotates its keys the same way.

use aws_lc_rs::signature::{self, ParsedPublicKey, UnparsedPublicKey, VerificationAlgorithm};
use codec::base64;
use codec::civil::{read_rfc3339, rfc3339_nanos};
use transport::error::{Result, protocol_error};

/// The keys trusted, in the order configured; none trusts no delivery.
#[derive(Clone, Default)]
pub(crate) struct Trusted(Vec<Key>);

#[derive(Clone)]
struct Key {
    /// The RSA public key, PKCS #1 DER.
    der: Vec<u8>,
    /// When it is no longer trusted, in nanoseconds since the epoch.
    until: Option<i128>,
}

impl Trusted {
    /// The keys `text` names, separated by commas: each base64 of a PKCS #1
    /// DER RSA public key, and, where it has an end, ` until ` and the
    /// moment as RFC 3339 writes one.
    ///
    /// # Errors
    ///
    /// Where one is no such key or its end no such moment, or there is none.
    pub(crate) fn read(text: &str) -> Result<Self> {
        text.split(',')
            .map(Key::read)
            .collect::<Result<_>>()
            .map(Self)
    }

    /// Whether one of these, trusted at `now`, signed `text`.
    ///
    /// # Errors
    ///
    /// Where none did, saying so of one that did and is past its end.
    pub(crate) fn verify(
        &self,
        algorithm: &'static dyn VerificationAlgorithm,
        text: &[u8],
        signature: &[u8],
        now: i128,
    ) -> Result<()> {
        let signed = |key: &&Key| {
            UnparsedPublicKey::new(algorithm, &key.der)
                .verify(text, signature)
                .is_ok()
        };
        match self.0.iter().find(signed).map(|key| key.until) {
            Some(Some(until)) if until <= now => Err(protocol_error(format!(
                "SNS signature refused: its key was trusted until {}",
                rfc3339_nanos(until)
            ))),
            Some(_) => Ok(()),
            None => Err(protocol_error(
                "SNS signature refused: no key this Location trusts signed it",
            )),
        }
    }
}

impl Key {
    fn read(text: &str) -> Result<Self> {
        let mut words = text.split_whitespace();
        let der = base64::decode(words.next().unwrap_or_default())?;
        ParsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &der)
            .map_err(|cause| protocol_error(format!("invalid SNS signing public key: {cause}")))?;
        let until = match (words.next(), words.next(), words.next()) {
            (None, ..) => None,
            (Some("until"), Some(end), None) => Some(read_rfc3339(end).ok_or_else(|| {
                protocol_error(format!(
                    "an SNS signing public key's end, '{end}', is no RFC 3339 date and time"
                ))
            })?),
            _ => {
                return Err(protocol_error(
                    "an SNS signing public key is followed by nothing but \
                     'until' and an RFC 3339 date and time",
                ));
            }
        };
        Ok(Self { der, until })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{rand::SystemRandom, rsa, signature::KeyPair};

    const END: &str = "2027-03-01T00:00:00Z";

    fn pair() -> (rsa::KeyPair, String) {
        let pair = rsa::KeyPair::generate(rsa::KeySize::Rsa2048).expect("a key");
        let public = base64::encode(pair.public_key().as_ref());
        (pair, public)
    }

    fn signed(pair: &rsa::KeyPair) -> Vec<u8> {
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign(
            &signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            b"text",
            &mut signature,
        )
        .expect("signed");
        signature
    }

    #[test]
    fn a_staged_key_overlaps_the_old_one_which_ends_and_is_removed() {
        let ((old, old_key), (new, new_key)) = (pair(), pair());
        let end = read_rfc3339(END).expect("a moment");
        let verified = |keys: &str, by: &rsa::KeyPair, now| {
            Trusted::read(keys).expect("keys").verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                b"text",
                &signed(by),
                now,
            )
        };
        let untrusted = verified(&old_key, &new, 0).expect_err("not staged yet");
        assert!(untrusted.message.contains("no key"), "{untrusted}");

        let both = format!("{old_key} until {END},\n {new_key}");
        verified(&both, &old, end - 1).expect("the old one until its end");
        verified(&both, &new, end - 1).expect("the new one beside it");
        let ended = verified(&both, &old, end).expect_err("the old one at its end");
        assert!(ended.message.contains("2027-03-01T00:00:00"), "{ended}");
        verified(&both, &new, end).expect("the new one after it");

        verified(&new_key, &old, 0).expect_err("the old one removed");
    }

    #[test]
    fn a_key_or_an_end_that_does_not_read_is_refused() {
        let (_, key) = pair();
        for (text, why) in [
            (String::new(), "invalid SNS signing public key"),
            (format!("{key},"), "invalid SNS signing public key"),
            (format!("{key} until tomorrow"), "'tomorrow'"),
            (format!("{key} until"), "followed by nothing but"),
            (format!("{key} {key}"), "followed by nothing but"),
        ] {
            let refused = Trusted::read(&text).err().expect("refused");
            assert!(refused.message.contains(why), "{refused}");
        }
    }
}
