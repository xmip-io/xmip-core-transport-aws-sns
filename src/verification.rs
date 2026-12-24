//! Authenticate before accepting a notification or confirming a subscription.
//! The operator provisions the key independently of the untrusted envelope.
use crate::Delivery;
use aws_lc_rs::{rsa, signature};
use codec::{base64, percent::encode};
use net::http::Request;
use serde_json::Value;
use transport::error::{Result, protocol_error};

pub(super) fn key(text: &str) -> Result<Vec<u8>> {
    let bytes = base64::decode(text)?;
    signature::ParsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &bytes)
        .map_err(|cause| protocol_error(format!("invalid SNS signing public key: {cause}")))?;
    Ok(bytes)
}

fn field<'a>(body: &'a Value, name: &str) -> Result<&'a str> {
    body.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error(format!("missing SNS {name}")))
}

fn canonical(body: &Value) -> Result<String> {
    let fields: &[&str] = match field(body, "Type")? {
        "Notification" => &[
            "Message",
            "MessageId",
            "Subject",
            "Timestamp",
            "TopicArn",
            "Type",
        ],
        "SubscriptionConfirmation" | "UnsubscribeConfirmation" => &[
            "Message",
            "MessageId",
            "SubscribeURL",
            "Timestamp",
            "Token",
            "TopicArn",
            "Type",
        ],
        _ => return Err(protocol_error("unknown SNS delivery type")),
    };
    let mut text = String::new();
    for &name in fields {
        if name == "Subject" && body.get(name).is_none() {
            continue;
        }
        text.push_str(name);
        text.push('\n');
        text.push_str(field(body, name)?);
        text.push('\n');
    }
    Ok(text)
}

pub(super) fn delivery(
    request: &Request,
    key: &[u8],
    topic: &str,
    endpoint: &str,
) -> Result<Delivery> {
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|cause| protocol_error(format!("invalid SNS JSON: {cause}")))?;
    let kind = field(&body, "Type")?;
    if request.method != "POST"
        || topic.is_empty()
        || field(&body, "TopicArn")? != topic
        || request.header_value("x-amz-sns-message-type") != Some(kind)
    {
        return Err(protocol_error("unexpected SNS topic or delivery type"));
    }
    let algorithm = match field(&body, "SignatureVersion")? {
        "2" => &signature::RSA_PKCS1_2048_8192_SHA256,
        "1" => &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        _ => return Err(protocol_error("unknown SNS signature version")),
    };
    let signature = base64::decode(field(&body, "Signature")?)?;
    signature::UnparsedPublicKey::new(algorithm, key)
        .verify(canonical(&body)?.as_bytes(), &signature)
        .map_err(|cause| protocol_error(format!("SNS signature refused: {cause}")))?;
    match kind {
        "SubscriptionConfirmation" => {
            // Neither URL supplied by the sender becomes an outbound target.
            let token = encode(field(&body, "Token")?, false);
            let arn = encode(topic, false);
            Ok(Delivery::Confirmation {
                topic_arn: topic.to_owned(),
                subscribe_url: format!(
                    "{endpoint}/?Action=ConfirmSubscription&TopicArn={arn}&Token={token}"
                ),
            })
        }
        "Notification" => Ok(Delivery::Notification {
            topic_arn: topic.to_owned(),
            message_id: field(&body, "MessageId")?.to_owned(),
            message: field(&body, "Message")?.as_bytes().to_vec(),
        }),
        _ => Ok(Delivery::Other(kind.to_owned())),
    }
}

// The stand-in signs with an ephemeral key. Only the local loopback and
// tests explicitly select this identity. No Receive Location defaults to it.
fn fixture() -> Result<&'static rsa::KeyPair> {
    static KEY: std::sync::OnceLock<Option<rsa::KeyPair>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| rsa::KeyPair::generate(rsa::KeySize::Rsa2048).ok())
        .as_ref()
        .ok_or_else(|| protocol_error("SNS stand-in key unavailable"))
}

pub(super) fn fixture_key() -> Result<String> {
    use signature::KeyPair;
    Ok(base64::encode(fixture()?.public_key().as_ref()))
}

pub(super) fn signed(mut request: Request) -> Result<Request> {
    let mut body: Value = serde_json::from_slice(&request.body)
        .map_err(|cause| protocol_error(format!("invalid SNS stand-in body: {cause}")))?;
    let fields = body
        .as_object_mut()
        .ok_or_else(|| protocol_error("expected SNS object"))?;
    fields.insert("Timestamp".into(), "2026-01-01T00:00:00Z".into());
    if !fields.contains_key("MessageId") {
        fields.insert("MessageId".into(), "offer".into());
        fields.insert("Message".into(), "Confirm subscription".into());
    }
    fields.insert("SignatureVersion".into(), "2".into());
    let mut bytes = vec![0; fixture()?.public_modulus_len()];
    fixture()?
        .sign(
            &signature::RSA_PKCS1_SHA256,
            &aws_lc_rs::rand::SystemRandom::new(),
            canonical(&body)?.as_bytes(),
            &mut bytes,
        )
        .map_err(|cause| protocol_error(format!("cannot sign SNS stand-in delivery: {cause}")))?;
    let fields = body
        .as_object_mut()
        .ok_or_else(|| protocol_error("expected SNS object"))?;
    fields.insert("Signature".into(), base64::encode(&bytes).into());
    request.body = body.to_string().into_bytes();
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn notification_fields_are_ordered_and_the_optional_subject_is_omitted_when_absent() {
        let mut body = serde_json::json!({
            "Type":"Notification", "TopicArn":"orders", "Message":"a\nb", "Timestamp":"time", "MessageId":"id"
        });
        let expected =
            "Message\na\nb\nMessageId\nid\nTimestamp\ntime\nTopicArn\norders\nType\nNotification\n";
        assert_eq!(canonical(&body).expect("fields"), expected);
        body["Subject"] = "subject".into();
        assert_eq!(
            canonical(&body).expect("fields"),
            expected.replace("Timestamp", "Subject\nsubject\nTimestamp")
        );
    }

    #[test]
    fn only_a_signed_offer_for_the_bound_topic_can_confirm_at_the_configured_endpoint() {
        let offer = Delivery::Confirmation {
            topic_arn: "orders".into(),
            subscribe_url: "https://untrusted.invalid/".into(),
        };
        let request = crate::subscription::deliver("/", &offer).expect("offer");
        let key = key(&fixture_key().expect("public key")).expect("trusted");
        let verify = |r: &Request, topic| delivery(r, &key, topic, "https://configured.invalid");
        assert!(verify(&request, "orders").is_err());
        let mut signed = signed(request).expect("signed");
        assert!(verify(&signed, "other").is_err());
        let Delivery::Confirmation { subscribe_url, .. } =
            verify(&signed, "orders").expect("checked")
        else {
            panic!("expected offer")
        };
        assert_eq!(
            subscribe_url,
            "https://configured.invalid/?Action=ConfirmSubscription&TopicArn=orders&Token=xmip"
        );
        let mut body: Value = serde_json::from_slice(&signed.body).expect("json");
        body["Token"] = "changed".into();
        signed.body = body.to_string().into_bytes();
        assert!(verify(&signed, "orders").is_err());
    }
}
