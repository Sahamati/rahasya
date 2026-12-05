use base64::{Engine, engine::general_purpose::STANDARD};
use rahasya::{
    v1,
    v2::{self, Context, Envelope, Recipient, Suite},
};

#[test]
fn rfc7748_shared_secret() {
    let private = hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        .unwrap()
        .try_into()
        .unwrap();
    let peer = hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        .unwrap()
        .try_into()
        .unwrap();
    let shared = v1::shared_secret(&private, &peer).unwrap();
    assert_eq!(
        hex::encode(shared.as_slice()),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
    assert!(v1::shared_secret(&private, &[0; 32]).is_err());
    let own_nonce = STANDARD
        .decode("2OZz6xYAnS6a83WcOZFLQH/0YVcl1vWE+zespfGAWFo=")
        .unwrap()
        .try_into()
        .unwrap();
    let peer_nonce = STANDARD
        .decode("WY9hFnr4WLFd9mVvItMIdBjFygVDpPpoi/BZ3Z3lBfY=")
        .unwrap()
        .try_into()
        .unwrap();
    let session = v1::derive_session_key(&private, &peer, &own_nonce, &peer_nonce).unwrap();
    assert_eq!(
        hex::encode(session.as_slice()),
        "3b434ed3f93ce5ef1115a89955a50c0fa3ef09f449a842fed3bf81c2939f4261"
    );
}

fn context() -> Context {
    Context {
        transaction: "txn-interop".into(),
        audience: "interop-recipient".into(),
        purpose: "response".into(),
    }
}

#[test]
fn envelopes_round_trip_and_fail_on_mismatch() {
    let context = context();
    for suite in [Suite::MlKem1024, Suite::XWing] {
        let key = Recipient::generate(&context.audience, suite).unwrap();
        for plaintext in [b"".as_slice(), &[0, 1, 2, 255]] {
            let mut envelope = v2::seal(key.descriptor(), &context, plaintext).unwrap();
            let json = serde_json::to_value(&envelope).unwrap();
            assert_eq!(json["header"]["suite"], suite.id());
            assert!(json["header"].get("messageId").is_some());
            let decoded = serde_json::from_value::<Envelope>(json).unwrap();
            assert_eq!(key.open(&context, &decoded).unwrap().as_slice(), plaintext);
            envelope.header.message_id.push('x');
            assert!(key.open(&context, &envelope).is_err());
        }
    }
    let legacy = Recipient::generate(&context.audience, Suite::X25519).unwrap();
    assert!(v2::seal(legacy.descriptor(), &context, b"no").is_err());
}
