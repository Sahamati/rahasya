// Test-only adapter for the C, Java and Node fixture protocol.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rahasya::signing::{self, DetachedSignature, Purpose, Signer};
use rahasya::v2::{self, Context, Descriptor, Envelope, Header, Recipient, Suite};
use std::{
    env,
    error::Error,
    io::{self, BufRead, Write},
    path::Path,
};

const PAYLOAD: [u8; 5] = [0, 1, 2, 3, 255];

fn read(input: &mut impl BufRead) -> io::Result<String> {
    let mut value = String::new();
    input.read_line(&mut value)?;
    if !value.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete fixture",
        ));
    }
    value.pop();
    Ok(value)
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    if let [_, purpose, wrapped, secret, kid, operation] = args.as_slice() {
        return signing_peer(purpose, wrapped, secret, kid, operation);
    }
    let [_, operation, id] = args.as_slice() else {
        return Err("invalid peer arguments".into());
    };
    let suite = [Suite::MlKem1024, Suite::XWing, Suite::X25519]
        .into_iter()
        .find(|suite| suite.id() == id)
        .ok_or("invalid suite")?;
    let context = Context {
        transaction: "txn-interop".into(),
        audience: "interop-recipient".into(),
        purpose: "response".into(),
    };
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    match operation.as_str() {
        "seal" => {
            let key = hex::decode(read(&mut input)?)?;
            let descriptor = Descriptor::from_public_key(suite, &context.audience, &key)?;
            let envelope = v2::seal(&descriptor, &context, &PAYLOAD)?;
            writeln!(
                out,
                "{}\n{}\n{}\n{}",
                envelope.header.kid,
                envelope.header.message_id,
                hex::encode(URL_SAFE_NO_PAD.decode(envelope.enc)?),
                hex::encode(URL_SAFE_NO_PAD.decode(envelope.ciphertext)?)
            )?;
        }
        "open" => {
            let recipient = Recipient::generate(&context.audience, suite)?;
            let descriptor = recipient.descriptor();
            writeln!(
                out,
                "{}\n{}",
                hex::encode(URL_SAFE_NO_PAD.decode(&descriptor.public_key)?),
                descriptor.kid
            )?;
            out.flush()?;
            let header = Header {
                version: 2,
                suite,
                kid: read(&mut input)?,
                context: context.clone(),
                message_id: read(&mut input)?,
            };
            let envelope = Envelope {
                header,
                enc: URL_SAFE_NO_PAD.encode(hex::decode(read(&mut input)?)?),
                ciphertext: URL_SAFE_NO_PAD.encode(hex::decode(read(&mut input)?)?),
            };
            if recipient.open(&context, &envelope)?.as_slice() != PAYLOAD {
                return Err("fixture mismatch".into());
            }
        }
        _ => return Err("invalid operation".into()),
    }
    Ok(())
}

fn signing_peer(
    purpose: &str,
    wrapped: &str,
    secret: &str,
    kid: &str,
    operation: &str,
) -> Result<(), Box<dyn Error>> {
    let purpose = match purpose {
        "jws" => Purpose::Jws,
        "detached" => Purpose::Detached,
        _ => return Err("invalid signing purpose".into()),
    };
    let key = Signer::open_files(Path::new(wrapped), Path::new(secret), purpose, kid)?;
    match (operation, purpose) {
        ("sign", Purpose::Jws) => println!("{}", key.sign_jws(&PAYLOAD)?),
        ("sign", Purpose::Detached) => println!("{}", key.sign_detached(&PAYLOAD)?.signature),
        ("verify", purpose) => {
            let value = read(&mut io::stdin().lock())?;
            let valid = match purpose {
                Purpose::Jws => signing::verify_jws(key.jwk(), &value),
                Purpose::Detached => signing::verify_detached(
                    key.jwk(),
                    &PAYLOAD,
                    &DetachedSignature {
                        alg: key.jwk().alg.clone(),
                        kid: kid.to_owned(),
                        signature: value,
                    },
                ),
            };
            if !valid {
                return Err("invalid signing fixture".into());
            }
        }
        _ => return Err("invalid operation".into()),
    }
    Ok(())
}

fn main() {
    if run().is_err() {
        eprintln!("Rust interoperability peer rejected its input");
        std::process::exit(1);
    }
}
