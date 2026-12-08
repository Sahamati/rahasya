use rahasya::signing::{self, DetachedSignature, Purpose, Signer};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[test]
fn opens_node_wrapped_keys_and_exchanges_signatures() {
    let Some(peer) = env::var_os("RAHASYA_NODE_SIGNING_PEER") else {
        eprintln!("Set RAHASYA_NODE_SIGNING_PEER to run the signing interoperability case");
        return;
    };
    let node = env::var_os("RAHASYA_NODE_EXECUTABLE").unwrap_or_else(|| "node".into());
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("secret");
    let mut secret = Zeroizing::new([0; 32]);
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(secret.as_mut())
        .unwrap();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&secret_path)
        .unwrap()
        .write_all(secret.as_ref())
        .unwrap();
    let payload = [0, 1, 2, 3, 255];
    for (purpose, label) in [(Purpose::Jws, "jws"), (Purpose::Detached, "detached")] {
        let key_path = directory.path().join(format!("{label}.jwe"));
        let invoke = |operation: &str, kid: &str| {
            let mut command = Command::new(&node);
            command
                .arg(&peer)
                .args([operation, label])
                .arg(&key_path)
                .arg(&secret_path)
                .arg(kid);
            command
        };
        let kid = result(&mut invoke("provision", ""));
        assert!(Signer::open_files(&key_path, &secret_path, purpose, "wrong").is_err());
        let key = Signer::open_files(&key_path, &secret_path, purpose, &kid).unwrap();
        let incoming = result(&mut invoke("sign", &kid));
        let outgoing = match purpose {
            Purpose::Jws => {
                assert!(signing::verify_jws(key.jwk(), &incoming));
                assert!(key.sign_detached(&payload).is_err());
                key.sign_jws(&payload).unwrap()
            }
            Purpose::Detached => {
                let signature = DetachedSignature {
                    alg: "ML-DSA-87".into(),
                    kid: kid.clone(),
                    signature: incoming,
                };
                assert!(signing::verify_detached(key.jwk(), &payload, &signature));
                assert!(!signing::verify_detached(key.jwk(), b"altered", &signature));
                key.sign_detached(&payload).unwrap().signature
            }
        };
        let outgoing_path = directory.path().join("signature");
        fs::write(&outgoing_path, format!("{outgoing}\n")).unwrap();
        let input = File::open(&outgoing_path).unwrap();
        assert!(
            invoke("verify", &kid)
                .stdin(Stdio::from(input))
                .status()
                .unwrap()
                .success()
        );
    }
}

fn result(command: &mut Command) -> String {
    let result = command.output().unwrap();
    assert!(result.status.success(), "signing fixture process failed");
    String::from_utf8(result.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}
