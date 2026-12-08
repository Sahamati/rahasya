# Rahasya for Rust

Rahasya exposes the existing native crypto provider through a safe Rust API. The crate supports the same v1 X25519 key agreement and session derivation, v2 HPKE envelopes, and ML-DSA-87 signing as the C library. It uses the installed native implementation for encryption, signing, and wrapped-key loading. Envelope, public descriptor, public JWK, and detached signature types implement Serde with the Java and Node JSON field names.

## Download and install

Open a version on [GitHub Releases](https://github.com/Sahamati/rahasya/releases) and expand **Assets**. Download `rahasya-<crate-version>.crate` and the matching Linux C SDK from the same release. For unreleased builds, download `rahasya-rust` and the matching `rahasya-c-linux-*` artifact from **Artifacts** on a successful [GitHub Actions run](https://github.com/Sahamati/rahasya/actions).

Extract the crate and SDK. The crate is Rust source and the same archive works on amd64 and ARM64. For example, extract the crate under `vendor/` in your application and add it to `Cargo.toml` as a path dependency.

```toml
[dependencies]
rahasya = { path = "vendor/rahasya-0.1.0" }
```

Set `RAHASYA_LIB_DIR` to the absolute path of the extracted C SDK's `lib/` directory and run `cargo build` in your application. Make the same directory visible to the runtime linker when you launch the application. For the containerized API, see the [Rust service guide](../rust-service/README.md).

## Build on amd64 or ARM64

Use Rust 1.96 and a matching-architecture Rahasya C 0.3 shared library. Use the release SDK on Linux, or follow the [native v2 build guide](../c/README-v2.md) with `RAHASYA_BUILD_V2=ON` and `BUILD_SHARED_LIBS=ON`. A source build requires libsodium and the pinned, patched BoringSSL provider. Build shared Rahasya with position-independent native dependencies.

Set `RAHASYA_LIB_DIR` to the absolute path of the installed library directory when building. The runtime linker must also find that directory. For a development shell:

```sh
export RAHASYA_LIB_DIR=/absolute/path/to/rahasya/lib
export LD_LIBRARY_PATH="$RAHASYA_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$RAHASYA_LIB_DIR${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
cargo build --locked --manifest-path rust/Cargo.toml
cargo test --locked --manifest-path rust/Cargo.toml
```

Use the architecture of your deployment for **both** Rust and the native dependencies. Linux x86-64 and ARM64 are covered by the GitHub Actions matrix. The crate also builds on macOS with the matching native provider. Configure the runtime library search path in your application deployment.

## Seal and open

```rust
use rahasya::v2::{self, Context, Recipient, Suite};

fn main() -> Result<(), rahasya::Error> {
    let context = Context {
        transaction: "txn-1".into(),
        audience: "partner-a".into(),
        purpose: "response".into(),
    };
    let recipient = Recipient::generate(&context.audience, Suite::MlKem1024)?;
    let envelope = v2::seal(recipient.descriptor(), &context, b"Hello")?;
    let plaintext = recipient.open(&context, &envelope)?;
    assert_eq!(plaintext.as_slice(), b"Hello");
    Ok(())
}
```

Authenticate recipient descriptors and derive the expected context from trusted application state. For HTTP exchange, serialize the envelope with Serde and send its JSON to the Rahasya API. When registering a Rust public key with Java, pass the descriptor's `suite`, `audience` and `publicKey` with an `expiresAt` in the server's allowed window and check the returned `kid`. ML-KEM-1024 and X-Wing can seal and open. Standalone X25519 can only open.

## Sign and verify

Provision keys using the Java or Node command in the [signing guide](../docs/signing-v2.md). Use `signing::Signer::open_files` at startup with the wrapped file, secret file, purpose, and trusted expected `kid`. Call `sign_jws` or `sign_detached` on the matching handle. Verify with `signing::verify_jws` or `signing::verify_detached` using a trusted public JWK for that purpose. The native key handle is destroyed when the Rust signer is dropped.

## Cross-language tests

Run `RAHASYA_TEST_RUST=1 sh tests/run.sh` from the repository root with the native dependency paths documented in the [test guide](../tests/README.md). This enables exchanges with Java and Node in addition to the native C and Rust tests.

## Debug

With the native library paths set as shown above, run a debug test from the repository root. Cargo's default development profile includes debug information.

```sh
RUST_BACKTRACE=1 cargo test --locked --manifest-path rust/Cargo.toml --test vectors
```

Use LLDB or GDB with your application or test executable to step into the Rust crate. To step through the C provider as well, build the matching shared C library with debug symbols. If the linker cannot load `libX25519`, check the runtime search path and architecture of the native library.
