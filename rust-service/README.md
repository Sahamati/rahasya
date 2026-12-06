# Rahasya Rust service

The Rust image serves Rahasya's v2 encryption and signing HTTP API on port 8080. It uses the same envelope and wrapped signing key formats as the Java service and bundles the native provider for the image's Linux architecture. Use the Java image for legacy v1 HTTP routes. The [Rust library](../rust/README.md) is also available separately for embedding.

## Run the Rust image

Find versions on [GitHub Releases](https://github.com/Sahamati/rahasya/releases) and pull the corresponding image from [Docker Hub](https://hub.docker.com/r/gsasikumar/forwardsecrecy/tags). For a git tag `v<version>`, use `gsasikumar/forwardsecrecy:rust-<version>` for Rust or `gsasikumar/forwardsecrecy:<version>` for Java. Prerelease suffixes remain part of both tags. Docker selects the matching Linux amd64 or ARM64 image.

Generate a bearer token and put it in a file readable by container UID or GID `65532`. Then start the service with the token mounted read-only.

```sh
docker run --rm --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m \
  --cap-drop ALL --security-opt no-new-privileges -p 127.0.0.1:8080:8080 \
  -e RAHASYA_CRYPTO_V2_ENABLED=true \
  -e RAHASYA_CRYPTO_V2_TOKEN_FILE=/run/secrets/crypto-token \
  --mount "type=bind,source=$PWD/crypto-token,target=/run/secrets/crypto-token,readonly" \
  "gsasikumar/forwardsecrecy:rust-${RAHASYA_VERSION:?set the release version}"
```

Set `RAHASYA_VERSION` to the release version without its leading `v`. The Rust `.crate` is published as a separate GitHub release download. `GET /actuator/health` provides an unauthenticated readiness check. Serve the API over TLS at your ingress when exposing it to other hosts.

- `RAHASYA_BIND` overrides `0.0.0.0:8080`. Both encryption and signing are disabled by default.
- Set `RAHASYA_CRYPTO_V2_TOKEN` or `RAHASYA_CRYPTO_V2_TOKEN_FILE` to enable authenticated encryption routes. Decryption needs the same service instance that generated the key because its catalog is in memory. Local keys expire after one hour and the service holds up to 256 keys.
- Set `RAHASYA_CRYPTO_V2_POLICY_JSON` to configure `defaults` and per-audience `partners` with ordered `encrypt` and allowed `decrypt` suite lists. The object uses the same keys and suite IDs as the [Java policy example](../docs/java-library.md#configure-and-debug-the-java-service). The default enables only ML-KEM-1024. X25519 is decrypt-only.
- To enable signing, set `RAHASYA_SIGNING_V2_ENABLED=true` and configure a dedicated `RAHASYA_SIGNING_V2_TOKEN` or `RAHASYA_SIGNING_V2_TOKEN_FILE`. For each of `JWS` and `DETACHED`, set `RAHASYA_SIGNING_V2_<PURPOSE>_KEY_FILE`, `RAHASYA_SIGNING_V2_<PURPOSE>_SECRET_FILE`, and `RAHASYA_SIGNING_V2_<PURPOSE>_KID`. Both wrapped files are opened at startup. Use the existing [key provisioning process](../docs/signing-v2.md) and mount the files and secrets read-only.

The Rust service implements the Java v2 route and success-body formats. Clients should use HTTP status codes to handle failures. The Rust service has its own environment configuration and does not load Spring configuration files. Refer to the [API overview](../README.md#post-quantum-encryption-v2-pilot) and [signing routes](../docs/signing-v2.md).

## Build on Linux amd64 or ARM64

On a native host for the target architecture, build the matching shared C provider using the [native guide](../c/README-v2.md). If the provider output is in `build/interop/native`, run the following from the repository root. Set `RAHASYA_LIB_DIR` to an absolute provider directory to use a different build.

```sh
sh tests/build-rust-image-inputs.sh
docker build -t rahasya-rust:local -f rust-service/Dockerfile build/rust-image
```

The CI workflow builds both images on each architecture and exercises cross-container v2 encryption and signing in both directions.

## Run and debug from source

Set `RAHASYA_LIB_DIR` to the absolute path of the matching native library directory. Set the feature flags and credentials as above, then run with debug symbols from the repository root.

```sh
export RAHASYA_LIB_DIR=/absolute/path/to/rahasya/lib
export LD_LIBRARY_PATH="$RAHASYA_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
RUST_BACKTRACE=1 cargo run --locked --manifest-path rust-service/Cargo.toml
```

On macOS, set `DYLD_LIBRARY_PATH` instead of `LD_LIBRARY_PATH`. Use `RAHASYA_BIND=127.0.0.1:8080` for loopback-only debugging. Check `GET /actuator/health` for startup and attach LLDB or GDB to the debug binary under `rust-service/target/debug/`. For a Docker run, inspect startup errors with `docker logs <container>`.
