# Rahasya 

[![Codacy Badge](https://app.codacy.com/project/badge/Grade/8d51e12ebfff45c1a212af0f38aaa0cc)](https://www.codacy.com/gh/Sahamati/rahasya/dashboard?utm_source=github.com&amp;utm_medium=referral&amp;utm_content=Sahamati/rahasya&amp;utm_campaign=Badge_Grade)

The project aims to simplify the usage of ECC curve (curve25519) with Diffie-Hellman Key exchange.  
The work is inline with the Account Aggregator Specification.

__NOTE__: This project is moved from gsasikumar/forwardsecrecy as on 25/08/2021

## Getting Involved / Contributing

To contribute, simply make a pull request and add a brief description of your addition or change. For
more details, check the [contribution guidelines](.github/CONTRIBUTING.md).

## Run the Java service

Install JDK 27 and run the following from the repository root. The Gradle wrapper downloads the pinned Gradle distribution on first use.

```sh
./gradlew build
java -jar build/libs/forwardsecrecy.jar
```

Use `./gradlew test` to run the tests or `./gradlew bootRun` to start the service directly. The [Swagger UI](http://localhost:8080/swagger-ui.html) serves the [OpenAPI 3 document](http://localhost:8080/v3/api-docs).

## Run with Docker

Build the Java application first, then build and run the image.

```sh
./gradlew build
docker build -t rahasya:local .
docker run --rm -p 8080:8080 rahasya:local
```

The previously published `gsasikumar/forwardsecrecy:V1.2` image is listed on [Docker Hub](https://hub.docker.com/r/gsasikumar/forwardsecrecy/tags).

## Migrate from v1

All operations under `/ecc/v1` and `/x25519/v1` are deprecated. They remain available for existing partners and emit the [Deprecation HTTP response header](https://www.rfc-editor.org/rfc/rfc9745.html). No removal date has been set.

| v1 operation | v2 migration path |
| --- | --- |
| `GET /generateKey` | Use `POST /crypto/v2/keys` to provision a recipient key. Distribute only its public descriptor. |
| `POST /getSharedKey` | Use the v2 encrypt and decrypt flow. Rahasya derives the shared secret internally. |
| `POST /encrypt` | Use `POST /crypto/v2/encrypt` and send the complete returned envelope to the recipient. |
| `POST /decrypt` | Use `POST /crypto/v2/decrypt` for v2 envelopes. Route existing v1 ciphertext to its original v1 endpoint. |

## Hybrid encryption v2 pilot

The Java service exposes an opt-in single-shot HPKE API at `/crypto/v2`.
The pilot suite `rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1` uses Bouncy Castle 1.87 with ML-KEM-768 and X25519 (`0x647a`), HKDF-SHA256 (`0x0001`), and AES-256-GCM (`0x0002`).

| Setting | What it controls |
| --- | --- |
| `RAHASYA_CRYPTO_V2_ENABLED` | Temporary rollout switch. Set it to `true` to register the v2 routes. With `false` or unset, v2 is disabled even if a token is configured. |
| `RAHASYA_CRYPTO_V2_TOKEN` | Bearer credential for v2 requests. When v2 is enabled, Rahasya requires an independently generated, high-entropy URL-safe token of at least 32 characters at startup. |

Rahasya logs a startup warning when the pilot is enabled. To pause the rollout, set `RAHASYA_CRYPTO_V2_ENABLED=false` and restart. Restarting discards in-memory pilot keys, so finish any outstanding decryptions first if they need those keys. Keep the flag in deployments that rely on v2 until a release explicitly removes the switch, then remove it from the deployment configuration.

Use the token over a trusted channel. It grants pilot operator access to the entire v2 instance. Deploy one instance per trust boundary and distribute recipient descriptors through an authenticated channel before enrolling a peer.

| Endpoint | Request and result |
| --- | --- |
| `GET /crypto/v2/capabilities` | Lists enabled suites, per-suite formats and the maximum plaintext size. |
| `POST /crypto/v2/keys` | Send `suite` and `audience` to create a local recipient key. To register a peer’s authenticated descriptor for encryption, also send its `publicKey` and `expiresAt`. Verify the returned `kid` against that descriptor. |
| `GET /crypto/v2/keys/{kid}` | Returns the unexpired public descriptor. |
| `POST /crypto/v2/encrypt` | Send `context` and `plaintext`. The optional `kid` and `suite` constrain selection. Returns `header`, `enc` and `ciphertext`. |
| `POST /crypto/v2/decrypt` | Send `envelope` and `expectedContext`. Returns `plaintext` after verifying the envelope with the local recipient key. |

Both context objects have `transaction`, `audience` and `purpose` string fields. Use opaque identifiers of 1–128 ASCII characters matching `[A-Za-z0-9._-]+`. Obtain the expected values from trusted application state. Keep sensitive metadata out of the header. Binary fields are unpadded base64url. Plaintext is limited to 1 MiB. For X-Wing, the raw public key is 1,216 bytes and the encapsulation is 1,120 bytes. For classical X25519 HPKE, both are 32 bytes. The ciphertext includes the 16-byte authentication tag. Rahasya derives the GCM nonce internally, with a new encapsulation for every encryption call.

For interoperability, HPKE uses Base mode with the ASCII `info` label `Rahasya/crypto/v2`. The associated data is the ASCII encoding of the decimal `header.version`, `header.suite`, `header.kid`, `header.context.transaction`, `header.context.audience`, `header.context.purpose` and `header.messageId`, in that order, with a single LF between fields and no trailing LF. `kid` is unpadded base64url of SHA-256 over the ASCII suite ID, one LF, and the raw public key bytes.

The pilot keeps up to 256 keys in memory. Local keys expire after one hour. Imported descriptors must expire within one hour. Restarting the service discards its keys, so route v2 calls to the same instance for the lifetime of a pilot key. This custody model does not establish secure erasure or recipient forward secrecy. Base mode relies on the application for sender authentication and replay prevention. Complete independent interoperability testing of the exact AES suite and a cryptographic review before production rollout. [HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) · [IETF hybrid HPKE draft](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)

### Partner migration

The default policy permits only the hybrid pilot suite. To exchange v2 envelopes with an older partner, explicitly enable the RFC 9180 X25519 suite for that recipient's audience. It is a classical compatibility suite. The v1 API remains a separate integration path.

```yaml
rahasya:
  crypto:
    v2:
      policy:
        defaults:
          encrypt: [rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1]
          decrypt: [rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1]
        partners:
          partner-a:
            encrypt: [rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1]
            decrypt: [rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1]
```

Partner entries replace both default lists. Omit a list or set it to `[]` to disable that operation for the entry. Use trusted configuration and register the partner's authenticated public key under the matching audience. Encryption uses the first permitted suite with a valid key, preferring the key with the latest expiry within that suite. An explicit `kid` or `suite` still has to satisfy policy. With no matching key, the API returns HTTP 409. An encryption or decryption failure never retries another suite.

During migration, list both suites in the partner's encryption policy in preference order. To retire a suite for new encryption, remove it from the encryption list and keep it in the decryption list for the agreed retention window. Opening an envelope requires its exact suite and key to match. The policy uses the recipient audience for both operations. Sender authorization remains the application's responsibility.

The service logs WARN on startup for enabled pilot and classical compatibility profiles. It also warns once per suite and use category per process for non-preferred encryption, classical compatibility use, or decrypt-only use. Warning lines contain the suite and operation category. The current pilot loads policy at startup and stores keys in memory. Retaining decryptability across policy restarts requires durable key custody before production rollout.

Each registry entry pins a suite ID, encoding sizes and HPKE algorithms. A future profile such as HQC needs a provider implementation, a new immutable suite ID and interoperability validation. It can then be rolled out by audience using the same API and envelope fields.
