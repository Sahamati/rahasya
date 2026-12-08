# Rahasya encryption protocol

Rahasya provides end-to-end encryption of Financial Information (FI) shared with the customer's consent. The Financial Information User (FIU) requests the FI, the Account Aggregator (AA) manages the consent artefact and facilitates the exchange, and the Financial Information Provider (FIP) encrypts the FI for the FIU. The FIU decrypts it. The Java service, C library, Node.js package, and Rust crate share the Rahasya v2 envelope. Use the [AA interoperability requirements](#aa-interoperability-requirements) to assess adoption on ReBIT interfaces. [Account Aggregator encryption background](https://sahamati.org.in/faq/)

## Legacy v1

### Original Account Aggregator exchange

The original *NBFC-AA: Security Overview* describes a consent-bound exchange with a fresh ephemeral key pair and a 32-byte random nonce per party for each session. The historical API examples use the following sequence (*NBFC-AA: Security Overview*, §§ 2.2 and 4).

1. The FIU initiates `POST /FI/Request` through the AA with consent information and its public key and nonce in `KeyMaterial`.
2. The FIP checks consent and derives the shared secret from its ephemeral private key and the FIU public key. It derives a session key and encrypts the financial data. Once the data is ready, the AA retrieves it using `GET /FI/fetch/{SessionId}` and makes it available to the FIU. The response carries the `encryptedFI` payload and the FIP public key and nonce in `KeyMaterial`.
3. The FIU uses its ephemeral private key and the FIP public key to derive the same secret, then derives the session key and decrypts the payload.

The original design also calls for signature checks on requests and responses. Those checks and consent validation belong to the AA application exchange. Its forward-secrecy objective depends on fresh ephemeral agreement keys and disposal of the private keys and derived secrets after use.

### Rahasya v1 wire behavior

Preserve the original agreement profile for each exchange. Java exposes ECDH with the configured curve (Curve25519 by default) under `/ecc/v1` and X25519 under `/x25519/v1`. [Published AA v1 exchange](https://docs.setu.co/data/account-aggregator/v1/encryption)

For the legacy Java encryption profile, both parties supply a 32-byte nonce encoded as standard Base64. Using zero-based byte offsets and exclusive slice ends, both sides derive the same inputs as follows.

```text
mixed = senderNonce XOR recipientNonce
key   = HKDF-SHA256(ikm=sharedSecret, salt=mixed[0:20], info=empty, length=32)
iv    = mixed[20:32]
```

AES-256-GCM uses that 12-byte IV and empty associated data. The encrypted output is standard Base64 of the ciphertext followed by the 16-byte authentication tag. The v1 payload and exchange metadata have no common authenticated envelope. The older C salted BLAKE2b derivation is a separate legacy API. Use the HKDF path for peers using this profile. [C v1 API](c/README.md)

Section 3 of the historical overview lists AES-128-GCM, while its exchange describes a 256-bit session key. For Rahasya v1 wire compatibility, use the AES-256-GCM behavior above, as implemented by both Java v1 endpoints.

Reusing the same shared secret and mixed nonce repeats both the GCM key and IV. This can compromise confidentiality and integrity. V1 is deprecated. Route outstanding v1 ciphertext to its original v1 implementation. [V2 migration guide](docs/v2-migration.md)

## Rahasya v2 exchange

V2 uses single-shot HPKE Base mode. The recipient can reuse its key pair within the key's allowed lifetime. The sender performs a fresh randomized KEM encapsulation for every encryption. It transmits the resulting public `enc` value, from which the recipient can recover the same KEM shared secret using its private key. HPKE derives the AES key and nonce internally. The envelope has no separate application nonce. [HPKE specification](https://www.rfc-editor.org/rfc/rfc9180.html)

For a proposed AA profile, the FIU provisions the recipient key and supplies its authenticated public descriptor with the FI request. The FIP validates the request against the consent artefact and seals the requested FI. The AA coordinates notification and fetch and forwards the envelope intact. The FIU checks the envelope against the authorized FI session before releasing the decrypted FI. The diagram shows the exchange conceptually. The ReBIT field mapping and production conformance work are described below.

```mermaid
sequenceDiagram
    participant R as Financial Information User
    participant A as Account Aggregator
    participant S as Financial Information Provider
    R->>A: Request FI under consent with recipient descriptor
    A->>S: Forward authorized FI request
    S->>S: Validate consent and seal FI for FIU
    S-->>A: Notify FI ready
    A-->>R: Notify FI ready
    R->>A: Fetch FI for the session
    A->>S: Fetch FI from provider
    S-->>A: Return v2 FI envelope
    A-->>R: Forward complete FI envelope
    R->>R: Verify FI session and decrypt
```

### Recipient key descriptor

The descriptor carries `suite`, `kid`, `keyFormat`, `audience`, `publicKey`, and `expiresAt` in the Java service. Its `publicKey` is the suite's raw HPKE public key encoding, represented as canonical unpadded base64url. `expiresAt` is a UTC timestamp in the Java service. The recipient retains the private key.

Verify the descriptor's origin and bind the intended recipient, audience, suite, and validity period to trusted application state before using the public key. Compute the fingerprint with the digest assigned to the suite.

```text
kid = base64url_no_pad(digest(ASCII(suite) || 0x0A || rawPublicKey))
```

A matching `kid` confirms the suite and public key bytes. Recipient identity and authorization come from the authenticated descriptor and local policy.

### Suite registry

The envelope version identifies the framing and associated-data rules. The complete suite ID identifies the cryptographic profile. All current suites use AES-256-GCM (HPKE AEAD `0x0002`).

| Suite ID | HPKE KEM | HPKE KDF | Key format | Public key / `enc` bytes | `kid` digest | Use |
| --- | --- | --- | --- | ---: | --- | --- |
| `rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2` | ML-KEM-1024 (`0x0042`) | HKDF-SHA512 (`0x0003`) | `mlkem1024-raw` | 1,568 / 1,568 | SHA-512 | Default |
| `rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1` | X-Wing, ML-KEM-768 + X25519 (`0x647a`) | HKDF-SHA256 (`0x0001`) | `xwing-raw` | 1,216 / 1,120 | SHA-256 | Partner compatibility |
| `rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1` | DHKEM(X25519, HKDF-SHA256) (`0x0020`) | HKDF-SHA256 (`0x0001`) | `x25519-raw` | 32 / 32 | SHA-256 | Decrypt only, classical v2 |

The default profile uses standalone ML-KEM-1024. The hybrid X-Wing profile combines ML-KEM-768 with X25519. Both are pilot integrations of post-quantum KEMs into HPKE. Standalone X25519 HPKE can open matching classical v2 envelopes only. [ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final) · [Post-quantum HPKE draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)

### Envelope and associated data

The envelope has three members.

| Member | Wire representation |
| --- | --- |
| `header` | Object with numeric `version` equal to `2`, strings `suite` and `kid`, a `context` object, and a string `messageId` |
| `enc` | Canonical unpadded base64url of the HPKE KEM encapsulation |
| `ciphertext` | Canonical unpadded base64url of the HPKE output, including the final 16-byte GCM tag |

The `context` object contains `transaction`, `audience`, and `purpose`. Each of those strings and `messageId` must match `[A-Za-z0-9._-]{1,128}`. Rahasya generates a random UUID for `messageId`. The recipient compares all three context values with the expected values supplied by its application. The header is visible to a relay, so use opaque identifiers and keep sensitive metadata in the encrypted payload.

HPKE `info` is the ASCII string `Rahasya/crypto/v2`. The associated data (AAD) is the ASCII encoding of the following field values in order, separated by a single LF byte (`0x0A`), with no trailing LF. JSON member order and JSON serialization do not enter the AAD.

```text
2
header.suite
header.kid
header.context.transaction
header.context.audience
header.context.purpose
header.messageId
```

Using the selected suite and one fresh HPKE context per operation, the two sides perform the following steps. Each context uses sequence number zero for its single message.

```text
Sender
  (enc, ctxS) = SetupBaseS(recipientPublicKey, info)
  ciphertext = ctxS.Seal(aad, plaintext)

Recipient
  ctxR = SetupBaseR(enc, recipientPrivateKey, info)
  plaintext = ctxR.Open(aad, ciphertext)
```

Before opening an envelope, require version 2, a permitted suite for the expected audience, the matching locally held recipient private key, and valid encodings and lengths. Match the header context against trusted application state. Release plaintext only after authentication succeeds. The Java service limits plaintext to 1 MiB and encodes REST `plaintext` values as canonical unpadded base64url.

### Authentication and replay

HPKE Base mode provides payload confidentiality and authenticates the associated data with the ciphertext. Any party that knows the recipient public key can create a new valid envelope. The application authenticates the sender and authorizes the transfer. Where the application needs signatures, define which data the signature covers and how verification keys are trusted. Rahasya's ML-DSA-87 JWS and detached signature APIs are separate from encryption. [V2 signing guide](docs/signing-v2.md)

The recipient application enforces replay handling before an authenticated message has side effects. Use the authenticated transfer context and `messageId` as inputs to that check. A duplicate delivery can pass HPKE authentication. Compromise of a recipient private key can expose recorded envelopes sealed to that key. [HPKE security considerations](https://www.rfc-editor.org/rfc/rfc9180.html#section-9)

## AA interoperability requirements

The RBI's NBFC–Account Aggregator Directions, 2025 set requirements for consent-based sharing and data security and direct participants to the ReBIT technical specifications. The RBI also announced interoperability among NBFC-AAs in October 2026. The baselines reviewed here are ReBIT's direct [AA API 2.1.0](https://specifications.rebit.org.in/api_specifications/account_aggregator/AA_2_1_0.yaml), [FIP API 2.2.0](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIP_2_2_0.yaml), and [FIU Callback API 2.0.0](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIU_2_0_0.yaml), plus the November 2026 interop release 1.1.0 for [AA](https://specifications.rebit.org.in/api_specifications/account_aggregator/AA_Interop_1_1_0.yaml), [FIP](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIP_Interop_1_1_0.yaml), and [FIU Callback](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIU_Interop_1_1_0.yaml). Rahasya's envelope version is independent of these API releases and their wire `ver` fields. [RBI Directions](https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=12936) · [RBI interoperability announcement](https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=63743) · [ReBIT API catalogue](https://api.rebit.org.in/)

### Published flows and security layers

| Scope | ReBIT contract | Rahasya v2 status |
| --- | --- | --- |
| Consent and FI lifecycle | The FIP validates consent, checks the AA's credentials, digitally signs the FI, and keeps an audit trail of sharing requests and actions. The AA verifies the FIU's identity before transfer. Use `POST /FI/request`, `POST /FI/Notification`, and `POST /FI/fetch` for the direct FI flow and the corresponding `/iop` operations on interop legs. | The integration owns consent, mutual authentication, FI signatures, audit records, session state, notifications, and retries. |
| Direct FI payload | The AA and FIP schemas describe ECDH `KeyMaterial`, including `curve` (`Curve25519` or `X25519`), `DHPublicKey`, and `Nonce`. The FI response carries `encryptedFI` as a string and includes the provider's key material. | A v2 public descriptor and HPKE `enc` have different semantics and encodings. A versioned FI profile must define their transport and the envelope representation. Keep the published profile on standard AA routes. |
| Interop routing | Follow the operation's `Target` and `Initiator` rules. FIU-side exchanges can pass through a Connected-AA to the Customer-AA. FIP-side exchanges can pass from an Origin-AA through an Inter-AA to the FIP. Keep the required transaction, correlation, timestamp, and routing information for each leg. | Connected-AA and Inter-AA relay their opaque protected payloads. The FIP and FIU remain the endpoints for FI encryption. |
| Interop business payload | The interop `encryptedPayload` is a Compact JWE carrying an originating party's signed JWS. The originator encrypts to the target entity's public encryption key from the Central Registry. The schemas illustrate `RSA-OAEP-256` with `A256GCM`. Forward the Compact JWE unchanged at gateway hops and apply the API's detached `x-jws-signature` rules to the outer exchange. | Rahasya's HPKE JSON is a different wire format. Its JWS and detached signature APIs alone do not implement the interop sign-then-encrypt and registry-key profile. Preserve the published JWE layer and signature rules. |

The interop JWE protects a business message to its designated target for that leg. FI payload encryption protects the financial information from FIP to FIU across the complete transfer. Adopting HPKE for the FI payload does not change the interop JWE profile. A change to the interop JWE or signature algorithms would need its own ReBIT profile and migration. [ReBIT AA interop specification](https://api.rebit.org.in/spec/iopaa)

### Requirements for a v2 FI profile

1. Define the versioned AA wire mapping with ReBIT before enabling HPKE on production AA interfaces. Specify the FIU descriptor in the FI request, the full HPKE envelope per encrypted FI item in the fetch response, and the encoding, size limits, and error behavior for both. Keep HPKE values out of fields defined for legacy ECDH or Compact JWE.
2. Authenticate the FIU's descriptor and supported suites as part of the authorized request. Bind the selected profile and key to the FIU and the consented FI session. Define how the FIP and FIU derive the same `transaction`, `audience`, and `purpose` from trusted state. Bind each envelope to its intended FIP and account or FI item through the profile's authenticated context or signed metadata. Preserve that binding across hops even when the transport transaction identifier changes.
3. Preserve the consent and revocation checks, transaction and session correlation, notifications, and registry trust and key rotation for the interop layer. Specify how the FIU verifies the FIP's signature on the FI and retain the applicable API and interop signature rules. Keep the FIU private key at the FIU and FI plaintext out of relay AAs. Account for the delivery and retry window when setting the FIU key lifetime.
4. Test direct FIU–AA–FIP and routed interop paths with independent implementations. Exercise consent revocation, expired keys, multiple accounts or FIPs, wrong session or audience, changed routing or payload, retries, replay, unsupported suites, and mixed-version participants. Verify that the published ReBIT profile still passes its conformance tests and that each new-profile peer makes an authenticated, explicit choice of profile. A failed open must end that attempt.

Rahasya's library tests establish compatibility for its own envelope. Production AA adoption needs a ReBIT-defined wire profile for HPKE and end-to-end conformance evidence for participating AAs, FIPs, and FIUs. Use the ecosystem's applicable certification tests as part of that validation. [Rahasya interoperability tests](tests/README.md) · [Sahamati certification framework](https://sahamati.org.in/certified-entities-in-the-account-aggregator-ecosystem/)

## Suite transitions and service integration

Keep suite selection in policy so the application can use the same v2 API as partners upgrade at different speeds. Java maintains ordered encryption suites and allowed decryption suites per audience, with defaults for unlisted audiences. The defaults permit ML-KEM-1024 in both directions. When encrypting, the service picks the first allowed suite with an eligible key for the audience. Within that suite it prefers the latest expiry, then the lexicographically smallest `kid`. Optional request fields `suite` and `kid` constrain that selection. An unavailable match fails the request. A failed open never triggers a retry with another suite or with v1.

To introduce a profile, assign a new suite ID, agree on the wire encodings, and test interoperability before enabling it for an audience. Keep the older suite allowed for the partners or outstanding envelopes that still need it. Remove it from encryption policy first when retiring it, then retire decryption after its outstanding envelopes have been processed. Java logs warnings when configured pilot or compatibility profiles are enabled and on first use of a suite in a non-preferred encryption or decrypt-only role.

| Java REST endpoint | Request or result |
| --- | --- |
| `GET /crypto/v2/capabilities` | Query enabled suite profiles and limits |
| `POST /crypto/v2/keys` | Generate a local key with `suite` and `audience`, or register an authenticated peer key by also supplying `publicKey` and `expiresAt` |
| `GET /crypto/v2/keys/{kid}` | Read the public descriptor for an unexpired key |
| `POST /crypto/v2/encrypt` | Send `context` and `plaintext`, optionally `suite` and `kid`. Forward the returned envelope intact. |
| `POST /crypto/v2/decrypt` | Send `envelope` and `expectedContext` to the instance that holds the recipient key. A successful response contains `plaintext`. |

The Java service stores recipient keys in memory. Generated keys expire after one hour and restart discards them. The service uses an opt-in switch and a bearer token for access to the instance. Embedded callers follow the key lifecycle and access model of their library and deployment. [Service configuration](README.md#post-quantum-encryption-v2-pilot) · [Migration and smoke test](docs/v2-migration.md) · [Cross-language interoperability tests](tests/README.md)
