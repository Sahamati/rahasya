# Request for spec changes

**For ReBIT review**

**Subject** — A versioned HPKE profile for Financial Information (FI) exchanged through Account Aggregators

**Status** — Proposed on 6 December 2026

## Decision requested

Define an optional, versioned FI encryption profile that allows a Financial Information User (FIU) to request HPKE-protected FI from a Financial Information Provider (FIP) through an Account Aggregator (AA). Four operations need payload changes or clarifications. The direct AA and FIP APIs need new request and response variants. The corresponding interop APIs need explicit schemas for the FI messages inside their existing signed-and-encrypted envelopes. The current ECDH profile remains valid for participants that use it.

The initial candidate is Rahasya v2 HPKE Base mode with ML-KEM-1024, HKDF-SHA512, and AES-256-GCM. The candidate is a pilot. ReBIT should assign the profile identifier and publish the exact algorithms, encodings, and test vectors before ecosystem rollout. Profile negotiation, session binding, relay behavior, and conformance are part of this request. [Rahasya encryption protocol](protocol.md)

## Endpoint implementation and nonce handling

The FIP and FIU each use Rahasya internally as a cryptographic library. The AA-facing contract defines the bytes and fields that cross the wire and can be implemented by any conforming library. It does not expose Rahasya library calls as AA endpoints.

| Participant | Internal operation | Data sent through the AA |
| --- | --- | --- |
| FIU | Generate or select the HPKE recipient key and retain its private key. | Send the authenticated public descriptor with the FI request. |
| FIP | Seal each FI item with a fresh randomized KEM encapsulation. HPKE derives the AES-GCM key and nonce internally for that item. | Return the complete HPKE envelope, including the public KEM output `enc`. |
| AA | Relay the FI descriptor and envelope intact. | Preserve the FI envelope and apply the existing AA and interop routing rules. |
| FIU | Decapsulate `enc` with its private key. HPKE derives the same AES-GCM key and nonce, then verifies and decrypts the FI item. | No additional FI encryption material is needed from either endpoint. |

The legacy ECDH profile continues to carry the FIU and FIP `KeyMaterial.Nonce` values. The HPKE profile carries `enc` and has no separate FI nonce or IV field. `enc` is a KEM encapsulation, and `messageId` is an authenticated identifier that can support application replay checks. Neither is the AES-GCM nonce. The outer interop Compact JWE continues to carry its own IV within the JWE string. [HPKE key schedule and encryption, RFC 9180 §§ 5.1–5.2](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1)

## Operations that need changes

| Priority | Operation and API owners | Published contract | Requested change |
| --- | --- | --- | --- |
| Required | **`POST /FI/request`** — AA, FIP | `FIRequest.KeyMaterial` is required and describes ECDH public-key material, curve, and nonce. | Define a versioned request variant with an explicit FI encryption profile and the FIU's authenticated HPKE recipient descriptor. Specify how the AA forwards the FIU's authenticated selection to each FIP, how the FIP validates it against the consented request, and how both sides record the accepted profile against the FI session. |
| Required | **`POST /FI/fetch`** — AA, FIP | `FIFetchResponse` describes an `encryptedFI` string for each item and requires legacy `KeyMaterial` per FIP group. | Define a versioned **response** variant with one complete HPKE envelope per FI item. Remove the legacy `KeyMaterial` requirement for this variant. Preserve the existing association with `fipID` and `linkRefNumber`. Fetch requests continue to address the existing session. |
| Required for routed use | **`POST /iop/FI/request`** — AA, FIP | AA uses `IOPRequest`. FIP uses `IOPFIRequest` with an `IopFIPayload` Compact JWE string. | Specify the versioned FI request and profile acknowledgement as the **inner business messages**. Carry the authenticated FIU descriptor through the permitted AA legs and preserve the profile selection through the signed request and response. Also clarify that `encryptedPayload` is required on the FIP's `IOPFIRequest` for this flow. It is declared as a property and omitted from the schema's required list. |
| Required for routed use | **`POST /iop/FI/fetch`** — AA, FIP | AA uses `IOPResponse`. FIP uses `IOPFiFetchResponse` referencing `IopFiFetchResponsePayload`. Both carry an outer Compact JWE. | Specify the versioned **inner** FI fetch response with complete HPKE envelopes. Define how AAs preserve the FIP's authenticated FI data and forward the envelope for each item without opening or resealing it. Keep the existing interop request and response framing, `Target` and `Initiator` rules, and API signatures. |

The direct `GET /FI/fetch/{sessionId}` operations are deprecated in both reviewed specs. Use the POST operation for the new profile. The direct and interop `POST /FI/Notification` callbacks, including the FIU Callback APIs, can retain their existing schemas because they signal FI readiness by session. Consent, account discovery, account linking, and heartbeat APIs need no schema change for the FI encryption profile. Their existing authorization and verification rules continue to apply.

## Current and proposed payloads

These YAML examples compare the JSON bodies. `current` and `proposed` are comparison labels, and YAML anchors repeat unchanged example values. Optional fields are omitted unless relevant to the change. Values in angle brackets stand in for real values. Field names and the profile identifier in the proposal are illustrative. ReBIT would assign the wire `ver` for the new direct API revision.

### `POST /FI/request` — initiate FI access

The HPKE variant replaces request `KeyMaterial` with an authenticated FIU descriptor. The response acknowledges the selected profile and key for the session. This example shows a single FIP acceptance. For multiple providers, the AA must retain the authenticated result for each FIP participating in the session.

```yaml
current:
  request:
    ver: "2.0.0"
    timestamp: &requestTime "2026-12-06T10:00:00Z"
    txnid: &requestTxn "<fi-request-transaction-id>"
    Consent: &consent
      id: "<consent-id>"
      digitalSignature: "<consent-signature>"
    FIDataRange: &range
      from: "2026-11-01T00:00:00Z"
      to: "2026-11-30T23:59:59Z"
    KeyMaterial:
      cryptoAlg: ECDH
      curve: Curve25519
      DHPublicKey:
        expiry: "2026-12-06T11:00:00Z"
        KeyValue: "<fiu-ecdhe-public-key>"
      Nonce: "<base64-fiu-nonce>"
  response:
    ver: "2.0.0"
    timestamp: &responseTime "2026-12-06T10:00:01Z"
    txnid: *requestTxn
    consentId: &consentId "<consent-id>"
    sessionId: &session "<fi-session-id>"

proposed:
  request:
    ver: "<new-direct-wire-version>"
    timestamp: *requestTime
    txnid: *requestTxn
    Consent: *consent
    FIDataRange: *range
    fiEncryption:
      profile: &profile "<rebit-hpke-fi-profile>"
      recipient:
        suite: "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2"
        kid: &kid "<recipient-key-id>"
        keyFormat: mlkem1024-raw
        publicKey: "<base64url-raw-fiu-public-key>"
        audience: "<opaque-fiu-audience>"
        expiresAt: "2026-12-06T11:00:00Z"
  response:
    ver: "<new-direct-wire-version>"
    timestamp: *responseTime
    txnid: *requestTxn
    consentId: *consentId
    sessionId: *session
    fiEncryption:
      profile: *profile
      kid: *kid
```

### `POST /FI/fetch` — retrieve FI for the session

The fetch request keeps its session and account selectors. In the HPKE response variant, `encryptedFIEnvelope` replaces each `encryptedFI` string and the FIP group omits legacy `KeyMaterial`. The sample context values stand in for the authenticated derivation rules ReBIT would define.

```yaml
current:
  request:
    ver: "2.0.0"
    timestamp: &fetchTime "2026-12-06T10:05:00Z"
    txnid: &fetchTxn "<fi-fetch-transaction-id>"
    sessionId: &session "<fi-session-id>"
    fipId: &fip "FIP-1"
    linkRefNumber: &accounts
      - id: "LINK-001"
  response:
    ver: "2.0.0"
    timestamp: &responseTime "2026-12-06T10:05:01Z"
    txnid: *fetchTxn
    FI:
      - fipID: *fip
        data:
          - linkRefNumber: &link "LINK-001"
            maskedAccNumber: &account "XXXX4020"
            encryptedFI: "<base64-ecdhe-profile-ciphertext>"
        KeyMaterial:
          cryptoAlg: ECDH
          curve: Curve25519
          DHPublicKey:
            expiry: "2026-12-06T11:00:00Z"
            KeyValue: "<fip-ecdhe-public-key>"
          Nonce: "<base64-fip-nonce>"

proposed:
  request:
    ver: "<new-direct-wire-version>"
    timestamp: *fetchTime
    txnid: *fetchTxn
    sessionId: *session
    fipId: *fip
    linkRefNumber: *accounts
  response:
    ver: "<new-direct-wire-version>"
    timestamp: *responseTime
    txnid: *fetchTxn
    FI:
      - fipID: *fip
        data:
          - linkRefNumber: *link
            maskedAccNumber: *account
            encryptedFIEnvelope:
              header:
                version: 2
                suite: "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2"
                kid: "<recipient-key-id>"
                context:
                  transaction: "<stable-fi-transfer-id>"
                  audience: "<opaque-fiu-audience>"
                  purpose: "<fi-purpose-code>"
                messageId: "<uuid>"
              enc: "<base64url-kem-encapsulation>"
              ciphertext: "<base64url-ciphertext-and-tag>"
```

### `POST /iop/FI/request` — initiate routed FI access

ReBIT defines the outer Compact JWE and routing fields. The current inner entries below summarize the FI business content using the direct API terminology. The published interop YAML describes the Compact JWE string without a structured schema for its decoded FI fields. In the proposal, the same HPKE request and acknowledgement shown for `/FI/request` are defined inside the signed business messages. The FIP request variant explicitly requires `encryptedPayload`. The examples show only the affected outer field. Each hop still supplies its required metadata and detached `x-jws-signature`.

```yaml
current:
  request:
    encryptedPayload: "<compact-jwe-containing-signed-fi-request>"
  response:
    encryptedPayload: "<compact-jwe-containing-signed-fi-response>"
  innerFIRequest:
    Consent: "<consent-fields>"
    FIDataRange: "<requested-range>"
    KeyMaterial: "<legacy-fiu-ecdhe-key-material>"
  innerFIResponse:
    consentId: "<consent-id>"
    sessionId: "<fi-session-id>"

proposed:
  request:
    encryptedPayload: "<compact-jwe-containing-signed-hpke-fi-request>"
  response:
    encryptedPayload: "<compact-jwe-containing-signed-hpke-fi-response>"
  innerFIRequest:
    Consent: "<same-consent-fields>"
    FIDataRange: "<same-requested-range>"
    fiEncryption:
      profile: "<rebit-hpke-fi-profile>"
      recipient:
        suite: "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2"
        kid: "<recipient-key-id>"
        keyFormat: mlkem1024-raw
        publicKey: "<base64url-raw-fiu-public-key>"
        audience: "<opaque-fiu-audience>"
        expiresAt: "2026-12-06T11:00:00Z"
  innerFIResponse:
    consentId: "<consent-id>"
    sessionId: "<fi-session-id>"
    fiEncryption:
      profile: "<rebit-hpke-fi-profile>"
      kid: "<recipient-key-id>"
```

### `POST /iop/FI/fetch` — retrieve routed FI

The outer request and response still carry Compact JWE. The inner fetch request keeps its session and account selectors. The proposed inner response uses the HPKE FI item shown for `/FI/fetch`. A gateway forwards the Compact JWE intact. An AA acting as a business-message endpoint can open its own JWE while preserving the FIP's inner FI envelope for the FIU.

```yaml
current:
  request:
    encryptedPayload: "<compact-jwe-containing-signed-fi-fetch-request>"
  response:
    encryptedPayload: "<compact-jwe-containing-signed-legacy-fi-fetch-response>"
  innerFIFetchRequest: &fetch
    sessionId: "<fi-session-id>"
    fipId: "FIP-1"
    linkRefNumber:
      - id: "LINK-001"
  innerFIFetchResponse:
    FI:
      - fipID: "FIP-1"
        data:
          - linkRefNumber: "LINK-001"
            maskedAccNumber: "XXXX4020"
            encryptedFI: "<base64-ecdhe-profile-ciphertext>"
        KeyMaterial: "<legacy-fip-ecdhe-key-material>"

proposed:
  request:
    encryptedPayload: "<compact-jwe-containing-signed-fi-fetch-request>"
  response:
    encryptedPayload: "<compact-jwe-containing-signed-hpke-fi-fetch-response>"
  innerFIFetchRequest: *fetch
  innerFIFetchResponse:
    FI:
      - fipID: "FIP-1"
        data:
          - linkRefNumber: "LINK-001"
            maskedAccNumber: "XXXX4020"
            encryptedFIEnvelope:
              header:
                version: 2
                suite: "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2"
                kid: "<recipient-key-id>"
                context:
                  transaction: "<stable-fi-transfer-id>"
                  audience: "<opaque-fiu-audience>"
                  purpose: "<fi-purpose-code>"
                messageId: "<uuid>"
              enc: "<base64url-kem-encapsulation>"
              ciphertext: "<base64url-ciphertext-and-tag>"
```

## Wire contract to standardize

1. **Profile selection and acknowledgement.** Add a profile discriminator to the approved FI schema revision. A candidate request shape is a `fiEncryption` object with `profile` and a `recipient` descriptor carrying `suite`, `kid`, `keyFormat`, `publicKey`, `audience`, and `expiresAt`. Treat these names as proposed. Keep the complete legacy `KeyMaterial` shape in the legacy variant. Authenticate the FIU's profile choice and descriptor end to end, even when the AA creates a different transport message for the FIP. Return the accepted profile and `kid` in the authenticated FI request acknowledgement and bind them to the assigned session. Agree on explicit errors for unsupported profiles, invalid or expired keys, and profile mismatch. A peer requesting HPKE must fail that attempt if HPKE is unavailable. A legacy exchange requires a separate, explicitly authorized selection.
2. **Per-item envelope.** Define a structured FI item field, for example `encryptedFIEnvelope`, holding the complete Rahasya envelope with `header`, `enc`, and `ciphertext`. Define its encodings, payload limits, and handling of any chunking needed for larger FI responses. Specify how the FIP signs the financial information and how the FIU verifies that signature and its association with the FIP and the relevant account or FI item. An AA must preserve the information needed to verify that binding through an aggregated fetch response.
3. **Consent and session binding.** Define an end-to-end binding for the FIU, consent artefact, FI request and data range, FIP, and account or FI item. State exactly how those values are covered by the profile's authenticated context or signed metadata. The FIU must derive its expected context from authenticated request and session state. Specify a stable identifier established before encryption, or an authenticated mapping across hops, so a rewritten hop-level `txnid` never changes the expected end-to-end context. Define how revocation, scheduled fetches, retries, expiration, and replay affect that state.
4. **Capabilities and key lookup.** Specify a trustworthy way to learn which FIUs, FIPs, and AA routes support the profile, such as an authenticated onboarding record or an agreed registry capability entry. The FIU's session recipient key travels in the authenticated FI request and stays distinct from the Central Registry encryption key used for the interop JWE. No new discovery endpoint is required if the existing onboarding or registry mechanisms can carry the capability.

## Separate change if interop messages also move to post-quantum protection

The FI payload profile protects FI from the FIP to the FIU. ReBIT interop also protects the business messages carried in `encryptedPayload` with a signed JWS inside Compact JWE. The downloaded interop schemas illustrate `RSA-OAEP-256` with `A256GCM`, use public encryption keys from the Central Registry, and require detached `x-jws-signature` on the relevant outer exchanges.

If ReBIT wants post-quantum protection for that layer too, define a separate migration for the shared JWE and signature profiles across **AA, FIP, and FIU Callback interop**. Specify allowed algorithm identifiers and serializations, registry key formats and trust, capability discovery, and rollout rules. Review the inner JWS, the detached outer signature, and the consent and FI signature profiles independently. These changes may also affect notification, consent, and other operations that use the shared security profiles. Under the FI-only request, those published profiles continue to apply.

## Acceptance criteria

- Publish updated OpenAPI and inner payload schemas, an API release-to-wire-`ver` mapping, migration rules, and independent test vectors for both direct and routed paths. The catalogue labels the reviewed interop release **1.1.0**, while the downloaded interop YAML files use `info.version: 1.0.0.1` and show `ver: 1.0.0` in examples. Clarify their relationship before using the wire version as a profile selector.
- Demonstrate direct and multi-AA FI transfers with independent AA, FIP, and FIU implementations, including an FI response with multiple FIPs or accounts. Show that relays keep the FI envelope intact and that legacy participants still complete exchanges under the legacy profile.
- Reject tampered descriptors and envelopes, unsupported suites, profile substitution, mismatched consent, session, recipient or FI item, expired keys, and invalid signatures. Verify retry and replay handling and test revocation and the agreed payload-size limits. Require authenticated profile selection before activating the new profile in production.

## Published references reviewed

- [ReBIT Account Aggregator API catalogue](https://api.rebit.org.in/)
- Direct specifications — [AA 2.1.0](https://specifications.rebit.org.in/api_specifications/account_aggregator/AA_2_1_0.yaml), [FIP 2.2.0](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIP_2_2_0.yaml), [FIU Callback 2.0.0](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIU_2_0_0.yaml)
- Interop release 1.1.0 — [AA](https://specifications.rebit.org.in/api_specifications/account_aggregator/AA_Interop_1_1_0.yaml), [FIP](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIP_Interop_1_1_0.yaml), [FIU Callback](https://specifications.rebit.org.in/api_specifications/account_aggregator/FIU_Interop_1_1_0.yaml)
- [RBI Non-Banking Financial Companies – Account Aggregator Directions, 2025](https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=12936)
