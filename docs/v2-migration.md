# Migrate to Rahasya v2

Roll out v2 **recipient by recipient**. Enable it on both sides, exchange authenticated public key descriptors, and verify one end-to-end transaction before switching new traffic. Keep existing v1 ciphertext readable through its original v1 flow until the agreed retention window ends.

## 1. Inventory the v1 flow

For each partner, record the v1 endpoint family, who sends and receives, how messages are versioned, and how long existing ciphertext must stay readable. Retain the original v1 decryption inputs for that period. If you exchange messages in both directions, repeat v2 key provisioning for each recipient.

| Existing v1 operation | v2 replacement |
| --- | --- |
| `GET /generateKey` | The recipient calls `POST /crypto/v2/keys` to generate a new v2 key and shares only the public descriptor. |
| `POST /getSharedKey` | Remove this application step for v2. Rahasya derives the encryption key and nonce internally. |
| `POST /encrypt` | Send the context, selected recipient key ID, and base64url-encoded plaintext to `POST /crypto/v2/encrypt`. Forward the complete returned envelope. |
| `POST /decrypt` | For v2, submit the envelope and expected context to `POST /crypto/v2/decrypt`. For v1, use the original `/ecc/v1/decrypt` or `/x25519/v1/decrypt` route with the original inputs. |

## 2. Enable the v2 pilot

Set `RAHASYA_CRYPTO_V2_ENABLED=true` on the sender and recipient service instances. Give each instance a high-entropy URL-safe `RAHASYA_CRYPTO_V2_TOKEN` of at least 32 characters. Use a trusted channel, keep each instance's bearer token inside its own trust boundary, and exchange only the public descriptor with partners.

Use `rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2` for the default rollout. Check `GET /crypto/v2/capabilities` on both instances and confirm the actual recipient audience's policy allows the suite. The capabilities response describes the instance's enabled suites. A per-audience policy replaces the default lists. If the partner already uses v2 X-Wing, enable that suite explicitly for that audience. Standalone X25519 is decrypt-only and opens **classical v2 HPKE** envelopes. Legacy v1 ciphertext still needs its v1 flow. [Suite policy and compatibility](../README.md#partner-migration)

**Plan around key lifetime.** Java v2 encryption keys are held in memory and expire after one hour. Complete decryption before the recipient key expires, route decryption to the instance that provisioned the key, and drain pending envelopes before restarting or changing that instance's policy. Provision and distribute a replacement descriptor before switching traffic to a new key. If your integration must decrypt after expiry or restart, it needs durable recipient key custody before cutover. The signing keys described below have a separate lifecycle. [Pilot API details](../README.md#post-quantum-encryption-v2-pilot)

## 3. Run a two-instance smoke test

Use Bash, `curl`, and `jq`. Set and export `SENDER_URL` and `RECIPIENT_URL` to the respective service base URLs, without a trailing slash. Set `SENDER_TOKEN` and `RECIPIENT_TOKEN` to their v2 bearer credentials. Use a fresh test recipient. The test transfers only the public descriptor between sides.

```bash
set -euo pipefail
: "${SENDER_URL:?}" "${RECIPIENT_URL:?}" "${SENDER_TOKEN:?}" "${RECIPIENT_TOKEN:?}"
suite=rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2
audience=partner-b
context=$(jq -cn --arg audience "$audience" \
  '{transaction:"migration-smoke-1", audience:$audience, purpose:"response"}')

# Create the recipient key and capture its public descriptor.
descriptor=$(
  jq -cn --arg suite "$suite" --arg audience "$audience" '{suite:$suite,audience:$audience}' |
    curl -fsS -H "Authorization: Bearer $RECIPIENT_TOKEN" -H 'Content-Type: application/json' \
      --data-binary @- "$RECIPIENT_URL/crypto/v2/keys"
)
kid=$(jq -er '.kid' <<< "$descriptor")

# Register the authenticated descriptor with the sender.
imported=$(
  jq -c '{suite,audience,publicKey,expiresAt}' <<< "$descriptor" |
    curl -fsS -H "Authorization: Bearer $SENDER_TOKEN" -H 'Content-Type: application/json' \
      --data-binary @- "$SENDER_URL/crypto/v2/keys"
)
test "$(jq -er '.kid' <<< "$imported")" = "$kid"

# Seal the UTF-8 bytes for "Hello" and retain the entire envelope.
envelope=$(
  jq -cn --arg suite "$suite" --arg kid "$kid" --argjson context "$context" \
    '{suite:$suite,kid:$kid,context:$context,plaintext:"SGVsbG8"}' |
    curl -fsS -H "Authorization: Bearer $SENDER_TOKEN" -H 'Content-Type: application/json' \
      --data-binary @- "$SENDER_URL/crypto/v2/encrypt"
)

# In a real integration, load this expected context from recipient application state.
opened=$(
  jq -cn --argjson envelope "$envelope" --argjson expectedContext "$context" \
    '{envelope:$envelope,expectedContext:$expectedContext}' |
    curl -fsS -H "Authorization: Bearer $RECIPIENT_TOKEN" -H 'Content-Type: application/json' \
      --data-binary @- "$RECIPIENT_URL/crypto/v2/decrypt"
)
test "$(jq -er '.plaintext' <<< "$opened")" = SGVsbG8
```

The v2 HTTP API uses **unpadded base64url** for binary fields. Carry `header`, `enc`, and `ciphertext` together. Build the recipient's `expectedContext` from its own transaction records. Bind the transfer to the authenticated sender and apply replay checks in the receiving application where duplicate messages would have side effects. [HPKE security considerations](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7)

## 4. Switch traffic and retain a rollback path

1. Deploy receivers first. Prove that each recipient can open v2 envelopes while existing v1 transactions still complete.
2. Enable v2 for **new** transactions for one partner at a time. Record the chosen protocol version in trusted transaction state. For the default suite, allow 86 characters for the `kid`, and size transport limits for the complete envelope. The decoded plaintext limit is 1 MiB.
3. Verify that changed ciphertext or context fails decryption and that expired keys are rejected. A sender HTTP 409 means no eligible key matched the audience, suite, and optional `kid`. Check the registered descriptor, expiry, and policy. A failed v2 decrypt stays a v2 error. Treat unexpected failures as a stop condition for that partner's rollout.
4. If you need to roll back a partner, explicitly select the previous protocol for **new** transactions. Drain in-flight v2 transactions using the original recipient instance and key before turning off v2. Retire the legacy path only after partners have switched, rollback is no longer needed, and ciphertext retention obligations are met.

## Embedded libraries and signing

| Integration | Switch to v2 |
| --- | --- |
| Node.js | Use `v2.generateRecipient`, `v2.seal`, and `recipient.open`. [Node.js guide](../node/README.md) |
| C/C++ | Build the C 0.3 library with `RAHASYA_BUILD_V2=ON`. Use the v2 recipient, seal, and open APIs. Rebuild native consumers against the 0.3 headers. [Native v2 guide](../c/README-v2.md) |
| Rust | Link the matching-architecture Rahasya C shared library and use `v2::Recipient` and `v2::seal`. [Rust guide](../rust/README.md) |

ML-DSA-87 signing is a separate rollout. Provision separate wrapped signing keys for JWS and detached use, enable the signing API with its own credential, and distribute the trusted public JWKs to verifiers. Retain previous public JWKs for verifying signatures issued before key rotation. Keep the existing signature verification path until peers can verify the new signature format. [Signing setup and endpoints](signing-v2.md)

Before switching a real partner, run the [interoperability suite](../tests/README.md) for your sender and recipient implementations and repeat the smoke test through your application's actual transport and routing.
