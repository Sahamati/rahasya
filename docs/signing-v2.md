# Rahasya v2 signing with wrapped files

Rahasya signs compact JWS and raw detached payloads with ML-DSA-87. Use one key per purpose. Provision keys with the Node.js 26 CLI or the Java JAR and Docker image. Run provisioning in a trusted environment and copy the resulting wrapped file into the signing environment. C can open these files without either runtime.

## Provision and mount keys

From the repository root, generate two unlock secrets and two keys. The CLI writes a new wrapped file with owner-only permissions and prints only the public JWK.

```sh
umask 077
openssl rand 32 > jws.secret
openssl rand 32 > detached.secret
node node/signing-key.js jws jws.secret jws.jwe > jws.jwk.json
node node/signing-key.js detached detached.secret detached.jwe > detached.jwk.json
```

With the built Java JAR, use `java -jar build/libs/forwardsecrecy.jar signing-key jws jws.secret jws.jwe`. With the Docker image, pass `signing-key jws /run/secrets/jws_unlock /out/jws.jwe` as the container command, with the input secret mounted read-only and a writable output directory mounted at `/out`. Use `detached` to provision the other key. The provisioner prints the public JWK on standard output.

Keep the unlock secrets separate from the wrapped files. Their exact bytes are used, including any trailing newline. The provisioner accepts a 32–1,024-byte secret. Use generated random bytes for unattended deployments.

The shared file format is compact JWE with `PBES2-HS512+A256KW` and `A256GCM`, a random 16-byte salt, and 600,000 PBKDF2 iterations. The plaintext is the 54-byte DER PKCS #8 seed form of an ML-DSA-87 private key. The protected header specifies the signing purpose in `typ`. The loaders accept the canonical profile written by the provisioner. They verify an independently configured `kid` after opening the file. The `kid` is unpadded base64url of SHA-512 over the ASCII algorithm name, one LF, and the raw public key. Public keys use the `AKP` JWK representation. [JWA](https://www.rfc-editor.org/rfc/rfc7518.html) · [ML-DSA private-key encoding](https://www.rfc-editor.org/rfc/rfc9881.html) · [ML-DSA for JOSE](https://www.rfc-editor.org/rfc/rfc9964.html)

## Java service and Docker

Mount the wrapped files read-only under `/keys`. Provide the two unlock files as Docker secrets under `/run/secrets`. Configure a high-entropy bearer credential dedicated to the signing service. For example, mount the following YAML at `/etc/rahasya/signing.yml` and set `SPRING_CONFIG_ADDITIONAL_LOCATION=file:/etc/rahasya/signing.yml`. The `token` can come from a separate Spring config tree mounted at `/run/secrets` using the filename `rahasya.signing.v2.token`.

```yaml
spring:
  config:
    import: "configtree:/run/secrets/"
rahasya:
  signing:
    v2:
      enabled: true
      jws:
        key-file: /keys/jws.jwe
        secret-file: /run/secrets/jws_unlock
        kid: "<kid from jws.jwk.json>"
      detached:
        key-file: /keys/detached.jwe
        secret-file: /run/secrets/detached_unlock
        kid: "<kid from detached.jwk.json>"
```

Both keys are opened at startup. A missing secret, wrong key ID or purpose, or invalid wrapped file stops startup. Signing has its own feature switch and credential. Use a separate service instance for each trust boundary because an instance credential grants access to both configured signing purposes.

All requests below use that bearer credential. Payloads and raw signatures are unpadded base64url. The maximum decoded payload is 1 MiB.

| Route | Request | Response |
| --- | --- | --- |
| `POST /crypto/v2/jws/sign` | `{"payload":"..."}` | `{"jws":"..."}` |
| `POST /crypto/v2/jws/verify` | `{"jws":"..."}` | `{"valid":true}` or `{"valid":false}` |
| `POST /crypto/v2/detached/sign` | `{"payload":"..."}` | `{"alg":"ML-DSA-87","kid":"...","signature":"..."}` |
| `POST /crypto/v2/detached/verify` | `{"payload":"...","signature":{"alg":"ML-DSA-87","kid":"...","signature":"..."}}` | `{"valid":true}` or `{"valid":false}` |
| `GET /crypto/v2/signing/jwks` | No body | Both active public keys as a JWK Set |

Compact JWS uses the protected JSON header `{"alg":"ML-DSA-87","kid":"..."}` in that order, with no whitespace, the base64url-encoded payload, and the raw ML-DSA signature encoded as base64url. Rahasya verification accepts this protected-header profile and verifies the original encoded signing input. Raw detached signatures cover the original payload bytes directly. The Java service verifies against its active keys. Keep earlier public JWKs in the relying application if older signatures must remain verifiable after a restart or key rotation.

## C and Node libraries

Build C with `RAHASYA_BUILD_V2=ON` and the patched BoringSSL from the [native v2 guide](../C-X25519/README-v2.md). Include `<RahasyaSigning.h>` and call `rahasya_signing_open_file` once at application startup with the two file paths, purpose and expected `kid`. Use `rahasya_sign_jws` or `rahasya_sign_detached` with the matching handle. Verification uses a trusted raw public key from the JWK's `pub` field. Release the handle with `rahasya_signing_close`.

In Node, call `signing.openKeyFile(keyPath, secretPath, purpose, kid)` once. The returned handle exposes its public `jwk` and either `signJws(payload)` or `signDetached(payload)`. Use `signing.verifyJws(jwk, token)` or `signing.verifyDetached(jwk, payload, result)` with a trusted JWK for the correct purpose.

The signing key remains usable in process memory until shutdown or handle release. Temporary buffers are cleared where the runtime permits. Disable production heap and core dumps and restrict debugger access. A process or host compromise can still expose the key. The wrapped-file signer is software-backed. Deployments requiring non-exportable hardware-backed keys need a separate provider integration. [Docker Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/)
