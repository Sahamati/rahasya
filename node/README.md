# Rahasya for Node.js

Rahasya is an in-process Node.js library for the same v2 encrypted envelope format as the Rahasya Java service and C library. It uses built-in `node:crypto` with zero npm dependencies. Use Node.js 26 or newer. [Node.js crypto documentation](https://nodejs.org/api/crypto.html)

## Download and install

Open a version on [GitHub Releases](https://github.com/Sahamati/rahasya/releases), expand **Assets**, and download `rahasya-<package-version>.tgz`. For unreleased builds, download `rahasya-node` from **Artifacts** on a successful [GitHub Actions run](https://github.com/Sahamati/rahasya/actions).

Install the tarball in the consuming application.

```sh
npm install /path/to/rahasya-0.1.0.tgz
```

## Build on amd64 or ARM64

Use Node.js 26 or newer for the target machine's architecture. The same package works on amd64 and ARM64 because it uses the installed Node.js runtime's built-in crypto. Run the following from the repository root.

```sh
cd node
npm test
npm pack
```

Install the resulting tarball with the same command shown above. GitHub Releases is the download location for the npm tarball.

## Seal and open a v2 envelope

```javascript
import { v2 } from 'rahasya';
// CommonJS supports const { v2 } = require('rahasya');

const context = {
  transaction: 'txn-123',
  audience: 'recipient-a',
  purpose: 'response',
};

const recipient = v2.generateRecipient(context.audience);
const envelope = v2.seal(recipient.descriptor, context, Buffer.from('Hello'));
const plaintext = recipient.open(envelope, context);

console.log(plaintext.toString('utf8'));
```

- `generateRecipient(audience, suite?)` defaults to `v2.ML_KEM_1024` with HKDF-SHA512 and AES-256-GCM and returns an in-memory recipient handle. Share its public `descriptor` over an authenticated channel and keep the handle with the recipient. It holds the private key for the life of the handle. The package provides no private-key import or persistence.
- `seal(descriptor, context, plaintext)` takes a `Buffer` or `Uint8Array` of up to 1 MiB. It uses the authenticated descriptor's suite with a fresh encapsulation and returns a JSON-ready envelope containing `header`, `enc`, and `ciphertext`. Use `v2.XWING` explicitly when provisioning recipients for hybrid compatibility.
- `recipient.open(envelope, expectedContext)` returns a `Buffer` after authenticating the ciphertext and matching the expected context. Obtain those context values from trusted local state.
- Use `v2.X25519_DECRYPT_ONLY` as the optional suite for a classical v2 recipient. It can open a classical HPKE envelope for the matching key. For v1 ciphertext, use the original v1 protocol.

Treat `kid` as an opaque identifier. ML-KEM-1024 uses an 86-character SHA-512 identifier. The compatibility suites retain their 43-character SHA-256 identifiers.

Use the Java service's authenticated public descriptor directly with `seal`. To register a Node recipient in Java for encryption, send the descriptor's `suite`, `audience`, and `publicKey` to `POST /crypto/v2/keys` with an `expiresAt` within the service's allowed window, then verify the returned `kid`. The application is responsible for descriptor expiry, sender authentication, and replay protection. The ML-KEM-1024 and X-Wing suites use Rahasya pilot profiles. [Rahasya v2 API](../README.md#post-quantum-encryption-v2-pilot)

## Legacy v1 interoperability

The `v1` export supplies `x25519SharedSecret(privateKeyHex, publicKeyHex)` and `deriveV1SessionKey(sharedSecret, localNonce, remoteNonce)`. Pass lowercase 64-character hex keys and canonical padded base64 nonce strings encoding 32 bytes each. Both functions return a `Buffer`. Run `node x25519.js` from the checkout to see the public compatibility vectors.

## Verify and prepare a release

```sh
npm test
npm pack --dry-run
```

Run the repository's `tests/run.sh` for Java and C interoperability. The package is distributed under Apache-2.0. The legacy X25519 source includes its original MIT notice.

The `signing` export and the `rahasya-signing-key` command support ML-DSA-87 with wrapped files. See the [signing guide](../docs/signing-v2.md).

## Debug

From `node/`, run one test file under the Node inspector. Attach your debugger to port 9229 on loopback and resume execution to step through `v2.js` or the calling test.

```sh
node --inspect-brk=127.0.0.1:9229 --test --test-isolation=none test/package.test.mjs
```

Use `test/signing.test.mjs` for signing. To check the runtime and bundled OpenSSL version used by your process, run `node -p 'process.versions'`. Use disposable key material while debugging.
