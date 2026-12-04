# Rahasya Node.js X25519 example

The example verifies X25519 key agreement and HKDF-SHA256 session-key derivation for compatibility with Rahasya's v1 X25519 API. It uses built-in `node:crypto` and `node:assert/strict` with zero npm dependencies.

## Run the example

Use Node.js 26 LTS. The version in `.nvmrc` is the patch release used for this update. Node.js 26 introduced the native raw key formats used by the example. [Node.js crypto documentation](https://nodejs.org/api/crypto.html)

```sh
cd Node-X25519
nvm use
node x25519.js
```

If you use a different version manager, select the version from `.nvmrc` and run the same script. The script checks both outputs against fixed vectors and prints them only after the checks pass. They are public test values. Keep key material out of logs when integrating with real keys.

The hybrid `/crypto/v2` envelope is a separate protocol.
