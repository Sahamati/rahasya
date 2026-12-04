/**
 MIT License

Copyright (c) 2022 Sasikumar Ganesan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
 * */

'use strict';

const assert = require('node:assert/strict');
const { createPrivateKey, createPublicKey, diffieHellman, hkdfSync } = require('node:crypto');

const KEY_BYTES = 32;
const NONCE_BYTES = 32;
const V1_SALT_BYTES = 20;

function decodeFixedSize(value, encoding, length) {
  const bytes = Buffer.from(value, encoding);
  if (bytes.length !== length || bytes.toString(encoding) !== value) {
    throw new TypeError(`Expected canonical ${encoding} encoding of ${length} bytes`);
  }
  return bytes;
}

function deriveV1SessionKey(sharedSecret, localNonce, remoteNonce) {
  const first = decodeFixedSize(localNonce, 'base64', NONCE_BYTES);
  const second = decodeFixedSize(remoteNonce, 'base64', NONCE_BYTES);
  const salt = Buffer.alloc(V1_SALT_BYTES);
  for (let i = 0; i < salt.length; i += 1) {
    salt[i] = first[i] ^ second[i];
  }
  return Buffer.from(hkdfSync('sha256', sharedSecret, salt, '', KEY_BYTES));
}

// RFC 7748 section 6.1 keys and the existing Rahasya v1 nonce fixture.
const privateKey = createPrivateKey({
  key: decodeFixedSize('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', 'hex', KEY_BYTES),
  format: 'raw-private',
  asymmetricKeyType: 'x25519',
});
const publicKey = createPublicKey({
  key: decodeFixedSize('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f', 'hex', KEY_BYTES),
  format: 'raw-public',
  asymmetricKeyType: 'x25519',
});

const sharedSecret = diffieHellman({ privateKey, publicKey });
const sessionKey = deriveV1SessionKey(
  sharedSecret,
  '2OZz6xYAnS6a83WcOZFLQH/0YVcl1vWE+zespfGAWFo=',
  'WY9hFnr4WLFd9mVvItMIdBjFygVDpPpoi/BZ3Z3lBfY=',
);
assert.equal(sharedSecret.toString('hex'), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
assert.equal(sessionKey.toString('hex'), '3b434ed3f93ce5ef1115a89955a50c0fa3ef09f449a842fed3bf81c2939f4261');

// Output is limited to fixed public test vectors.
console.log(`Secret Key in hex format: ${sharedSecret.toString('hex')}`);
console.log(`Shared session key in hex: ${sessionKey.toString('hex')}`);
