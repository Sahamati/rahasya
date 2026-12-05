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

const { createPrivateKey, createPublicKey, diffieHellman, hkdfSync } = require('node:crypto');

const KEY_BYTES = 32;
const NONCE_BYTES = 32;
const V1_SALT_BYTES = 20;

function decodeFixedSize(value, encoding, length) {
  const encodedLength = encoding === 'hex' ? length * 2 : Math.ceil(length / 3) * 4;
  if (typeof value !== 'string' || value.length !== encodedLength) {
    throw new TypeError(`Expected canonical ${encoding} encoding of ${length} bytes`);
  }
  const bytes = Buffer.from(value, encoding);
  if (bytes.length !== length || bytes.toString(encoding) !== value) {
    throw new TypeError(`Expected canonical ${encoding} encoding of ${length} bytes`);
  }
  return bytes;
}

function x25519SharedSecret(privateKeyHex, publicKeyHex) {
  const privateKey = createPrivateKey({
    key: decodeFixedSize(privateKeyHex, 'hex', KEY_BYTES),
    format: 'raw-private',
    asymmetricKeyType: 'x25519',
  });
  const publicKey = createPublicKey({
    key: decodeFixedSize(publicKeyHex, 'hex', KEY_BYTES),
    format: 'raw-public',
    asymmetricKeyType: 'x25519',
  });
  return diffieHellman({ privateKey, publicKey });
}

function deriveV1SessionKey(sharedSecret, localNonce, remoteNonce) {
  if (!(sharedSecret instanceof Uint8Array) || sharedSecret.length !== KEY_BYTES) {
    throw new TypeError('Expected 32 bytes of X25519 shared secret');
  }
  const first = decodeFixedSize(localNonce, 'base64', NONCE_BYTES);
  const second = decodeFixedSize(remoteNonce, 'base64', NONCE_BYTES);
  const salt = Buffer.alloc(V1_SALT_BYTES);
  for (let i = 0; i < salt.length; i += 1) {
    salt[i] = first[i] ^ second[i];
  }
  return Buffer.from(hkdfSync('sha256', sharedSecret, salt, '', KEY_BYTES));
}

module.exports = { x25519SharedSecret, deriveV1SessionKey };
