'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');

const ALG = 'ML-DSA-87';
const MAX_PAYLOAD = 1024 * 1024;
const ITERATIONS = 600000;
const WRAP_ALG = 'PBES2-HS512+A256KW';
const KDF_PREFIX = Buffer.from(WRAP_ALG + '\0', 'ascii');
const WRAP_IV = Buffer.alloc(8, 0xa6);
const PKCS8_PREFIX = Buffer.from('3034020100300b060960864801650304031304228020', 'hex');

function purposeType(purpose) {
  if (purpose !== 'jws' && purpose !== 'detached') throw new TypeError('Invalid signing purpose');
  return 'rahasya-ml-dsa-87-' + purpose + '-key';
}

function binary(value, max) {
  if (!(value instanceof Uint8Array) || value.length > max) throw new TypeError('Invalid byte input');
  return value;
}

function decode(value, min, max = min) {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) || /[^A-Za-z0-9_-]/.test(value)) {
    throw new TypeError('Invalid base64url');
  }
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length < min || bytes.length > max || bytes.toString('base64url') !== value) {
    throw new TypeError('Invalid base64url');
  }
  return bytes;
}

function protectedHeader(purpose, salt) {
  return Buffer.from(JSON.stringify({
    alg: WRAP_ALG, enc: 'A256GCM', typ: purposeType(purpose),
    p2s: salt.toString('base64url'), p2c: ITERATIONS,
  })).toString('base64url');
}

function derive(password, salt) {
  binary(password, 1024);
  if (password.length < 32) throw new TypeError('Unlock secret must contain at least 32 bytes');
  return crypto.pbkdf2Sync(password, Buffer.concat([KDF_PREFIX, salt]), ITERATIONS, 32, 'sha512');
}

function publicJwk(raw) {
  const kid = crypto.createHash('sha512').update(ALG + '\n', 'ascii').update(raw).digest('base64url');
  return Object.freeze({ kty: 'AKP', alg: ALG, pub: raw.toString('base64url'), kid, use: 'sig' });
}

function createWrappedKey(password, purpose) {
  purposeType(purpose);
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ml-dsa-87');
  const encoded = privateKey.export({ format: 'der', type: 'pkcs8' });
  const cek = crypto.randomBytes(32);
  let kek;
  try {
    if (encoded.length !== 54 || !encoded.subarray(0, 22).equals(PKCS8_PREFIX)) {
      throw new Error('Unexpected ML-DSA-87 private-key format');
    }
    const salt = crypto.randomBytes(16);
    const nonce = crypto.randomBytes(12);
    const header = protectedHeader(purpose, salt);
    kek = derive(password, salt);
    const wrap = crypto.createCipheriv('id-aes256-wrap', kek, WRAP_IV);
    const wrapped = Buffer.concat([wrap.update(cek), wrap.final()]);
    const cipher = crypto.createCipheriv('aes-256-gcm', cek, nonce);
    cipher.setAAD(Buffer.from(header, 'ascii'));
    const ciphertext = Buffer.concat([cipher.update(encoded), cipher.final()]);
    return { wrappedKey: [header, ...[wrapped, nonce, ciphertext, cipher.getAuthTag()]
      .map((field) => field.toString('base64url'))].join('.'), jwk: publicJwk(publicKey.export({ format: 'raw-public' })) };
  } finally {
    encoded.fill(0);
    cek.fill(0);
    kek?.fill(0);
  }
}

function openWrappedKey(wrappedKey, password, purpose, expectedKid) {
  let kek, cek, partialKey, partial, plaintext;
  try {
    if (typeof wrappedKey !== 'string' || wrappedKey.length > 512) throw new Error();
    const parts = wrappedKey.split('.');
    if (parts.length !== 5) throw new Error();
    const [header, wrapped, nonce, ciphertext, tag] = parts;
    const salt = decode(JSON.parse(decode(header, 1, 256)).p2s, 16);
    if (header !== protectedHeader(purpose, salt)) throw new Error();
    const wrappedCek = decode(wrapped, 40);
    const iv = decode(nonce, 12);
    const sealed = decode(ciphertext, 54);
    const authTag = decode(tag, 16);
    kek = derive(password, salt);
    const unwrap = crypto.createDecipheriv('id-aes256-wrap', kek, WRAP_IV);
    partialKey = unwrap.update(wrappedCek);
    cek = Buffer.concat([partialKey, unwrap.final()]);
    const cipher = crypto.createDecipheriv('aes-256-gcm', cek, iv);
    cipher.setAAD(Buffer.from(header, 'ascii'));
    cipher.setAuthTag(authTag);
    partial = cipher.update(sealed);
    plaintext = Buffer.concat([partial, cipher.final()]);
    if (plaintext.length !== 54 || !plaintext.subarray(0, 22).equals(PKCS8_PREFIX)) throw new Error();
    const privateKey = crypto.createPrivateKey({ key: plaintext, format: 'der', type: 'pkcs8' });
    const jwk = publicJwk(crypto.createPublicKey(privateKey).export({ format: 'raw-public' }));
    if (jwk.kid !== expectedKid) throw new Error();
    function sign(input) {
      return crypto.sign(null, input, privateKey).toString('base64url');
    }
    if (purpose === 'detached') {
      return Object.freeze({ jwk, signDetached: (payload) => ({ alg: ALG, kid: jwk.kid, signature: sign(binary(payload, MAX_PAYLOAD)) }) });
    }
    return Object.freeze({ jwk, signJws(payload) {
      const input = jwsHeader(jwk.kid) + '.' + Buffer.from(binary(payload, MAX_PAYLOAD)).toString('base64url');
      return input + '.' + sign(Buffer.from(input, 'ascii'));
    } });
  } catch {
    throw new Error('Could not unlock Rahasya signing key');
  } finally {
    kek?.fill(0);
    cek?.fill(0);
    partialKey?.fill(0);
    partial?.fill(0);
    plaintext?.fill(0);
  }
}

function readFile(path, max) {
  const fd = fs.openSync(path, 'r');
  const bytes = Buffer.alloc(max + 1);
  try {
    let length = 0;
    while (length <= max) {
      const count = fs.readSync(fd, bytes, length, bytes.length - length, null);
      if (count === 0) return bytes.subarray(0, length);
      length += count;
    }
    throw new Error('Signing file exceeds size limit');
  } catch (error) {
    bytes.fill(0);
    throw error;
  } finally {
    fs.closeSync(fd);
  }
}

function openKeyFile(keyPath, passwordPath, purpose, expectedKid) {
  const password = readFile(passwordPath, 1024);
  try {
    return openWrappedKey(readFile(keyPath, 512).toString('utf8'), password, purpose, expectedKid);
  } finally {
    password.fill(0);
  }
}

function jwsHeader(kid) {
  return Buffer.from(JSON.stringify({ alg: ALG, kid })).toString('base64url');
}

function verificationKey(jwk) {
  if (jwk.kty !== 'AKP' || jwk.alg !== ALG) throw new Error();
  const raw = decode(jwk.pub, 2592);
  if (publicJwk(raw).kid !== jwk.kid) throw new Error();
  return crypto.createPublicKey({ key: raw, format: 'raw-public', asymmetricKeyType: 'ml-dsa-87' });
}

function verifyDetached(jwk, payload, signature) {
  try {
    return signature.alg === ALG && signature.kid === jwk.kid
      && crypto.verify(null, binary(payload, MAX_PAYLOAD), verificationKey(jwk), decode(signature.signature, 4627));
  } catch {
    return false;
  }
}

function verifyJws(jwk, token) {
  try {
    if (typeof token !== 'string' || token.length > 1410000) return false;
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== jwsHeader(jwk.kid)) return false;
    decode(parts[1], 0, MAX_PAYLOAD);
    return crypto.verify(null, Buffer.from(parts[0] + '.' + parts[1], 'ascii'), verificationKey(jwk), decode(parts[2], 4627));
  } catch {
    return false;
  }
}

module.exports = { createWrappedKey, openWrappedKey, openKeyFile, verifyJws, verifyDetached };
