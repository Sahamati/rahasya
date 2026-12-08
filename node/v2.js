'use strict';

const crypto = require('node:crypto');

const ML_KEM_1024 = 'rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2';
const XWING = 'rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1';
const X25519_DECRYPT_ONLY = 'rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1';
const suites = new Map([
  [ML_KEM_1024, { kem: '0042', kdf: '0003', digest: 'sha512', keyType: 'ml-kem-1024',
    keyFormat: 'mlkem1024-raw', publicBytes: 1568, encBytes: 1568, kidDigest: 'sha512' }],
  [XWING, { kem: '647a', kdf: '0001', digest: 'sha256', keyType: 'x25519',
    keyFormat: 'xwing-raw', publicBytes: 1216, encBytes: 1120, kidDigest: 'sha256', hybrid: true }],
  [X25519_DECRYPT_ONLY, { kem: '0020', kdf: '0001', digest: 'sha256', keyType: 'x25519',
    keyFormat: 'x25519-raw', publicBytes: 32, encBytes: 32, kidDigest: 'sha256', decryptOnly: true }],
]);
const INFO = Buffer.from('Rahasya/crypto/v2', 'ascii');
const EMPTY = Buffer.alloc(0);
const XWING_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex');
const TAG_BYTES = 16;
const MAX_PLAINTEXT = 1024 * 1024;

function identifier(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 128 || /[^A-Za-z0-9._-]/.test(value)) {
    throw new TypeError('Invalid Rahasya v2 identifier');
  }
  return value;
}

function checkedContext({ transaction, audience, purpose }) {
  return { transaction: identifier(transaction), audience: identifier(audience), purpose: identifier(purpose) };
}

function decode(value, min, max = min) {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) || /[^A-Za-z0-9_-]/.test(value)) {
    throw new TypeError('Invalid Rahasya v2 binary field');
  }
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length < min || bytes.length > max || bytes.toString('base64url') !== value) {
    throw new TypeError('Invalid Rahasya v2 binary field');
  }
  return bytes;
}

function rawPublic(key) {
  return key.export({ format: 'raw-public' });
}

function importPublic(key, asymmetricKeyType) {
  return crypto.createPublicKey({ key, format: 'raw-public', asymmetricKeyType });
}

function keyId(id, rawKey) {
  return crypto.createHash(suites.get(id).kidDigest).update(id + '\n', 'ascii').update(rawKey).digest('base64url');
}

function combineXWing(mlSecret, xSecret, ephemeralX, recipientX) {
  try {
    return crypto.createHash('sha3-256').update(mlSecret).update(xSecret)
      .update(ephemeralX).update(recipientX).update(XWING_LABEL).digest();
  } finally {
    xSecret.fill(0);
  }
}

function encapsulateXWing(publicKey) {
  const recipientX = publicKey.subarray(1184);
  const ephemeral = crypto.generateKeyPairSync('x25519');
  const ephemeralX = rawPublic(ephemeral.publicKey);
  const peer = importPublic(recipientX, 'x25519');
  const ml = crypto.encapsulate(importPublic(publicKey.subarray(0, 1184), 'ml-kem-768'));
  try {
    const xSecret = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: peer });
    return {
      ciphertext: Buffer.concat([ml.ciphertext, ephemeralX]),
      sharedKey: combineXWing(ml.sharedKey, xSecret, ephemeralX, recipientX),
    };
  } finally {
    ml.sharedKey.fill(0);
  }
}

function decapsulateXWing(x, ml, recipientX, enc) {
  const ephemeralX = enc.subarray(1088);
  const peer = importPublic(ephemeralX, 'x25519');
  const mlSecret = crypto.decapsulate(ml.privateKey, enc.subarray(0, 1088));
  try {
    const xSecret = crypto.diffieHellman({ privateKey: x.privateKey, publicKey: peer });
    return combineXWing(mlSecret, xSecret, ephemeralX, recipientX);
  } finally {
    mlSecret.fill(0);
  }
}

// RFC 9180 Base mode and sequence number zero.
function keySchedule(suite, shared) {
  const suiteId = Buffer.concat([Buffer.from('HPKE-v1HPKE'), Buffer.from(suite.kem + suite.kdf + '0002', 'hex')]);
  function mac(salt, fields) {
    const hmac = crypto.createHmac(suite.digest, salt);
    for (const field of fields) hmac.update(field);
    return hmac.digest();
  }
  const extract = (salt, label, input) => mac(salt, [suiteId, label, input]);
  const context = Buffer.concat([
    Buffer.from([0]), extract(EMPTY, 'psk_id_hash', EMPTY), extract(EMPTY, 'info_hash', INFO),
  ]);
  const secret = extract(shared, 'secret', EMPTY);
  try {
    // Both outputs fit in the first HKDF expansion block.
    const expand = (label, length) => mac(secret, [
      Buffer.from([0, length]), suiteId, label, context, Buffer.from([1]),
    ]).subarray(0, length);
    return { key: expand('key', 32), nonce: expand('base_nonce', 12) };
  } finally {
    secret.fill(0);
    shared.fill(0);
  }
}

function associatedData({ version, suite, kid, context, messageId }) {
  return Buffer.from([
    version, suite, kid, context.transaction, context.audience, context.purpose, messageId,
  ].join('\n'), 'ascii');
}

function seal(descriptor, context, plaintext) {
  const id = descriptor.suite;
  const suite = suites.get(id);
  if (!suite || suite.decryptOnly) throw new TypeError('Suite is unavailable for sealing');
  if (!(plaintext instanceof Uint8Array) || plaintext.length > MAX_PLAINTEXT) {
    throw new TypeError('Expected up to 1 MiB of plaintext bytes');
  }
  const checked = checkedContext(context);
  const publicKey = decode(descriptor.publicKey, suite.publicBytes);
  if (descriptor.audience !== checked.audience || descriptor.kid !== keyId(id, publicKey)) {
    throw new TypeError('Recipient descriptor does not match the requested context');
  }
  const header = {
    version: 2, suite: id, kid: descriptor.kid, context: checked, messageId: crypto.randomUUID(),
  };
  const { ciphertext: enc, sharedKey: shared } = suite.hybrid
    ? encapsulateXWing(publicKey) : crypto.encapsulate(importPublic(publicKey, suite.keyType));
  const { key, nonce } = keySchedule(suite, shared);
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
    cipher.setAAD(associatedData(header));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    return { header, enc: enc.toString('base64url'), ciphertext: ciphertext.toString('base64url') };
  } finally {
    key.fill(0);
  }
}

function generateRecipient(audience, id = ML_KEM_1024) {
  identifier(audience);
  const suite = suites.get(id);
  if (!suite) throw new TypeError('Unknown Rahasya v2 suite');
  const pair = crypto.generateKeyPairSync(suite.keyType);
  const ml = suite.hybrid ? crypto.generateKeyPairSync('ml-kem-768') : undefined;
  const primaryPublic = rawPublic(pair.publicKey);
  const publicKey = ml ? Buffer.concat([rawPublic(ml.publicKey), primaryPublic]) : primaryPublic;
  const descriptor = Object.freeze({
    suite: id, kid: keyId(id, publicKey), audience, keyFormat: suite.keyFormat,
    publicKey: publicKey.toString('base64url'),
  });

  function open(envelope, expectedContext) {
    try {
      const expected = checkedContext(expectedContext);
      const { header, enc, ciphertext } = envelope;
      const context = checkedContext(header.context);
      if (header.version !== 2 || header.suite !== id || header.kid !== descriptor.kid
          || context.audience !== audience || context.audience !== expected.audience
          || context.transaction !== expected.transaction || context.purpose !== expected.purpose) {
        throw new Error('Envelope mismatch');
      }
      const aad = associatedData({ version: 2, suite: id, kid: descriptor.kid,
        context, messageId: identifier(header.messageId) });
      const encapsulation = decode(enc, suite.encBytes);
      const sealed = decode(ciphertext, TAG_BYTES, MAX_PLAINTEXT + TAG_BYTES);
      const shared = suite.hybrid ? decapsulateXWing(pair, ml, primaryPublic, encapsulation)
        : crypto.decapsulate(pair.privateKey, encapsulation);
      const { key, nonce } = keySchedule(suite, shared);
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
        decipher.setAAD(aad);
        decipher.setAuthTag(sealed.subarray(-TAG_BYTES));
        const plaintext = decipher.update(sealed.subarray(0, -TAG_BYTES));
        try {
          return Buffer.concat([plaintext, decipher.final()]);
        } finally {
          plaintext.fill(0);
        }
      } finally {
        key.fill(0);
      }
    } catch {
      throw new Error('Invalid Rahasya v2 envelope');
    }
  }

  return Object.freeze({ descriptor, open });
}

module.exports = { ML_KEM_1024, XWING, X25519_DECRYPT_ONLY, generateRecipient, seal };
