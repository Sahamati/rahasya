// Independent test peer for RFC 9180 Base mode and the X-Wing pilot wire format.
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { createInterface } from 'node:readline';

export const suites = {
  'rahasya-hpke-xwing-hkdf-sha256-aes256gcm-pilot-1': {
    id: '647a', publicBytes: 1216, encBytes: 1120, hybrid: true,
  },
  'rahasya-hpke-x25519-hkdf-sha256-aes256gcm-1': {
    id: '0020', publicBytes: 32, encBytes: 32, hybrid: false,
  },
};
const fixture = Buffer.from([0, 1, 2, 3, 255]);
const info = Buffer.from('Rahasya/crypto/v2');
const empty = Buffer.alloc(0);
const contextFields = ['txn-interop', 'interop-recipient', 'response'];
const xwingLabel = Buffer.from('5c2e2f2f5e5c', 'hex');
const rawPublic = (key) => key.export({ format: 'raw-public' });
const importPublic = (key, asymmetricKeyType) =>
  crypto.createPublicKey({ key, format: 'raw-public', asymmetricKeyType });

function xwingSecret(mlSecret, xSecret, ephemeralPublic, recipientPublic) {
  return crypto.createHash('sha3-256')
    .update(Buffer.concat([mlSecret, xSecret, ephemeralPublic, recipientPublic, xwingLabel]))
    .digest();
}

function encapsulate(suite, publicKey) {
  assert.equal(publicKey.length, suite.publicBytes);
  if (!suite.hybrid) {
    return crypto.encapsulate(importPublic(publicKey, 'x25519'));
  }
  const recipientX = publicKey.subarray(1184);
  const ml = crypto.encapsulate(importPublic(publicKey.subarray(0, 1184), 'ml-kem-768'));
  const ephemeral = crypto.generateKeyPairSync('x25519');
  const ephemeralX = rawPublic(ephemeral.publicKey);
  const xSecret = crypto.diffieHellman({
    privateKey: ephemeral.privateKey, publicKey: importPublic(recipientX, 'x25519'),
  });
  return {
    ciphertext: Buffer.concat([ml.ciphertext, ephemeralX]),
    sharedKey: xwingSecret(ml.sharedKey, xSecret, ephemeralX, recipientX),
  };
}

function decapsulate(suite, recipient, enc) {
  assert.equal(enc.length, suite.encBytes);
  if (!suite.hybrid) {
    return crypto.decapsulate(recipient.x.privateKey, enc);
  }
  const ephemeralX = enc.subarray(1088);
  const mlSecret = crypto.decapsulate(recipient.ml.privateKey, enc.subarray(0, 1088));
  const xSecret = crypto.diffieHellman({
    privateKey: recipient.x.privateKey, publicKey: importPublic(ephemeralX, 'x25519'),
  });
  return xwingSecret(mlSecret, xSecret, ephemeralX, rawPublic(recipient.x.publicKey));
}

function schedule(suite, shared) {
  const prefix = Buffer.concat([Buffer.from('HPKE-v1HPKE'), Buffer.from(suite.id + '00010002', 'hex')]);
  const mac = (key, pieces) => crypto.createHmac('sha256', key).update(Buffer.concat(pieces)).digest();
  const extract = (salt, label, bytes) => mac(salt, [prefix, Buffer.from(label), bytes]);
  const context = Buffer.concat([
    Buffer.from([0]), extract(empty, 'psk_id_hash', empty), extract(empty, 'info_hash', info),
  ]);
  const secret = extract(shared, 'secret', empty);
  // Both outputs fit in the first HKDF expand block.
  const expand = (label, length) => mac(secret, [
    Buffer.from([0, length]), prefix, Buffer.from(label), context, Buffer.from([1]),
  ]).subarray(0, length);
  return { key: expand('key', 32), nonce: expand('base_nonce', 12) };
}

function associatedData(suite, kid, message) {
  assert.match(message, /^[A-Za-z0-9._-]{1,128}$/);
  return Buffer.from(['2', suite, kid, ...contextFields, message].join('\n'), 'ascii');
}

function keyId(suite, key) {
  return crypto.createHash('sha256').update(suite + '\n', 'ascii').update(key).digest('base64url');
}

export function generateRecipient(id) {
  const suite = suites[id];
  const x = crypto.generateKeyPairSync('x25519');
  const ml = suite.hybrid ? crypto.generateKeyPairSync('ml-kem-768') : undefined;
  const publicKey = ml ? Buffer.concat([rawPublic(ml.publicKey), rawPublic(x.publicKey)]) : rawPublic(x.publicKey);
  return { x, ml, publicKey, kid: keyId(id, publicKey) };
}

export function seal(id, publicKey) {
  const suite = suites[id];
  const kid = keyId(id, publicKey);
  const message = crypto.randomUUID();
  const { sharedKey, ciphertext: enc } = encapsulate(suite, publicKey);
  const { key, nonce } = schedule(suite, sharedKey);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(associatedData(id, kid, message));
  const ciphertext = Buffer.concat([cipher.update(fixture), cipher.final(), cipher.getAuthTag()]);
  return [kid, message, enc.toString('hex'), ciphertext.toString('hex')];
}

export function open(id, recipient, [kid, message, encHex, ciphertextHex]) {
  assert.equal(kid, recipient.kid);
  const suite = suites[id];
  const enc = readHex(encHex, suite.encBytes);
  const ciphertext = readHex(ciphertextHex, fixture.length + 16);
  const { key, nonce } = schedule(suite, decapsulate(suite, recipient, enc));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(associatedData(id, kid, message));
  decipher.setAuthTag(ciphertext.subarray(-16));
  const opened = Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
  assert.ok(crypto.timingSafeEqual(opened, fixture), 'Node did not recover the test payload');
}

function readHex(value, length) {
  assert.equal(typeof value, 'string');
  assert.equal(value.length, length * 2);
  assert.match(value, /^[0-9a-f]+$/);
  return Buffer.from(value, 'hex');
}

if (process.argv[1] === import.meta.filename) {
  try {
    const [, , operation, suite] = process.argv;
    assert.ok(Object.hasOwn(suites, suite));
    const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
    const lines = input[Symbol.asyncIterator]();
    if (operation === 'seal') {
      const { value } = await lines.next();
      console.log(seal(suite, readHex(value, suites[suite].publicBytes)).join('\n'));
    } else {
      assert.equal(operation, 'open');
      const recipient = generateRecipient(suite);
      console.log(recipient.publicKey.toString('hex') + '\n' + recipient.kid);
      const envelope = [];
      for (let index = 0; index < 4; index += 1) {
        envelope.push((await lines.next()).value);
      }
      open(suite, recipient, envelope);
    }
    input.close();
  } catch {
    console.error('Node v2 test peer rejected input or failed to open the fixture');
    process.exitCode = 1;
    process.stdin.destroy();
  }
}
