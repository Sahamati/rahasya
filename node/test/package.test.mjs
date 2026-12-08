import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { v1, v2 } from 'rahasya';

const context = { transaction: 'txn-1', audience: 'partner-a', purpose: 'response' };

test('supports CommonJS and ESM through the package export', () => {
  const require = createRequire(import.meta.url);
  assert.equal(require('rahasya').v2, v2);
});

test('matches the RFC 7748 and Rahasya v1 session-key vectors', () => {
  const privateKey = '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a';
  const publicKey = 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f';
  const shared = v1.x25519SharedSecret(privateKey, publicKey);
  assert.equal(shared.toString('hex'), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
  const key = v1.deriveV1SessionKey(shared, '2OZz6xYAnS6a83WcOZFLQH/0YVcl1vWE+zespfGAWFo=',
    'WY9hFnr4WLFd9mVvItMIdBjFygVDpPpoi/BZ3Z3lBfY=');
  assert.equal(key.toString('hex'), '3b434ed3f93ce5ef1115a89955a50c0fa3ef09f449a842fed3bf81c2939f4261');
  assert.throws(() => v1.x25519SharedSecret(privateKey, '00'.repeat(32)));
});

test('seals and opens binary, empty and 1 MiB payloads with fresh encapsulations', () => {
  const recipient = v2.generateRecipient(context.audience);
  assert.equal(recipient.descriptor.suite, v2.ML_KEM_1024);
  assert.equal(Buffer.from(recipient.descriptor.publicKey, 'base64url').length, 1568);
  const expectedKid = createHash('sha512').update(v2.ML_KEM_1024 + '\n', 'ascii')
    .update(Buffer.from(recipient.descriptor.publicKey, 'base64url')).digest('base64url');
  assert.equal(recipient.descriptor.kid, expectedKid);
  assert.equal(expectedKid.length, 86);
  for (const input of [Buffer.from([0, 255]), Buffer.alloc(0), Buffer.alloc(1024 * 1024, 0x42)]) {
    const envelope = v2.seal(recipient.descriptor, context, input);
    assert.equal(Buffer.from(envelope.enc, 'base64url').length, 1568);
    assert.deepEqual(recipient.open(JSON.parse(JSON.stringify(envelope)), context), input);
    assert.notEqual(envelope.enc, v2.seal(recipient.descriptor, context, input).enc);
  }
  assert.throws(() => v2.seal(recipient.descriptor, context, Buffer.alloc(1024 * 1024 + 1)));
});

test('rejects invalid payloads, context, descriptors and classical sealing', () => {
  const recipient = v2.generateRecipient(context.audience);
  const envelope = v2.seal(recipient.descriptor, context, Buffer.from('test'));
  const corrupted = Buffer.from(envelope.ciphertext, 'base64url');
  corrupted[0] ^= 1;
  for (const invalid of [
    { ...envelope, ciphertext: corrupted.toString('base64url') },
    { ...envelope, enc: envelope.enc + '=' },
    { ...envelope, header: { ...envelope.header, messageId: 'altered' } },
    { ...envelope, header: { ...envelope.header, suite: v2.X25519_DECRYPT_ONLY } },
    { ...envelope, header: { ...envelope.header, version: 1 } },
  ]) {
    assert.throws(() => recipient.open(invalid, context), { message: 'Invalid Rahasya v2 envelope' });
  }
  assert.throws(() => recipient.open(envelope, { ...context, transaction: 'other' }));
  assert.throws(() => v2.seal({ ...recipient.descriptor, kid: 'wrong' }, context, Buffer.alloc(0)));
  assert.throws(() => v2.seal(recipient.descriptor, { ...context, audience: 'wrong' }, Buffer.alloc(0)));
  const legacy = v2.generateRecipient(context.audience, v2.X25519_DECRYPT_ONLY);
  assert.throws(() => v2.seal(legacy.descriptor, context, Buffer.alloc(0)), /unavailable for sealing/);
});
