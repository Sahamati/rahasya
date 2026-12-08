import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { signing } from 'rahasya';

const payload = Buffer.from([0, 1, 2, 3, 255]);

test('a wrapped ML-DSA-87 key opens only for its purpose, secret and expected identity', () => {
  const password = randomBytes(32);
  const { wrappedKey, jwk } = signing.createWrappedKey(password, 'jws');
  assert.equal(jwk.kty, 'AKP');
  assert.equal(jwk.alg, 'ML-DSA-87');
  assert.equal(jwk.priv, undefined);
  const signer = signing.openWrappedKey(wrappedKey, password, 'jws', jwk.kid);
  const jws = signer.signJws(payload);
  assert.ok(signing.verifyJws(jwk, jws));
  assert.equal(signer.signDetached, undefined);
  assert.equal(signing.verifyJws(jwk, jws.replace('.AAECA_8.', '.AAECA_0.')), false);
  for (const [wrapped, secret, purpose, kid] of [
    [wrappedKey, randomBytes(32), 'jws', jwk.kid],
    [wrappedKey, password, 'detached', jwk.kid],
    [wrappedKey, password, 'jws', 'wrong-kid'],
    [wrappedKey.slice(0, -5) + 'AAAAA', password, 'jws', jwk.kid],
  ]) {
    assert.throws(() => signing.openWrappedKey(wrapped, secret, purpose, kid), /Could not unlock/);
  }
});

test('detached signing verifies exact original bytes', () => {
  const password = randomBytes(32);
  const { wrappedKey, jwk } = signing.createWrappedKey(password, 'detached');
  const signer = signing.openWrappedKey(wrappedKey, password, 'detached', jwk.kid);
  const signature = signer.signDetached(payload);
  assert.equal(signer.signJws, undefined);
  assert.ok(signing.verifyDetached(jwk, payload, signature));
  assert.equal(signing.verifyDetached(jwk, Buffer.concat([payload, Buffer.from([1])]), signature), false);
});
