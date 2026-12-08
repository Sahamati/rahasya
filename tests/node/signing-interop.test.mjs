import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { signing } from '../../node/index.js';

const cPeer = process.env.RAHASYA_C_SIGNING_PEER;
const payload = Buffer.from([0, 1, 2, 3, 255]);
for (const purpose of ['jws', 'detached']) {
  test(`Node and C exchange ${purpose} signatures using the same wrapped key`, { skip: !cPeer }, () => {
    const directory = mkdtempSync(join(tmpdir(), 'rahasya-signing-'));
    try {
      const password = randomBytes(32);
      const { wrappedKey, jwk } = signing.createWrappedKey(password, purpose);
      const keyFile = join(directory, 'key');
      const passwordFile = join(directory, 'secret');
      writeFileSync(keyFile, wrappedKey, { mode: 0o600 });
      writeFileSync(passwordFile, password, { mode: 0o600 });
      password.fill(0);
      const args = [purpose, keyFile, passwordFile, jwk.kid];
      const result = spawnSync(cPeer, [...args, 'sign'], { encoding: 'ascii', timeout: 10000 });
      assert.equal(result.status, 0, 'C signing failed');
      const cSignature = result.stdout.trimEnd();
      const signer = signing.openKeyFile(keyFile, passwordFile, purpose, jwk.kid);
      const nodeSignature = purpose === 'jws' ? signer.signJws(payload) : signer.signDetached(payload).signature;
      assert.ok(purpose === 'jws' ? signing.verifyJws(jwk, cSignature)
        : signing.verifyDetached(jwk, payload, { alg: jwk.alg, kid: jwk.kid, signature: cSignature }));
      const verified = spawnSync(cPeer, [...args, 'verify'], { input: nodeSignature + '\n', timeout: 10000 });
      assert.equal(verified.status, 0, 'C verification failed');
      const rejected = spawnSync(cPeer, [purpose, keyFile, passwordFile, 'wrong-kid', 'sign'], { timeout: 10000 });
      assert.equal(rejected.status, 1, 'C should reject a mismatched key ID');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
}
