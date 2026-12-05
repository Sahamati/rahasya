import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { test } from 'node:test';

import { v2 } from '../../node/index.js';
import { seal as sealFixture } from './v2-peer.mjs';

const cPeer = process.env.RAHASYA_C_V2_INTEROP;
assert.ok(cPeer, 'Set RAHASYA_C_V2_INTEROP to the CMake test executable');
const peers = [['C', cPeer]];
if (process.env.RAHASYA_RUST_V2_INTEROP) {
  peers.push(['Rust', process.env.RAHASYA_RUST_V2_INTEROP]);
}
const context = { transaction: 'txn-interop', audience: 'interop-recipient', purpose: 'response' };
const fixture = Buffer.from([0, 1, 2, 3, 255]);
const fromHex = (value) => Buffer.from(value, 'hex').toString('base64url');
const toHex = (value) => Buffer.from(value, 'base64url').toString('hex');

for (const [name, peer] of peers) {
  for (const suite of [v2.ML_KEM_1024, v2.XWING]) {
    test(`${name} seals for Node (${suite})`, () => {
      const recipient = v2.generateRecipient(context.audience, suite);
      const child = spawnSync(peer, ['seal', suite], {
        input: toHex(recipient.descriptor.publicKey) + '\n',
        encoding: 'ascii',
        timeout: 5000,
      });
      assert.ifError(child.error);
      assert.equal(child.status, 0, `${name} could not seal the test payload`);
      const [kid, messageId, enc, ciphertext] = child.stdout.trimEnd().split('\n');
      const envelope = { header: { version: 2, suite, kid, context, messageId },
        enc: fromHex(enc), ciphertext: fromHex(ciphertext) };
      assert.deepEqual(recipient.open(envelope, context), fixture);
      const modified = Buffer.from(ciphertext, 'hex');
      modified[0] ^= 1;
      assert.throws(() => recipient.open({ ...envelope, ciphertext: modified.toString('base64url') }, context));
    });
  }

  for (const suite of [v2.ML_KEM_1024, v2.XWING, v2.X25519_DECRYPT_ONLY]) {
    test(`Node seals for ${name} (${suite})`, { timeout: 5000 }, async () => {
      const child = spawn(peer, ['open', suite], { signal: AbortSignal.timeout(5000) });
      const exited = once(child, 'close');
      const output = createInterface({ input: child.stdout });
      try {
        const lines = output[Symbol.asyncIterator]();
        const key = (await lines.next()).value;
        const kid = (await lines.next()).value;
        assert.match(key, /^[0-9a-f]+$/);
        let fields;
        if (suite !== v2.X25519_DECRYPT_ONLY) {
          const envelope = v2.seal({ suite, kid, publicKey: fromHex(key), audience: context.audience }, context, fixture);
          fields = [kid, envelope.header.messageId, toHex(envelope.enc), toHex(envelope.ciphertext)];
        } else {
          fields = sealFixture(suite, Buffer.from(key, 'hex'));
        }
        assert.equal(fields[0], kid);
        child.stdin.end(fields.join('\n') + '\n');
        const [status] = await exited;
        assert.equal(status, 0, `${name} could not open the Node envelope`);
      } finally {
        output.close();
        child.kill();
      }
    });
  }
}

test('the Node package opens independently generated classical v2 envelopes', () => {
  const suite = v2.X25519_DECRYPT_ONLY;
  const recipient = v2.generateRecipient(context.audience, suite);
  const [kid, messageId, enc, ciphertext] = sealFixture(suite, Buffer.from(recipient.descriptor.publicKey, 'base64url'));
  const envelope = { header: { version: 2, suite, kid, context, messageId },
    enc: fromHex(enc), ciphertext: fromHex(ciphertext) };
  assert.deepEqual(recipient.open(envelope, context), fixture);
});
