// Adapter from the test process protocol to the public Rahasya package API.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import { v2 } from '../../node/index.js';
import { seal as sealFixture } from './v2-peer.mjs';

const context = { transaction: 'txn-interop', audience: 'interop-recipient', purpose: 'response' };
const fixture = Buffer.from([0, 1, 2, 3, 255]);
const fromHex = (value) => Buffer.from(value, 'hex').toString('base64url');
const toHex = (value) => Buffer.from(value, 'base64url').toString('hex');

const [, , operation, suite] = process.argv;
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = input[Symbol.asyncIterator]();
try {
  if (operation === 'seal') {
    const { value } = await lines.next();
    const publicKey = Buffer.from(value, 'hex');
    assert.equal(publicKey.toString('hex'), value);
    if (suite === v2.X25519_DECRYPT_ONLY) {
      console.log(sealFixture(suite, publicKey).join('\n'));
    } else {
      const kid = createHash(suite === v2.ML_KEM_1024 ? 'sha512' : 'sha256')
        .update(suite + '\n', 'ascii').update(publicKey).digest('base64url');
      const envelope = v2.seal({ suite, kid, audience: context.audience, publicKey: fromHex(value) },
        context, fixture);
      console.log([kid, envelope.header.messageId, toHex(envelope.enc), toHex(envelope.ciphertext)].join('\n'));
    }
  } else {
    assert.equal(operation, 'open');
    const recipient = v2.generateRecipient(context.audience, suite);
    console.log(toHex(recipient.descriptor.publicKey) + '\n' + recipient.descriptor.kid);
    const fields = [];
    for (let index = 0; index < 4; index += 1) fields.push((await lines.next()).value);
    const [kid, messageId, enc, ciphertext] = fields;
    const envelope = { header: { version: 2, suite, kid, context, messageId },
      enc: fromHex(enc), ciphertext: fromHex(ciphertext) };
    assert.deepEqual(recipient.open(envelope, context), fixture);
  }
} catch {
  console.error('Rahasya package peer rejected its test input');
  process.exitCode = 1;
} finally {
  input.close();
  process.stdin.destroy();
}
