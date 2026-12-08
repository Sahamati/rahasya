// Child-process adapter for the Java signing interoperability tests.
'use strict';

const fs = require('node:fs');
const { signing } = require('../../node');
const [, , operation, purpose, keyFile, secretFile, kid] = process.argv;
const payload = Buffer.from([0, 1, 2, 3, 255]);

if (operation === 'provision') {
  const password = fs.readFileSync(secretFile);
  try {
    const { wrappedKey, jwk } = signing.createWrappedKey(password, purpose);
    fs.writeFileSync(keyFile, wrappedKey, { flag: 'wx', mode: 0o600 });
    console.log(jwk.kid);
  } finally {
    password.fill(0);
  }
} else {
  const signer = signing.openKeyFile(keyFile, secretFile, purpose, kid);
  if (operation === 'sign') {
    console.log(purpose === 'jws' ? signer.signJws(payload) : signer.signDetached(payload).signature);
  } else if (operation === 'verify') {
    const signature = fs.readFileSync(0, 'ascii').trimEnd();
    const valid = purpose === 'jws' ? signing.verifyJws(signer.jwk, signature)
      : signing.verifyDetached(signer.jwk, payload, { alg: signer.jwk.alg, kid, signature });
    process.exitCode = valid ? 0 : 1;
  } else {
    process.exitCode = 1;
  }
}
