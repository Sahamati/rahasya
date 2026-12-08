#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { createWrappedKey } = require('./signing.js');
const [purpose, secretFile, outputFile, ...rest] = process.argv.slice(2);
if (!outputFile || rest.length) {
  console.error('Usage: rahasya-signing-key <jws|detached> <secret-file> <new-wrapped-key-file>');
  process.exitCode = 1;
} else {
  let password;
  let fd;
  try {
    fd = fs.openSync(secretFile, 'r');
    password = Buffer.alloc(1025);
    let length = 0;
    while (length < password.length) {
      const count = fs.readSync(fd, password, length, password.length - length, null);
      if (count === 0) break;
      length += count;
    }
    const { wrappedKey, jwk } = createWrappedKey(password.subarray(0, length), purpose);
    fs.writeFileSync(outputFile, wrappedKey, { flag: 'wx', mode: 0o600 });
    console.log(JSON.stringify(jwk));
  } catch {
    console.error('Could not provision Rahasya signing key');
    process.exitCode = 1;
  } finally {
    password?.fill(0);
    if (fd !== undefined) fs.closeSync(fd);
  }
}
