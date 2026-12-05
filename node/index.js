'use strict';

const { x25519SharedSecret, deriveV1SessionKey } = require('./v1.js');
const { ML_KEM_1024, XWING, X25519_DECRYPT_ONLY, generateRecipient, seal } = require('./v2.js');

exports.v1 = Object.freeze({ x25519SharedSecret, deriveV1SessionKey });
exports.v2 = Object.freeze({ ML_KEM_1024, XWING, X25519_DECRYPT_ONLY, generateRecipient, seal });

exports.signing = Object.freeze(require('./signing.js'));
