// keyConvert.js
const crypto = require('crypto');

function toBase64(str) {
  if (!str) return '';
  return Buffer.from(String(str)).toString('base64');
}

function fromBase64(b64) {
  if (!b64) return '';
  return Buffer.from(String(b64), 'base64').toString('utf8');
}

function randomKey(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

module.exports = {
  toBase64,
  fromBase64,
  randomKey
};
