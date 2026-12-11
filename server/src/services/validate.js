'use strict';
const { HttpError } = require('../middleware/auth');

const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

function bad(msg) {
  throw new HttpError(400, msg);
}

function b64(value, name, { bytes, min, max } = {}) {
  if (typeof value !== 'string' || !B64.test(value) || value.length % 4 !== 0) bad(`${name} must be base64`);
  const len = Buffer.from(value, 'base64').length;
  if (bytes !== undefined && len !== bytes) bad(`${name} must be ${bytes} bytes`);
  if (min !== undefined && len < min) bad(`${name} too short`);
  if (max !== undefined && len > max) bad(`${name} too long`);
  return value;
}

function sealed(v, name, maxCt = 8192) {
  if (!v || typeof v !== 'object') bad(`${name} required`);
  return { iv: b64(v.iv, `${name}.iv`, { bytes: 12 }), ct: b64(v.ct, `${name}.ct`, { min: 16, max: maxCt }) };
}

function wrapped(v, name) {
  if (!v || typeof v !== 'object') bad(`${name} required`);
  return {
    epk: b64(v.epk, `${name}.epk`, { bytes: 65 }),
    iv: b64(v.iv, `${name}.iv`, { bytes: 12 }),
    ct: b64(v.ct, `${name}.ct`, { bytes: 48 }), // 32-byte AES key + 16-byte GCM tag
  };
}

function int(v, name, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isInteger(v) || v < min || v > max) bad(`${name} must be an integer in [${min}, ${max}]`);
  return v;
}

function email(v) {
  if (typeof v !== 'string' || v.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) bad('Invalid email');
  return v.trim().toLowerCase();
}

module.exports = { b64, sealed, wrapped, int, email, bad };
