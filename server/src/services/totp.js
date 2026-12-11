'use strict';
const crypto = require('crypto');

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of str.replace(/=+$/, '').toUpperCase()) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('invalid base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** RFC 6238 / RFC 4226 (HMAC-SHA1, 30s step, 6 digits by default). */
function hotp(secretBuf, counter, digits = 6, algo = 'sha1') {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac(algo, secretBuf).update(msg).digest();
  const off = h[h.length - 1] & 0xf;
  const bin =
    ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

function totpAt(secretB32, timeMs, { step = 30, digits = 6, algo = 'sha1' } = {}) {
  return hotp(base32Decode(secretB32), Math.floor(timeMs / 1000 / step), digits, algo);
}

/**
 * Verify a code allowing +/-1 step of clock drift. Returns the matched step number
 * (so the caller can reject replays of the same step) or null.
 */
function verifyTotp(secretB32, code, { now = Date.now(), step = 30, window = 1 } = {}) {
  if (!/^\d{6}$/.test(String(code))) return null;
  const current = Math.floor(now / 1000 / step);
  const secret = base32Decode(secretB32);
  for (let w = -window; w <= window; w++) {
    const candidate = hotp(secret, current + w);
    const a = Buffer.from(candidate);
    const b = Buffer.from(String(code));
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return current + w;
  }
  return null;
}

function generateSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function otpauthUrl(email, secret, issuer = 'SecureVault') {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(email)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

module.exports = { base32Encode, base32Decode, hotp, totpAt, verifyTotp, generateSecret, otpauthUrl };
