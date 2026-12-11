'use strict';
const crypto = require('crypto');
const config = require('../config');

/** AES-256-GCM box for server-side secrets at rest (TOTP seeds). Format: iv.tag.ct (base64). */
function seal(plain, key = config.mfaEncKey) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), ct].map((b) => b.toString('base64')).join('.');
}

function open(boxed, key = config.mfaEncKey) {
  const [iv, tag, ct] = boxed.split('.').map((s) => Buffer.from(s, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
}

module.exports = { seal, open };
