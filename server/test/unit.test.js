'use strict';
// Runs without MongoDB: TOTP vectors, audit hash-chain logic, secret box, local storage driver,
// and the HTTP auth gate (requests that must be rejected before any DB access).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { Readable } = require('stream');
const jwt = require('jsonwebtoken');

const config = require('../src/config');
const totp = require('../src/services/totp');
const secretbox = require('../src/services/secretbox');
const audit = require('../src/services/audit');
const LocalStorage = require('../src/storage/local');
const { buildApp } = require('../src/app');
const { signMfaPendingToken, signAccessToken, signDownloadGrant } = require('../src/middleware/auth');

test('TOTP matches RFC 6238 SHA-1 vectors and rejects stale/garbage codes', () => {
  const secret = totp.base32Encode(Buffer.from('12345678901234567890'));
  assert.equal(totp.hotp(totp.base32Decode(secret), Math.floor(59 / 30), 8), '94287082');
  assert.equal(totp.hotp(totp.base32Decode(secret), Math.floor(1111111109 / 30), 8), '07081804');
  assert.equal(totp.totpAt(secret, 59_000), '287082');
  assert.equal(totp.verifyTotp(secret, '287082', { now: 59_000 }), 1);
  assert.equal(totp.verifyTotp(secret, '287082', { now: 59_000 + 30_000 }), 1, 'one step of drift allowed');
  assert.equal(totp.verifyTotp(secret, '287082', { now: 59_000 + 120_000 }), null, 'stale code rejected');
  assert.equal(totp.verifyTotp(secret, 'abcdef', { now: 59_000 }), null);
  assert.equal(totp.base32Decode(totp.generateSecret()).length, 20);
});

test('secretbox round-trips and detects tampering', () => {
  const boxed = secretbox.seal('JBSWY3DPEHPK3PXP');
  assert.equal(secretbox.open(boxed), 'JBSWY3DPEHPK3PXP');
  const parts = boxed.split('.');
  parts[2] = Buffer.from(Buffer.from(parts[2], 'base64').map((b, i) => (i === 0 ? b ^ 1 : b))).toString('base64');
  assert.throws(() => secretbox.open(parts.join('.')));
});

test('audit hash chain: valid chain verifies; edit, delete, reorder, forged link all detected', () => {
  const mk = (n) => {
    const evs = []; let prev = audit.GENESIS;
    for (let seq = 0; seq < n; seq++) {
      const canonical = audit.canonicalize({ seq, ts: new Date(1700000000000 + seq * 1000), action: 'file.open', actorId: 'u1', actorType: 'user', detail: { seq } });
      const hash = audit.computeHash(prev, canonical);
      evs.push({ seq, canonical, prevHash: prev, hash }); prev = hash;
    }
    return evs;
  };
  const evs = mk(6);
  assert.deepEqual(audit.verifyEvents(evs), { ok: true, count: 6, head: evs[5].hash });
  const edited = structuredClone(evs); edited[2].canonical = edited[2].canonical.replace('file.open', 'file.noop');
  assert.equal(audit.verifyEvents(edited).brokenAt, 2);
  const deleted = evs.filter((e) => e.seq !== 3);
  assert.equal(audit.verifyEvents(deleted).reason, 'sequence gap');
  const reordered = [evs[0], evs[2], evs[1], ...evs.slice(3)];
  assert.equal(audit.verifyEvents(reordered).ok, false);
  const forged = structuredClone(evs); forged[4].canonical = forged[4].canonical.replace('file.open', 'x');
  forged[4].hash = audit.computeHash(forged[4].prevHash, forged[4].canonical); // attacker recomputes own hash...
  assert.equal(audit.verifyEvents(forged).brokenAt, 5, '...but the next event no longer links');
  assert.equal(audit.stableStringify({ b: 1, a: [2, { d: 1, c: 2 }] }), '{"a":[2,{"c":2,"d":1}],"b":1}');
});

test('local storage driver: parallel out-of-order chunks, size enforcement, ranged reads', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-'));
  const st = new LocalStorage(dir);
  const CH = 1000, count = 4, last = 357, cipherSize = CH * (count - 1) + last;
  const key = 'owner/file/v1.bin';
  const data = Buffer.alloc(cipherSize); for (let i = 0; i < data.length; i++) data[i] = (i * 31 + 7) & 255;
  await st.init({ storageKey: key });
  const put = (i) => {
    const slice = data.subarray(i * CH, Math.min((i + 1) * CH, cipherSize));
    return st.putChunk({ storageKey: key, index: i, chunkCipherSize: CH, stream: Readable.from([slice.subarray(0, 100), slice.subarray(100)]), length: slice.length });
  };
  await Promise.all([3, 0, 2, 1].map(put)); // out of order, concurrent
  await assert.rejects(st.putChunk({ storageKey: key, index: 1, chunkCipherSize: CH, stream: Readable.from([Buffer.alloc(1001)]), length: 1000 }), /larger/);
  await assert.rejects(st.putChunk({ storageKey: key, index: 1, chunkCipherSize: CH, stream: Readable.from([Buffer.alloc(10)]), length: 1000 }), /shorter/);
  await put(1); // retry after the failed attempts overwrites cleanly
  await st.complete({ storageKey: key, cipherSize });
  const read = async (i) => { const { stream, length } = st.getChunk({ storageKey: key, index: i, chunkCipherSize: CH, cipherSize }); const b = []; for await (const c of stream) b.push(c); const buf = Buffer.concat(b); assert.equal(buf.length, length); return buf; };
  assert.ok((await read(0)).equals(data.subarray(0, CH)));
  assert.ok((await read(3)).equals(data.subarray(3 * CH)));
  assert.ok(Buffer.concat([await read(0), await read(1), await read(2), await read(3)]).equals(data));
  assert.throws(() => st._p('../../etc/passwd'), /invalid storage key/);
  await st.remove(key);
  assert.equal(fs.existsSync(path.join(dir, key)), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('HTTP auth gate: no/invalid/wrong-scope JWT => 401 before touching the database', async () => {
  const app = buildApp();
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const id = '64b64b64b64b64b64b64b64b';
  const call = (method, url, { headers = {}, body } = {}) => fetch(base + url, { method, headers, body });
  try {
    assert.equal((await call('GET', '/api/health')).status, 200);

    // every protected route, anonymous => 401
    for (const [m, u] of [
      ['GET', '/api/files'], ['GET', `/api/files/${id}`], ['GET', `/api/files/${id}/chunks/0`], ['DELETE', `/api/files/${id}`],
      ['POST', '/api/files/init'], ['PUT', '/api/uploads/' + id + '/chunks/0'], ['POST', `/api/uploads/${id}/complete`],
      ['GET', `/api/files/${id}/acl`], ['POST', `/api/files/${id}/acl`], ['DELETE', `/api/files/${id}/acl/${id}`],
      ['POST', `/api/files/${id}/links`], ['GET', `/api/files/${id}/links`], ['POST', `/api/files/${id}/rotate/start`],
      ['GET', `/audit/${id}`], ['GET', `/api/audit/${id}`], ['GET', '/api/users/lookup?email=a@b.co'], ['POST', '/api/auth/mfa/setup'],
    ]) {
      const r = await call(m, u);
      assert.equal(r.status, 401, `${m} ${u} should be 401, got ${r.status}`);
    }

    const bearer = (t) => ({ authorization: `Bearer ${t}` });
    const fakeUser = { _id: id, email: 'x@y.co' };
    const forged = jwt.sign({ scope: 'access', mfa: true }, 'not-the-server-secret', { subject: id, algorithm: 'HS256' });
    const none = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url') + '.' + Buffer.from(JSON.stringify({ sub: id, scope: 'access' })).toString('base64url') + '.';
    const expired = jwt.sign({ scope: 'access' }, config.jwtSecret, { subject: id, expiresIn: -10 });
    for (const t of [forged, none, expired, signMfaPendingToken(fakeUser), signDownloadGrant({ linkId: id, fileId: id, version: 1 }), 'garbage']) {
      assert.equal((await call('GET', '/api/files', { headers: bearer(t) })).status, 401);
      assert.equal((await call('GET', `/audit/${id}`, { headers: bearer(t) })).status, 401);
    }
    // a valid token passes the gate (and would then hit the DB, so only check it is NOT a 401 on a no-DB route)
    const ok = await call('POST', '/api/files/init', { headers: { ...bearer(signAccessToken(fakeUser, { mfa: false })), 'content-type': 'application/json' }, body: '{}' });
    assert.equal(ok.status, 400, 'valid JWT reaches validation, which rejects the empty body');

    // login / register validation never reaches the DB with malformed input
    assert.equal((await call('POST', '/api/auth/register', { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'nope' }) })).status, 400);
    assert.equal((await call('POST', '/api/auth/login', { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'a@b.co', authSecret: 'short' }) })).status, 400);
    // malformed share token: rejected without a DB lookup
    assert.equal((await call('GET', '/api/links/short/info')).status, 404);
    assert.equal((await call('GET', '/api/nope')).status, 401);
    // security headers present
    const h = await call('GET', '/api/health');
    assert.ok(h.headers.get('x-content-type-options'));
    assert.equal(h.headers.get('x-powered-by'), null);
  } finally {
    server.close();
  }
});
