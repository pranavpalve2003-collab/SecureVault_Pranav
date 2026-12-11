// End-to-end: real Express app + real MongoDB + local-disk storage + the REAL client crypto code.
// Run:  MONGO_URI=mongodb://127.0.0.1:27017/securevault_e2e npm run test:e2e
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const MONGO = process.env.MONGO_URI;
const skip = MONGO ? false : 'set MONGO_URI to run the end-to-end suite';

const STORAGE = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-e2e-'));
process.env.LOCAL_STORAGE_DIR = STORAGE;
process.env.STORAGE_DRIVER = 'local';

const V = await import('../../client/src/crypto/vault.js');
const T = await import('../../client/src/crypto/transfer.js');

const ITER = 300_000;           // server minimum; production default is 600k
const CH = 64 * 1024;           // small chunks so the test exercises multipart logic quickly

let base, mongoose, models, server, totp;

test.before(async () => {
  if (skip) return;
  mongoose = require('mongoose');
  models = require('../src/models');
  totp = require('../src/services/totp');
  await mongoose.connect(MONGO);
  await mongoose.connection.dropDatabase();
  await Promise.all(Object.values(models).map((m) => m.init().catch(() => {})));
  const { buildApp } = require('../src/app');
  server = http.createServer(buildApp());
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(async () => {
  if (skip) return;
  server?.close();
  await mongoose?.disconnect();
  fs.rmSync(STORAGE, { recursive: true, force: true });
});

/* ------------------------------------------------------------ tiny API client */
async function api(method, url, { token, body, headers = {}, raw } = {}) {
  const h = { ...headers };
  if (token) h.authorization = `Bearer ${token}`;
  let payload = raw;
  if (body !== undefined) { h['content-type'] = 'application/json'; payload = JSON.stringify(body); }
  const r = await fetch(base + url, { method, headers: h, body: payload });
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json() : r.status === 200 && ct.includes('octet') ? new Uint8Array(await r.arrayBuffer()) : await r.text();
  return { status: r.status, data, headers: r.headers };
}
const ok = (r, want = 200) => { assert.equal(r.status, want, JSON.stringify(r.data)); return r.data; };

async function signup(email, password) {
  const m = await V.createAccountMaterial(password, ITER);
  ok(await api('POST', '/api/auth/register', { body: { email, ...m } }), 201);
  return login(email, password);
}
async function login(email, password) {
  const p = ok(await api('GET', `/api/auth/params?email=${encodeURIComponent(email)}`));
  const { authSecret, wrapKey } = await V.deriveAccountKeys(password, p.kdfSalt, p.kdfIterations);
  const r = await api('POST', '/api/auth/login', { body: { email, authSecret } });
  if (r.data.mfaRequired) return { email, password, mfaToken: r.data.mfaToken, wrapKey };
  const d = ok(r);
  const priv = await V.unlockPrivateKey(wrapKey, d.user.encPrivateKey);
  return { email, password, token: d.token, id: d.user.id, publicKey: d.user.publicKey, priv, wrapKey };
}

async function uploadFile(u, bytes, name = 'doc.bin') {
  const K = await V.generateFileKey();
  const g = V.chunkGeometry(bytes.length, CH);
  const init = ok(await api('POST', '/api/files/init', {
    token: u.token,
    body: { ...g, encMeta: await V.sealMeta(K, { name, size: bytes.length }), wrappedKey: await V.wrapKeyFor(u.publicKey, K) },
  }), 201);
  await T.encryptAndUpload(new Blob([bytes]), {
    key: K, fileId: init.fileId, version: 1, chunkSize: CH,
    putChunk: async (i, b) => { const r = await api('PUT', `/api/uploads/${init.uploadId}/chunks/${i}`, { token: u.token, raw: b, headers: { 'content-type': 'application/octet-stream' } }); assert.equal(r.status, 204, JSON.stringify(r.data)); },
  });
  ok(await api('POST', `/api/uploads/${init.uploadId}/complete`, { token: u.token }));
  return { fileId: init.fileId, K, g };
}

async function download(u, fileId) {
  const m = ok(await api('GET', `/api/files/${fileId}`, { token: u.token }));
  const K = await V.unwrapKey(u.priv, u.publicKey, m.wrappedKey);
  const out = [];
  await T.downloadAndDecrypt(m, {
    key: K,
    getChunk: async (i) => { const r = await api('GET', `/api/files/${fileId}/chunks/${i}`, { token: u.token }); if (r.status !== 200) throw Object.assign(new Error(`chunk ${r.status}`), { fatal: true }); return r.data; },
    sink: async (_i, p) => out.push(p),
  });
  return { bytes: Buffer.concat(out), K, manifest: m, meta: await V.openMeta(K, m.encMeta) };
}

const rnd = (n) => { const b = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536))); return b; };
const audit = async (u, fileId, q = '') => ok(await api('GET', `/audit/${fileId}${q}`, { token: u.token }));

/* ------------------------------------------------------------ the story */
const S = {}; // shared state across ordered sub-tests

test('1. zero-knowledge upload: server stores only ciphertext and never a raw key', { skip }, async () => {
  S.alice = await signup('alice@example.com', 'alice-password-123');
  S.bob = await signup('bob@example.com', 'bob-password-456');
  S.carol = await signup('carol@example.com', 'carol-password-789');
  S.data = rnd(CH * 3 + 4321);
  const up = await uploadFile(S.alice, S.data, 'secret-plan.pdf');
  S.fileId = up.fileId; S.K1 = up.K;

  // on-disk object is exactly the geometry, contains no plaintext, and decrypts only with K
  const f = await models.File.findById(S.fileId).lean();
  const disk = fs.readFileSync(path.join(STORAGE, f.current.storageKey));
  assert.equal(disk.length, up.g.cipherSize);
  assert.equal(disk.indexOf(Buffer.from(S.data.subarray(5000, 5064))), -1);
  // nothing in any collection can reveal the file key or the filename
  const dump = JSON.stringify(await Promise.all(Object.values(models).map((m) => m.find().lean())));
  assert.ok(!dump.includes('secret-plan.pdf'), 'file name is encrypted');
  const rawK = Buffer.from(await crypto.subtle.exportKey('raw', S.K1)).toString('base64');
  assert.ok(!dump.includes(rawK), 'raw file key never stored');

  const got = await download(S.alice, S.fileId);
  assert.ok(got.bytes.equals(Buffer.from(S.data)), 'bit-exact round trip');
  assert.equal(got.meta.name, 'secret-plan.pdf');
});

test('2. ACL: anonymous 401, stranger 403, viewer limited, owner-only operations enforced', { skip }, async () => {
  const { alice, bob, carol, fileId } = S;
  assert.equal((await api('GET', `/api/files/${fileId}`)).status, 401);
  assert.equal((await api('GET', `/api/files/${fileId}/chunks/0`)).status, 401);
  assert.equal((await api('GET', `/api/files/${fileId}/chunks/0`, { token: bob.token })).status, 403);
  assert.equal((await api('GET', `/api/files/${fileId}`, { token: carol.token })).status, 403);
  assert.equal((await api('GET', `/audit/${fileId}`, { token: bob.token })).status, 403);

  // alice shares with bob using bob's public key (fetched from the directory)
  const look = ok(await api('GET', '/api/users/lookup?email=bob@example.com', { token: alice.token }));
  assert.equal(look.publicKey, bob.publicKey);
  const mine = ok(await api('GET', '/api/files', { token: alice.token })).files[0];
  const K = await V.unwrapKey(alice.priv, alice.publicKey, mine.wrappedKey);
  ok(await api('POST', `/api/files/${fileId}/acl`, { token: alice.token, body: { userId: look.id, keyVersion: 1, wrappedKey: await V.wrapKeyFor(look.publicKey, K) } }), 201);

  const bobGot = await download(bob, fileId);
  assert.ok(bobGot.bytes.equals(Buffer.from(S.data)));
  S.bobK = bobGot.K;
  S.bobOldCipher = Buffer.concat(await Promise.all([0, 1, 2, 3].map(async (i) => Buffer.from(ok(await api('GET', `/api/files/${fileId}/chunks/${i}`, { token: bob.token }))))));

  // viewer cannot administer
  const carolLook = ok(await api('GET', '/api/users/lookup?email=carol@example.com', { token: bob.token }));
  assert.equal((await api('POST', `/api/files/${fileId}/acl`, { token: bob.token, body: { userId: carolLook.id, keyVersion: 1, wrappedKey: await V.wrapKeyFor(carolLook.publicKey, bobGot.K) } })).status, 403);
  assert.equal((await api('GET', `/api/files/${fileId}/acl`, { token: bob.token })).status, 403);
  assert.equal((await api('POST', `/api/files/${fileId}/links`, { token: bob.token, body: {} })).status, 403);
  assert.equal((await api('DELETE', `/api/files/${fileId}`, { token: bob.token })).status, 403);
  assert.equal((await api('POST', `/api/files/${fileId}/rotate/start`, { token: bob.token, body: {} })).status, 403);
  assert.equal((await api('GET', `/api/files/${fileId}/chunks/0`, { token: carol.token })).status, 403, 'carol still locked out');
});

test('3. ACL: expiring grants and per-grant MFA requirement', { skip }, async () => {
  const { alice, carol, fileId } = S;
  const look = ok(await api('GET', '/api/users/lookup?email=carol@example.com', { token: alice.token }));
  const K = await V.unwrapKey(alice.priv, alice.publicKey, ok(await api('GET', `/api/files/${fileId}`, { token: alice.token })).wrappedKey);
  // grant requiring MFA: a non-MFA session is refused
  ok(await api('POST', `/api/files/${fileId}/acl`, { token: alice.token, body: { userId: look.id, keyVersion: 1, requireMfa: true, wrappedKey: await V.wrapKeyFor(look.publicKey, K) } }), 201);
  assert.equal((await api('GET', `/api/files/${fileId}`, { token: carol.token })).status, 403);

  // carol enrols TOTP, then signs in with MFA
  const setup = ok(await api('POST', '/api/auth/mfa/setup', { token: carol.token }));
  const step0 = Date.now();
  ok(await api('POST', '/api/auth/mfa/enable', { token: carol.token, body: { code: totp.totpAt(setup.secret, step0) } }));
  const pending = await login(carol.email, carol.password);
  assert.ok(pending.mfaToken && !pending.token, 'password alone no longer yields a session');
  assert.equal((await api('POST', '/api/auth/mfa/verify', { body: { mfaToken: pending.mfaToken, code: '000000' } })).status, 401);
  // the code used to enrol cannot be replayed to log in
  assert.equal((await api('POST', '/api/auth/mfa/verify', { body: { mfaToken: pending.mfaToken, code: totp.totpAt(setup.secret, step0) } })).status, 401, 'TOTP replay blocked');
  const nextCode = totp.totpAt(setup.secret, step0 + 30_000);
  const v = ok(await api('POST', '/api/auth/mfa/verify', { body: { mfaToken: pending.mfaToken, code: nextCode } }));
  carol.mfaToken2 = v.token; carol.priv = await V.unlockPrivateKey(pending.wrapKey, v.user.encPrivateKey); carol.publicKey = v.user.publicKey; carol.id = v.user.id;
  assert.equal((await api('POST', '/api/auth/mfa/verify', { body: { mfaToken: pending.mfaToken, code: nextCode } })).status, 401, 'same code cannot be used twice');
  const mfaCarol = { ...carol, token: carol.mfaToken2 };
  const got = await download(mfaCarol, fileId);
  assert.ok(got.bytes.equals(Buffer.from(S.data)), 'MFA session is allowed');
  assert.equal((await api('GET', `/api/files/${fileId}`, { token: carol.token })).status, 403, 'old non-MFA token is still refused');

  // expiry: set the grant to the past directly in the DB and confirm it is refused
  await models.AclEntry.updateOne({ fileId, userId: look.id }, { $set: { expiresAt: new Date(Date.now() - 1000) } });
  assert.equal((await api('GET', `/api/files/${fileId}`, { token: mfaCarol.token })).status, 403);
  assert.equal(ok(await api('GET', '/api/files', { token: mfaCarol.token })).files.length, 0);
  ok(await api('DELETE', `/api/files/${fileId}/acl/${look.id}`, { token: alice.token })); // tidy; marks needsRotation
});

test('4. password-protected share link: fragment + password both required; limits and grants enforced', { skip }, async () => {
  const { alice, fileId } = S;
  // re-flag state: the previous test revoked carol, so rotate later; for now test links on v1
  const K = await V.unwrapKey(alice.priv, alice.publicKey, ok(await api('GET', `/api/files/${fileId}`, { token: alice.token })).wrappedKey);
  const w = await V.wrapForLink(K, 'open sesame!', ITER);
  const created = ok(await api('POST', `/api/files/${fileId}/links`, {
    token: alice.token, body: { keyVersion: 1, wrappedKey: w.wrappedKey, kdf: w.kdf, maxDownloads: 1 },
  }), 201);
  S.link = { ...created, fragment: w.fragment };

  // anonymous recipient
  const info = ok(await api('GET', `/api/links/${created.token}/info`));
  assert.equal(info.hasPassword, true);
  assert.equal((await api('GET', `/api/links/${created.token}/chunks/0`)).status, 401, 'chunks need a grant from /open');
  const open = ok(await api('POST', `/api/links/${created.token}/open`));
  assert.equal((await api('GET', `/api/links/${created.token}/chunks/0`, { headers: { 'x-download-grant': 'bogus' } })).status, 401);
  await assert.rejects(V.unwrapFromLink(w.fragment, open.wrappedKey, open.kdf, 'wrong password'));
  await assert.rejects(V.unwrapFromLink('A'.repeat(43), open.wrappedKey, open.kdf, 'open sesame!'));
  const LK = await V.unwrapFromLink(w.fragment, open.wrappedKey, open.kdf, 'open sesame!');
  const out = [];
  await T.downloadAndDecrypt(open, {
    key: LK, sink: async (_i, p) => out.push(p),
    getChunk: async (i) => { const r = await api('GET', `/api/links/${created.token}/chunks/${i}`, { headers: { 'x-download-grant': open.grant } }); assert.equal(r.status, 200); return r.data; },
  });
  assert.ok(Buffer.concat(out).equals(Buffer.from(S.data)), 'link recipient decrypts client-side');
  assert.equal((await api('POST', `/api/links/${created.token}/open`)).status, 404, 'maxDownloads=1 enforced');
  assert.equal((await api('GET', `/api/links/${'x'.repeat(43)}/info`)).status, 404);

  // a link that requires MFA refuses anonymous openers
  const w2 = await V.wrapForLink(K, null);
  const mfaLink = ok(await api('POST', `/api/files/${fileId}/links`, { token: alice.token, body: { keyVersion: 1, wrappedKey: w2.wrappedKey, requireMfa: true } }), 201);
  assert.equal((await api('POST', `/api/links/${mfaLink.token}/open`)).status, 401);
  assert.equal((await api('POST', `/api/links/${mfaLink.token}/open`, { token: S.bob.token })).status, 401, 'non-MFA JWT is not enough');

  // owner can revoke instantly
  const live = ok(await api('POST', `/api/files/${fileId}/links`, { token: alice.token, body: { keyVersion: 1, wrappedKey: w2.wrappedKey } }), 201);
  assert.equal((await api('GET', `/api/links/${live.token}/info`)).status, 200);
  assert.equal((await api('DELETE', `/api/files/${fileId}/links/${live.linkId}`, { token: alice.token })).status, 204);
  assert.equal((await api('GET', `/api/links/${live.token}/info`)).status, 404);
  assert.equal(ok(await api('GET', `/api/files/${fileId}/links`, { token: alice.token })).links.length, 3);
  S.liveLinkForCascade = ok(await api('POST', `/api/files/${fileId}/links`, { token: alice.token, body: { keyVersion: 1, wrappedKey: w2.wrappedKey } }), 201);
});

test('5. revocation cascades: grant removed, links revoked, rotation re-keys the file, old key is useless', { skip }, async () => {
  const { alice, bob, fileId } = S;
  const r = ok(await api('DELETE', `/api/files/${fileId}/acl/${bob.id}`, { token: alice.token }));
  assert.equal(r.rotationRecommended, true);
  assert.equal((await api('GET', `/api/links/${S.liveLinkForCascade.token}/info`)).status, 404, 'links cascade-revoked');
  // immediate server-side denial
  assert.equal((await api('GET', `/api/files/${fileId}`, { token: bob.token })).status, 403);
  assert.equal((await api('GET', `/api/files/${fileId}/chunks/0`, { token: bob.token })).status, 403);
  assert.equal(ok(await api('GET', '/api/files', { token: bob.token })).files.length, 0);
  assert.equal(ok(await api('GET', `/api/files/${fileId}/acl`, { token: alice.token })).needsRotation, true);

  // Honest limitation: a revoked user who kept the key + a ciphertext copy can still read THAT copy.
  const g = V.chunkGeometry(S.data.length, CH);
  const stale = [];
  await T.downloadAndDecrypt({ id: fileId, version: 1, chunkCount: g.chunkCount }, {
    key: S.bobK, sink: async (_i, p) => stale.push(p),
    getChunk: async (i) => S.bobOldCipher.subarray(i * g.chunkCipherSize, Math.min((i + 1) * g.chunkCipherSize, g.cipherSize)),
  });
  assert.ok(Buffer.concat(stale).equals(Buffer.from(S.data)), 'old copy remains readable by whoever kept K1 (inherent to any E2E design)');

  // Rotation: owner re-encrypts under a fresh key; only the owner's new wrap exists.
  const f1 = await models.File.findById(fileId).lean();
  const oldPath = path.join(STORAGE, f1.current.storageKey);
  assert.ok(fs.existsSync(oldPath));
  const cur = await download(alice, fileId);
  const K2 = await V.generateFileKey();
  const start = ok(await api('POST', `/api/files/${fileId}/rotate/start`, { token: alice.token, body: g }), 201);
  assert.equal(start.version, 2);
  await T.encryptAndUpload(new Blob([cur.bytes]), {
    key: K2, fileId, version: 2, chunkSize: CH,
    putChunk: async (i, b) => assert.equal((await api('PUT', `/api/uploads/${start.uploadId}/chunks/${i}`, { token: alice.token, raw: b, headers: { 'content-type': 'application/octet-stream' } })).status, 204),
  });
  const encMeta = await V.sealMeta(K2, cur.meta);
  // commit with a wrong principal set is refused (ACL consistency)
  assert.equal((await api('POST', `/api/files/${fileId}/rotate/commit`, { token: alice.token, body: { uploadId: start.uploadId, encMeta, wrappedKeys: [] } })).status, 409);
  ok(await api('POST', `/api/files/${fileId}/rotate/commit`, {
    token: alice.token, body: { uploadId: start.uploadId, encMeta, wrappedKeys: [{ userId: alice.id, wrappedKey: await V.wrapKeyFor(alice.publicKey, K2) }] },
  }));
  assert.ok(!fs.existsSync(oldPath), 'old ciphertext object deleted');

  const after = await download(alice, fileId);
  assert.ok(after.bytes.equals(Buffer.from(S.data)));
  assert.equal(after.manifest.version, 2);
  assert.equal(ok(await api('GET', `/api/files/${fileId}/acl`, { token: alice.token })).needsRotation, false);
  // the revoked user's retained key cannot open the new ciphertext
  const newCipher = Buffer.from(ok(await api('GET', `/api/files/${fileId}/chunks/0`, { token: alice.token })));
  await assert.rejects(V.decryptChunk(S.bobK, newCipher, V.chunkAad(fileId, 2, 0, g.chunkCount)));
  await assert.rejects(V.decryptChunk(S.bobK, newCipher, V.chunkAad(fileId, 1, 0, g.chunkCount)));
});

test('6. upload integrity: wrong sizes rejected, incomplete uploads cannot be finalised, resume works', { skip }, async () => {
  const { alice, bob } = S;
  const K = await V.generateFileKey();
  const bytes = rnd(CH * 2 + 10);
  const g = V.chunkGeometry(bytes.length, CH);
  const init = ok(await api('POST', '/api/files/init', { token: alice.token, body: { ...g, encMeta: await V.sealMeta(K, { n: 1 }), wrappedKey: await V.wrapKeyFor(alice.publicKey, K) } }), 201);
  const put = (i, b, token = alice.token) => api('PUT', `/api/uploads/${init.uploadId}/chunks/${i}`, { token, raw: b, headers: { 'content-type': 'application/octet-stream' } });
  assert.equal((await put(0, new Uint8Array(100))).status, 400, 'wrong length');
  assert.equal((await put(7, new Uint8Array(g.chunkCipherSize))).status, 400, 'index out of range');
  assert.equal((await put(0, new Uint8Array(g.chunkCipherSize), bob.token)).status, 403, "other users can't write to my upload");
  assert.equal((await put(0, new Uint8Array(g.chunkCipherSize), null)).status, 401);
  await T.encryptAndUpload(new Blob([bytes]), { key: K, fileId: init.fileId, version: 1, chunkSize: CH, skip: new Set([1]), putChunk: async (i, b) => assert.equal((await put(i, b)).status, 204) });
  const c = await api('POST', `/api/uploads/${init.uploadId}/complete`, { token: alice.token });
  assert.equal(c.status, 409); assert.deepEqual(c.data.missing, [1]);
  assert.deepEqual(ok(await api('GET', `/api/uploads/${init.uploadId}`, { token: alice.token })).received, [0, 2]);
  // resume: upload only the missing chunk
  const plain1 = bytes.subarray(CH, 2 * CH);
  assert.equal((await put(1, await V.encryptChunk(K, plain1, V.chunkAad(init.fileId, 1, 1, g.chunkCount)))).status, 204);
  ok(await api('POST', `/api/uploads/${init.uploadId}/complete`, { token: alice.token }));
  assert.equal((await api('POST', `/api/uploads/${init.uploadId}/complete`, { token: alice.token })).status, 404, 'cannot finalise twice');
  const got = await download(alice, init.fileId);
  assert.ok(got.bytes.equals(Buffer.from(bytes)));
  // bad geometry rejected at init
  assert.equal((await api('POST', '/api/files/init', { token: alice.token, body: { ...g, cipherSize: g.cipherSize + 2 * CH, encMeta: await V.sealMeta(K, {}), wrappedKey: await V.wrapKeyFor(alice.publicKey, K) } })).status, 400);
  S.file2 = init.fileId;
});

test('7. audit trail: complete, owner-only, hash-chained and tamper-evident', { skip }, async () => {
  const { alice, bob, fileId } = S;
  const a = await audit(alice, fileId, '?verify=1&limit=200');
  assert.equal(a.chain.ok, true, JSON.stringify(a.chain));
  const actions = new Set(a.events.map((e) => e.action));
  for (const need of ['file.create', 'file.open', 'file.download.start', 'file.download.end', 'access.denied', 'acl.grant', 'acl.revoke', 'link.create', 'link.open', 'link.revoke', 'file.rotate']) {
    assert.ok(actions.has(need), `audit has ${need}`);
  }
  const denied = a.events.filter((e) => e.action === 'access.denied');
  assert.ok(denied.some((e) => e.actorEmail === 'bob@example.com'), 'denied attempts are attributed');
  assert.ok(a.events.every((e) => e.ip), 'ip recorded');
  assert.equal((await api('GET', `/api/audit/${fileId}`, { token: bob.token })).status, 403);
  assert.equal((await api('GET', `/api/audit/${fileId}`)).status, 401);

  // tamper with history directly in the database -> chain verification fails
  const target = await models.AuditEvent.findOne({ fileId, action: 'acl.grant' });
  await models.AuditEvent.updateOne({ _id: target._id }, { $set: { canonical: target.canonical.replace('viewer', 'owner') } });
  const bad = await audit(alice, fileId, '?verify=1');
  assert.equal(bad.chain.ok, false);
  assert.equal(bad.chain.brokenAt, target.seq);
  await models.AuditEvent.updateOne({ _id: target._id }, { $set: { canonical: target.canonical } });
  // deleting an event is also detected
  const victim = await models.AuditEvent.findOne({ fileId, seq: 3 });
  await models.AuditEvent.deleteOne({ _id: victim._id });
  assert.equal((await audit(alice, fileId, '?verify=1')).chain.ok, false);
  await models.AuditEvent.create(victim.toObject());
  assert.equal((await audit(alice, fileId, '?verify=1')).chain.ok, true, 'restored chain verifies again');
});

test('8. concurrent access keeps the audit chain linear', { skip }, async () => {
  const { alice, file2 } = S;
  await Promise.all(Array.from({ length: 25 }, () => api('GET', `/api/files/${file2}`, { token: alice.token })));
  const a = await audit(alice, file2, '?verify=1');
  assert.equal(a.chain.ok, true, JSON.stringify(a.chain));
  assert.ok(a.chain.count >= 26);
});

test('9. login hardening: no enumeration, lockout, wrong password', { skip }, async () => {
  const p1 = ok(await api('GET', '/api/auth/params?email=alice@example.com'));
  const p2 = ok(await api('GET', '/api/auth/params?email=ghost@example.com'));
  assert.ok(p1.kdfSalt && p2.kdfSalt && p2.kdfIterations === 600000);
  assert.deepEqual(ok(await api('GET', '/api/auth/params?email=ghost@example.com')), p2, 'fake salt is stable');
  const bad = V.b64(rnd(32));
  for (let i = 0; i < 5; i++) assert.equal((await api('POST', '/api/auth/login', { body: { email: 'bob@example.com', authSecret: bad } })).status, 401);
  assert.equal((await api('POST', '/api/auth/login', { body: { email: 'bob@example.com', authSecret: bad } })).status, 429, 'locked after 5 failures');
  assert.equal((await api('POST', '/api/auth/register', { body: { email: 'alice@example.com', ...(await V.createAccountMaterial('x', ITER)) } })).status, 409);
});

test('10. delete cascades: storage object, grants and links removed; audit retained', { skip }, async () => {
  const { alice, fileId } = S;
  const f = await models.File.findById(fileId).lean();
  assert.equal((await api('DELETE', `/api/files/${fileId}`, { token: alice.token })).status, 204);
  assert.ok(!fs.existsSync(path.join(STORAGE, f.current.storageKey)));
  assert.equal(await models.AclEntry.countDocuments({ fileId }), 0);
  assert.equal(await models.ShareLink.countDocuments({ fileId }), 0);
  assert.equal((await api('GET', `/api/files/${fileId}`, { token: alice.token })).status, 404);
  assert.ok((await models.AuditEvent.countDocuments({ fileId })) > 10, 'audit history survives deletion');
});

test('11. audit tail deletion is detected via the checkpoint and stays detected', { skip }, async () => {
  const { alice, file2 } = S;
  assert.equal((await audit(alice, file2, '?verify=1')).chain.ok, true);
  const tip = await models.AuditEvent.findOne({ fileId: file2 }).sort({ seq: -1 });
  await models.AuditEvent.deleteOne({ _id: tip._id });          // attacker drops the newest record
  const first = await audit(alice, file2, '?verify=1');
  assert.equal(first.chain.ok, false, 'missing tail event noticed');
  assert.match(first.chain.reason, /missing from the end/);
  const second = await audit(alice, file2, '?verify=1');         // the chain has since grown past the gap
  assert.equal(second.chain.ok, false, 'tampering is not "healed" by later appends');
});
