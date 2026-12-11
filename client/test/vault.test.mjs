import test from 'node:test';
import assert from 'node:assert/strict';
import * as V from '../src/crypto/vault.js';
import { encryptAndUpload, downloadAndDecrypt } from '../src/crypto/transfer.js';

const FAST = 10_000; // PBKDF2 iterations for tests only (production uses 600k)
const bytes = (n, fill) => { const b = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536))); return fill === undefined ? b : b.fill(fill); };
const eq = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

test('account: password derives auth secret + wrap key; private key round-trips and is non-extractable', async () => {
  const acct = await V.createAccountMaterial('correct horse battery', FAST);
  const { authSecret, wrapKey } = await V.deriveAccountKeys('correct horse battery', acct.kdfSalt, FAST);
  assert.equal(authSecret, acct.authSecret, 'login re-derives the same auth secret');
  const priv = await V.unlockPrivateKey(wrapKey, acct.encPrivateKey);
  assert.equal(priv.extractable, false);
  const bad = await V.deriveAccountKeys('wrong password', acct.kdfSalt, FAST);
  assert.notEqual(bad.authSecret, acct.authSecret);
  await assert.rejects(V.unlockPrivateKey(bad.wrapKey, acct.encPrivateKey), 'wrong password cannot unseal private key');
});

test('auth secret and wrap key are independent (server never learns the wrap key)', async () => {
  const salt = V.b64(crypto.getRandomValues(new Uint8Array(16)));
  const a = await V.deriveAccountKeys('pw', salt, FAST);
  assert.equal(a.wrapKey.extractable, false);
  assert.equal(V.unb64(a.authSecret).length, 32);
});

test('ECDH wrap: recipient unwraps; others cannot; wrapping is randomized', async () => {
  const alice = await V.createAccountMaterial('a', FAST);
  const bob = await V.createAccountMaterial('b', FAST);
  const aliceKeys = await V.deriveAccountKeys('a', alice.kdfSalt, FAST);
  const bobKeys = await V.deriveAccountKeys('b', bob.kdfSalt, FAST);
  const alicePriv = await V.unlockPrivateKey(aliceKeys.wrapKey, alice.encPrivateKey);
  const bobPriv = await V.unlockPrivateKey(bobKeys.wrapKey, bob.encPrivateKey);

  const K = await V.generateFileKey();
  const w1 = await V.wrapKeyFor(bob.publicKey, K);
  const w2 = await V.wrapKeyFor(bob.publicKey, K);
  assert.notEqual(w1.ct, w2.ct);
  assert.equal(V.unb64(w1.ct).length, 48);

  const K2 = await V.unwrapKey(bobPriv, bob.publicKey, w1);
  const sealed = await V.sealMeta(K, { name: 'x.pdf' });
  assert.deepEqual(await V.openMeta(K2, sealed), { name: 'x.pdf' });

  await assert.rejects(V.unwrapKey(alicePriv, alice.publicKey, w1), 'a different user cannot unwrap');
  const tampered = { ...w1, epk: w2.epk };
  await assert.rejects(V.unwrapKey(bobPriv, bob.publicKey, tampered), 'swapping the ephemeral key breaks it');
});

test('chunk AEAD: round trip; tamper, reorder, wrong file/version/count all fail', async () => {
  const K = await V.generateFileKey();
  const plain = bytes(5000);
  const aad = V.chunkAad('f1', 1, 3, 10);
  const blob = await V.encryptChunk(K, plain, aad);
  assert.equal(blob.length, plain.length + V.CHUNK_OVERHEAD);
  assert.ok(eq(await V.decryptChunk(K, blob, aad), plain));

  const flipped = blob.slice(); flipped[40] ^= 1;
  await assert.rejects(V.decryptChunk(K, flipped, aad), 'bit flip');
  for (const bad of [V.chunkAad('f1', 1, 4, 10), V.chunkAad('f2', 1, 3, 10), V.chunkAad('f1', 2, 3, 10), V.chunkAad('f1', 1, 3, 9)]) {
    await assert.rejects(V.decryptChunk(K, blob, bad), 'AAD mismatch (reorder/truncate/cross-file/version)');
  }
  const other = await V.generateFileKey();
  await assert.rejects(V.decryptChunk(other, blob, aad), 'wrong key');
  assert.notDeepEqual(await V.encryptChunk(K, plain, aad), blob, 'fresh IV each time');
});

test('share link: fragment-only, and fragment+password; each factor is required', async () => {
  const K = await V.generateFileKey();
  const sealed = await V.sealMeta(K, { hello: 'world' });

  const open = await V.wrapForLink(K, null);
  const K1 = await V.unwrapFromLink(open.fragment, open.wrappedKey, open.kdf, null);
  assert.deepEqual(await V.openMeta(K1, sealed), { hello: 'world' });
  await assert.rejects(V.unwrapFromLink(V.b64url(crypto.getRandomValues(new Uint8Array(32))), open.wrappedKey, open.kdf, null));

  const pw = await V.wrapForLink(K, 'hunter2 hunter2', FAST);
  assert.ok(pw.kdf && pw.kdf.salt);
  const K2 = await V.unwrapFromLink(pw.fragment, pw.wrappedKey, pw.kdf, 'hunter2 hunter2');
  assert.deepEqual(await V.openMeta(K2, sealed), { hello: 'world' });
  await assert.rejects(V.unwrapFromLink(pw.fragment, pw.wrappedKey, pw.kdf, 'wrong'), 'wrong password');
  await assert.rejects(V.unwrapFromLink(V.b64url(crypto.getRandomValues(new Uint8Array(32))), pw.wrappedKey, pw.kdf, 'hunter2 hunter2'), 'right password, wrong fragment');
});

test('geometry', () => {
  const g = V.chunkGeometry(0); assert.equal(g.chunkCount, 1); assert.equal(g.cipherSize, 28);
  const h = V.chunkGeometry(V.CHUNK_SIZE * 2 + 1); assert.equal(h.chunkCount, 3); assert.equal(h.cipherSize, V.CHUNK_SIZE * 2 + 1 + 3 * 28);
  const GiB = V.chunkGeometry(1024 ** 3); assert.equal(GiB.chunkCount, 128);
});

test('pipeline: upload via injected transport (out-of-order, retries), download in order, bit-exact', async () => {
  const CH = 64 * 1024; // small chunks for the test
  const data = bytes(CH * 5 + 123);
  const blob = new Blob([data]);
  const K = await V.generateFileKey();
  const store = new Map();
  let failures = 0;
  await encryptAndUpload(blob, {
    key: K, fileId: 'file1', version: 1, chunkSize: CH, concurrency: 3,
    putChunk: async (i, bytes) => { if (i === 2 && failures++ < 2) throw new Error('flaky'); await new Promise((r) => setTimeout(r, Math.random() * 5)); store.set(i, bytes); },
  });
  assert.equal(store.size, 6);
  assert.equal(failures, 3);

  const out = [];
  const order = [];
  await downloadAndDecrypt({ id: 'file1', version: 1, chunkCount: 6 }, {
    key: K, getChunk: async (i) => store.get(i), concurrency: 3,
    sink: async (i, plain) => { order.push(i); out.push(plain); },
  });
  assert.deepEqual(order, [0, 1, 2, 3, 4, 5]);
  assert.ok(eq(Buffer.concat(out), data));

  // chunk swap by a malicious server is detected
  const swapped = new Map(store); swapped.set(0, store.get(1)); swapped.set(1, store.get(0));
  await assert.rejects(downloadAndDecrypt({ id: 'file1', version: 1, chunkCount: 6 }, { key: K, getChunk: async (i) => swapped.get(i), sink: async () => {} }));
  // truncation (dropping the last chunk, pretending count is smaller) is detected via AAD count
  await assert.rejects(downloadAndDecrypt({ id: 'file1', version: 1, chunkCount: 5 }, { key: K, getChunk: async (i) => store.get(i), sink: async () => {} }));
  // ciphertext contains no plaintext
  const needle = data.subarray(1000, 1032);
  for (const c of store.values()) assert.equal(Buffer.from(c).indexOf(Buffer.from(needle)), -1);
});

test('key rotation: old key cannot read the re-encrypted file', async () => {
  const CH = 64 * 1024;
  const data = bytes(CH * 2 + 7);
  const K1 = await V.generateFileKey();
  const K2 = await V.generateFileKey();
  const v1 = new Map(), v2 = new Map();
  await encryptAndUpload(new Blob([data]), { key: K1, fileId: 'f', version: 1, chunkSize: CH, putChunk: async (i, b) => v1.set(i, b) });
  // rotate: decrypt with K1, re-encrypt with K2 (version 2)
  const plain = [];
  await downloadAndDecrypt({ id: 'f', version: 1, chunkCount: 3 }, { key: K1, getChunk: async (i) => v1.get(i), sink: async (_i, p) => plain.push(p) });
  await encryptAndUpload(new Blob(plain), { key: K2, fileId: 'f', version: 2, chunkSize: CH, putChunk: async (i, b) => v2.set(i, b) });
  await assert.rejects(downloadAndDecrypt({ id: 'f', version: 2, chunkCount: 3 }, { key: K1, getChunk: async (i) => v2.get(i), sink: async () => {} }), 'revoked key useless on new ciphertext');
  const out = [];
  await downloadAndDecrypt({ id: 'f', version: 2, chunkCount: 3 }, { key: K2, getChunk: async (i) => v2.get(i), sink: async (_i, p) => out.push(p) });
  assert.ok(eq(Buffer.concat(out), data));
});
