'use strict';
const express = require('express');
const mongoose = require('mongoose');
const config = require('../config');
const { File, AclEntry, Upload, UploadPart, ShareLink, User } = require('../models');
const { HttpError, requireAuth } = require('../middleware/auth');
const { authorizeFile, oid } = require('../services/access');
const { logEvent } = require('../services/audit');
const { getStorage } = require('../storage');
const v = require('../services/validate');

const CHUNK_OVERHEAD = 28; // 12-byte IV + 16-byte GCM tag
const router = express.Router();
router.use(requireAuth);

function validateGeometry(b) {
  const L = config.limits;
  const chunkCount = v.int(b.chunkCount, 'chunkCount', { min: 1, max: 10000 });
  const chunkCipherSize = v.int(b.chunkCipherSize, 'chunkCipherSize', { min: L.minChunkCipherBytes, max: L.maxChunkCipherBytes });
  const cipherSize = v.int(b.cipherSize, 'cipherSize', { min: CHUNK_OVERHEAD, max: L.maxFileBytes });
  const last = cipherSize - (chunkCount - 1) * chunkCipherSize;
  if (last < CHUNK_OVERHEAD || last > chunkCipherSize) v.bad('cipherSize inconsistent with chunk geometry');
  if (config.storage.driver === 's3' && chunkCount > 1 && chunkCipherSize < L.s3MinPartBytes) {
    v.bad('chunkCipherSize must be >= 5 MiB for S3 multipart');
  }
  return { chunkCount, chunkCipherSize, cipherSize };
}

const expectedChunkLen = (g, index) =>
  index === g.chunkCount - 1 ? g.cipherSize - (g.chunkCount - 1) * g.chunkCipherSize : g.chunkCipherSize;

function parseIndex(raw, chunkCount) {
  const i = Number(raw);
  if (!Number.isInteger(i) || i < 0 || i >= chunkCount) throw new HttpError(400, 'Chunk index out of range');
  return i;
}

/* ------------------------------------------------------------------ upload lifecycle */

router.post('/files/init', async (req, res) => {
  const b = req.body || {};
  const geo = validateGeometry(b);
  const encMeta = v.sealed(b.encMeta, 'encMeta');
  const wrappedKey = v.wrapped(b.wrappedKey, 'wrappedKey');
  const ownerId = new mongoose.Types.ObjectId(req.user.id);
  const fileId = new mongoose.Types.ObjectId();
  const storageKey = `${ownerId}/${fileId}/v1.bin`;
  const storage = getStorage();

  const state = await storage.init({ storageKey, ...geo });
  try {
    await File.create({
      _id: fileId, ownerId, encMeta, status: 'uploading',
      current: { version: 1, storageKey, ...geo },
    });
    await AclEntry.create({ ownerId, fileId, userId: ownerId, role: 'owner', keyVersion: 1, wrappedKey, grantedBy: ownerId });
    const up = await Upload.create({ ownerId, fileId, kind: 'initial', version: 1, storageKey, s3UploadId: state.s3UploadId, ...geo });
    res.status(201).json({ fileId: String(fileId), uploadId: String(up._id), version: 1 });
  } catch (e) {
    await storage.abort({ storageKey, s3UploadId: state.s3UploadId }).catch(() => {});
    await File.deleteOne({ _id: fileId });
    await AclEntry.deleteMany({ fileId });
    throw e;
  }
});

async function loadUpload(req, uploadId) {
  const up = await Upload.findOne({ _id: oid(uploadId, 'upload id'), status: 'open' });
  if (!up) throw new HttpError(404, 'Upload not found');
  if (String(up.ownerId) !== req.user.id) {
    await logEvent(req, up.fileId, 'access.denied', { actorId: req.user.id, detail: { reason: 'upload not owned', route: 'uploads' } });
    throw new HttpError(403, 'Forbidden');
  }
  return up;
}

const loadParts = (up) => UploadPart.find({ uploadId: up._id }).sort({ i: 1 }).lean();

router.get('/uploads/:uploadId', async (req, res) => {
  const up = await loadUpload(req, req.params.uploadId);
  const parts = await loadParts(up);
  res.json({ chunkCount: up.chunkCount, received: parts.map((p) => p.i) });
});

/** Streams one encrypted chunk straight into storage (no buffering, no body parser). */
router.put('/uploads/:uploadId/chunks/:index', async (req, res) => {
  const up = await loadUpload(req, req.params.uploadId);
  const index = parseIndex(req.params.index, up.chunkCount);
  const expected = expectedChunkLen(up, index);
  const declared = Number(req.get('content-length'));
  if (!Number.isInteger(declared)) throw new HttpError(411, 'Content-Length required');
  if (declared !== expected) throw new HttpError(400, `Chunk must be exactly ${expected} bytes`);

  let result;
  try {
    result = await getStorage().putChunk({
      storageKey: up.storageKey, s3UploadId: up.s3UploadId, index,
      chunkCipherSize: up.chunkCipherSize, stream: req, length: expected,
    });
  } catch (e) {
    throw new HttpError(400, `Chunk upload failed: ${e.message}`);
  }
  await UploadPart.updateOne(
    { ownerId: up.ownerId, uploadId: up._id, i: index },
    { $set: { etag: result.etag || null } },
    { upsert: true }
  );
  res.status(204).end();
});

/** Throws 409 listing missing chunks; otherwise returns the receipts (needed for S3 CompleteMultipartUpload). */
async function assertAllChunks(up) {
  const parts = await loadParts(up);
  const have = new Set(parts.map((p) => p.i));
  const missing = [];
  for (let i = 0; i < up.chunkCount; i++) if (!have.has(i)) missing.push(i);
  if (missing.length) throw new HttpError(409, 'Missing chunks', { missing: missing.slice(0, 100), missingCount: missing.length });
  return parts;
}

router.post('/uploads/:uploadId/complete', async (req, res) => {
  const up = await loadUpload(req, req.params.uploadId);
  if (up.kind !== 'initial') throw new HttpError(400, 'Use rotate/commit for rotation uploads');
  const parts = await assertAllChunks(up);
  const claimed = await Upload.updateOne({ _id: up._id, status: 'open' }, { $set: { status: 'completed' } });
  if (claimed.modifiedCount !== 1) throw new HttpError(409, 'Upload already completed');
  try {
    await getStorage().complete({ storageKey: up.storageKey, s3UploadId: up.s3UploadId, parts, cipherSize: up.cipherSize });
  } catch (e) {
    await Upload.updateOne({ _id: up._id }, { $set: { status: 'open' } });
    throw new HttpError(500, `Could not finalise upload: ${e.message}`);
  }
  await File.updateOne({ _id: up.fileId }, { $set: { status: 'ready' } });
  await logEvent(req, up.fileId, 'file.create', {
    actorId: req.user.id, detail: { cipherSize: up.cipherSize, chunks: up.chunkCount, version: 1 },
  });
  res.json({ fileId: String(up.fileId) });
});

/* ------------------------------------------------------------------ listing & download */

router.get('/files', async (req, res) => {
  const entries = await AclEntry.find({
    userId: req.user.id,
    $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }],
  }).lean();
  const files = await File.find({ _id: { $in: entries.map((e) => e.fileId) }, status: 'ready' }).lean();
  const byId = new Map(files.map((f) => [String(f._id), f]));
  const owners = await User.find({ _id: { $in: [...new Set(files.map((f) => String(f.ownerId)))] } }).select('email').lean();
  const emailOf = new Map(owners.map((o) => [String(o._id), o.email]));
  const out = [];
  for (const e of entries) {
    const f = byId.get(String(e.fileId));
    if (!f) continue;
    out.push({
      id: String(f._id),
      role: e.role,
      ownerEmail: emailOf.get(String(f.ownerId)),
      encMeta: f.encMeta,
      wrappedKey: e.wrappedKey,
      keyVersion: e.keyVersion,
      fileVersion: f.current.version,
      cipherSize: f.current.cipherSize,
      requireMfa: e.requireMfa,
      needsRotation: e.role === 'owner' ? f.needsRotation : undefined,
      createdAt: f.createdAt,
    });
  }
  out.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json({ files: out });
});

router.get('/files/:id', async (req, res) => {
  const { file, acl } = await authorizeFile(req, req.params.id);
  if (acl.keyVersion !== file.current.version) {
    res.set('Retry-After', '2');
    throw new HttpError(409, 'Key rotation in progress, retry shortly');
  }
  await logEvent(req, file._id, 'file.open', { actorId: req.user.id, detail: { role: acl.role, version: file.current.version } });
  const c = file.current;
  res.json({
    id: String(file._id), role: acl.role, version: c.version, chunkCount: c.chunkCount,
    chunkCipherSize: c.chunkCipherSize, cipherSize: c.cipherSize,
    encMeta: file.encMeta, wrappedKey: acl.wrappedKey,
    needsRotation: acl.role === 'owner' ? file.needsRotation : undefined,
  });
});

router.get('/files/:id/chunks/:index', async (req, res) => {
  const { file, acl } = await authorizeFile(req, req.params.id);
  const c = file.current;
  if (acl.keyVersion !== c.version) throw new HttpError(409, 'Key rotation in progress, retry shortly');
  const index = parseIndex(req.params.index, c.chunkCount);
  if (index === 0) await logEvent(req, file._id, 'file.download.start', { actorId: req.user.id, detail: { version: c.version } });
  if (index === c.chunkCount - 1) await logEvent(req, file._id, 'file.download.end', { actorId: req.user.id, detail: { version: c.version } });
  const { stream, length } = await getStorage().getChunk({
    storageKey: c.storageKey, index, chunkCipherSize: c.chunkCipherSize, cipherSize: c.cipherSize,
  });
  res.set({ 'Content-Type': 'application/octet-stream', 'Content-Length': String(length), 'Cache-Control': 'no-store', 'X-Key-Version': String(c.version) });
  stream.on('error', (e) => { console.error('[chunk read]', e.message); res.destroy(e); });
  stream.pipe(res);
});

router.delete('/files/:id', async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner', allowStatuses: ['ready', 'uploading'] });
  const storage = getStorage();
  const open = await Upload.find({ fileId: file._id, status: 'open' });
  for (const u of open) await storage.abort({ storageKey: u.storageKey, s3UploadId: u.s3UploadId }).catch(() => {});
  await Upload.updateMany({ fileId: file._id, status: 'open' }, { $set: { status: 'aborted' } });
  await storage.remove(file.current.storageKey).catch(() => {});
  await File.updateOne({ _id: file._id }, { $set: { status: 'deleted', deletedAt: new Date() } });
  const acl = await AclEntry.deleteMany({ fileId: file._id });
  const links = await ShareLink.deleteMany({ fileId: file._id });
  await logEvent(req, file._id, 'file.delete', { actorId: req.user.id, detail: { aclRemoved: acl.deletedCount, linksRemoved: links.deletedCount } });
  res.status(204).end();
});

/* ------------------------------------------------------------------ ACL management */

router.get('/files/:id/acl', async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const entries = await AclEntry.find({ fileId: file._id }).lean();
  const us = await User.find({ _id: { $in: entries.map((e) => e.userId) } }).select('email').lean();
  const emailOf = new Map(us.map((u) => [String(u._id), u.email]));
  res.json({
    needsRotation: file.needsRotation, version: file.current.version,
    entries: entries.map((e) => ({
      userId: String(e.userId), email: emailOf.get(String(e.userId)), role: e.role, keyVersion: e.keyVersion,
      requireMfa: e.requireMfa, expiresAt: e.expiresAt, createdAt: e.createdAt,
    })),
  });
});

router.post('/files/:id/acl', async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const b = req.body || {};
  const recipientId = oid(b.userId, 'user id');
  if (String(recipientId) === req.user.id) throw new HttpError(400, 'You already own this file');
  if (!(await User.exists({ _id: recipientId }))) throw new HttpError(404, 'No such user');
  const wrappedKey = v.wrapped(b.wrappedKey, 'wrappedKey');
  if (b.keyVersion !== file.current.version) throw new HttpError(409, 'Key version changed; re-wrap and retry', { currentVersion: file.current.version });
  let expiresAt;
  if (b.expiresAt) {
    expiresAt = new Date(b.expiresAt);
    if (Number.isNaN(expiresAt.getTime()) || expiresAt <= new Date()) v.bad('expiresAt must be in the future');
  }
  const doc = {
    ownerId: file.ownerId, fileId: file._id, userId: recipientId, role: 'viewer',
    keyVersion: file.current.version, wrappedKey, requireMfa: !!b.requireMfa, expiresAt, grantedBy: req.user.id,
  };
  await AclEntry.findOneAndUpdate({ fileId: file._id, userId: recipientId, role: 'viewer' }, doc, { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true });
  await logEvent(req, file._id, 'acl.grant', {
    actorId: req.user.id, detail: { to: String(recipientId), role: 'viewer', requireMfa: !!b.requireMfa, expiresAt: expiresAt || null },
  });
  res.status(201).json({ ok: true });
});

/** Revocation: removes the grant immediately and cascades to share links; flags the key as exposed. */
router.delete('/files/:id/acl/:userId', async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const target = oid(req.params.userId, 'user id');
  const del = await AclEntry.deleteOne({ fileId: file._id, userId: target, role: { $ne: 'owner' } });
  if (!del.deletedCount) throw new HttpError(404, 'No such viewer grant');
  let linksRevoked = 0;
  if (req.query.cascadeLinks !== 'false') {
    const r = await ShareLink.updateMany({ fileId: file._id, revokedAt: null }, { $set: { revokedAt: new Date() } });
    linksRevoked = r.modifiedCount;
  }
  await File.updateOne({ _id: file._id }, { $set: { needsRotation: true } });
  await logEvent(req, file._id, 'acl.revoke', { actorId: req.user.id, detail: { from: String(target), linksRevoked, rotationRecommended: true } });
  res.json({ ok: true, linksRevoked, rotationRecommended: true });
});

/* ------------------------------------------------------------------ key rotation */

router.post('/files/:id/rotate/start', async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const geo = validateGeometry(req.body || {});
  const storage = getStorage();
  const stale = await Upload.find({ fileId: file._id, kind: 'rotation', status: 'open' });
  for (const u of stale) await storage.abort({ storageKey: u.storageKey, s3UploadId: u.s3UploadId }).catch(() => {});
  await Upload.updateMany({ fileId: file._id, kind: 'rotation', status: 'open' }, { $set: { status: 'aborted' } });
  const version = file.current.version + 1;
  const storageKey = `${file.ownerId}/${file._id}/v${version}.bin`;
  const state = await storage.init({ storageKey, ...geo });
  const up = await Upload.create({ ownerId: file.ownerId, fileId: file._id, kind: 'rotation', version, storageKey, s3UploadId: state.s3UploadId, ...geo });
  res.status(201).json({ uploadId: String(up._id), version });
});

router.post('/files/:id/rotate/commit', async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const b = req.body || {};
  const up = await loadUpload(req, b.uploadId);
  if (up.kind !== 'rotation' || String(up.fileId) !== String(file._id)) throw new HttpError(400, 'Not a rotation upload for this file');
  const oldVersion = file.current.version;
  if (up.version !== oldVersion + 1) throw new HttpError(409, 'File changed since rotation started');
  const parts = await assertAllChunks(up);
  const encMeta = v.sealed(b.encMeta, 'encMeta');

  // The new key must be wrapped for exactly the current set of principals.
  if (!Array.isArray(b.wrappedKeys)) v.bad('wrappedKeys required');
  const entries = await AclEntry.find({ fileId: file._id }).lean();
  const want = new Set(entries.map((e) => String(e.userId)));
  const got = new Map();
  for (const w of b.wrappedKeys) {
    const id = String(oid(w.userId, 'user id'));
    if (got.has(id)) v.bad('duplicate userId in wrappedKeys');
    got.set(id, v.wrapped(w.wrappedKey, 'wrappedKey'));
  }
  if (got.size !== want.size || [...want].some((id) => !got.has(id))) {
    throw new HttpError(409, 'ACL changed during rotation; recompute wrapped keys and retry');
  }

  const claimed = await Upload.updateOne({ _id: up._id, status: 'open' }, { $set: { status: 'completed' } });
  if (claimed.modifiedCount !== 1) throw new HttpError(409, 'Rotation already committed');
  const storage = getStorage();
  try {
    await storage.complete({ storageKey: up.storageKey, s3UploadId: up.s3UploadId, parts, cipherSize: up.cipherSize });
  } catch (e) {
    await Upload.updateOne({ _id: up._id }, { $set: { status: 'open' } });
    throw new HttpError(500, `Could not finalise rotation: ${e.message}`);
  }

  const swapped = await File.updateOne(
    { _id: file._id, 'current.version': oldVersion },
    { $set: {
      current: { version: up.version, storageKey: up.storageKey, chunkCount: up.chunkCount, chunkCipherSize: up.chunkCipherSize, cipherSize: up.cipherSize },
      encMeta, needsRotation: false,
    } }
  );
  if (swapped.modifiedCount !== 1) throw new HttpError(409, 'File changed during commit');
  await AclEntry.bulkWrite([...got].map(([userId, wrappedKey]) => ({
    updateOne: { filter: { fileId: file._id, userId }, update: { $set: { wrappedKey, keyVersion: up.version } } },
  })));
  // Old links wrap the old key and are now useless; remove them so nothing dangles.
  const links = await ShareLink.deleteMany({ fileId: file._id });
  await storage.remove(file.current.storageKey).catch((e) => console.error('[rotate] old object cleanup failed', e.message));
  await logEvent(req, file._id, 'file.rotate', {
    actorId: req.user.id, detail: { fromVersion: oldVersion, toVersion: up.version, principals: got.size, linksRemoved: links.deletedCount },
  });
  res.json({ version: up.version, linksRemoved: links.deletedCount });
});

module.exports = router;
