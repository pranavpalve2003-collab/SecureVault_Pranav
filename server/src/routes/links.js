'use strict';
const express = require('express');
const crypto = require('crypto');
const { File, ShareLink } = require('../models');
const { HttpError, requireAuth, optionalAuth, signDownloadGrant, verifyScoped } = require('../middleware/auth');
const { authorizeFile, oid } = require('../services/access');
const { logEvent } = require('../services/audit');
const { getStorage } = require('../storage');
const v = require('../services/validate');

const DAY = 24 * 60 * 60 * 1000;
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

/* ---- owner-side management (JWT + owner role), mounted behind requireAuth ---- */
const manage = express.Router();

manage.post('/files/:id/links', requireAuth, async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const b = req.body || {};
  if (b.keyVersion !== file.current.version) throw new HttpError(409, 'Key version changed; re-wrap and retry', { currentVersion: file.current.version });
  const wrappedKey = v.sealed(b.wrappedKey, 'wrappedKey');
  if (wrappedKey.ct && Buffer.from(wrappedKey.ct, 'base64').length !== 48) v.bad('wrappedKey.ct must be 48 bytes');
  let kdf;
  if (b.kdf) kdf = { salt: v.b64(b.kdf.salt, 'kdf.salt', { bytes: 16 }), iterations: v.int(b.kdf.iterations, 'kdf.iterations', { min: 300000, max: 5_000_000 }) };
  const expiresAt = b.expiresAt ? new Date(b.expiresAt) : new Date(Date.now() + 7 * DAY);
  if (Number.isNaN(expiresAt.getTime()) || expiresAt <= new Date()) v.bad('expiresAt must be in the future');
  if (expiresAt.getTime() - Date.now() > 90 * DAY) v.bad('Links may live at most 90 days');
  const maxDownloads = b.maxDownloads === undefined || b.maxDownloads === null ? undefined : v.int(b.maxDownloads, 'maxDownloads', { min: 1, max: 100000 });

  const token = crypto.randomBytes(32).toString('base64url');
  const link = await ShareLink.create({
    ownerId: file.ownerId, fileId: file._id, createdBy: req.user.id, tokenHash: sha256(token),
    keyVersion: file.current.version, wrappedKey, kdf, requireMfa: !!b.requireMfa, expiresAt, maxDownloads,
  });
  await logEvent(req, file._id, 'link.create', {
    actorId: req.user.id,
    detail: { linkId: String(link._id), expiresAt, maxDownloads: maxDownloads || null, password: !!kdf, requireMfa: !!b.requireMfa },
  });
  res.status(201).json({ token, linkId: String(link._id), expiresAt });
});

manage.get('/files/:id/links', requireAuth, async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const links = await ShareLink.find({ fileId: file._id }).sort({ createdAt: -1 }).lean();
  res.json({
    links: links.map((l) => ({
      id: String(l._id), createdAt: l.createdAt, expiresAt: l.expiresAt, downloads: l.downloads,
      maxDownloads: l.maxDownloads ?? null, requireMfa: l.requireMfa, hasPassword: !!l.kdf, revokedAt: l.revokedAt || null,
    })),
  });
});

manage.delete('/files/:id/links/:linkId', requireAuth, async (req, res) => {
  const { file } = await authorizeFile(req, req.params.id, { role: 'owner' });
  const r = await ShareLink.updateOne({ _id: oid(req.params.linkId, 'link id'), fileId: file._id, revokedAt: null }, { $set: { revokedAt: new Date() } });
  if (!r.modifiedCount) throw new HttpError(404, 'No such active link');
  await logEvent(req, file._id, 'link.revoke', { actorId: req.user.id, detail: { linkId: req.params.linkId } });
  res.status(204).end();
});

/* ---- recipient-side (anonymous holder of a link; JWT only when the link demands MFA) ---- */
const pub = express.Router();

async function findLink(token) {
  if (typeof token !== 'string' || token.length < 40 || token.length > 64) return null;
  return ShareLink.findOne({
    tokenHash: sha256(token),
    revokedAt: null,
    $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }],
  });
}

const denyLink = async (req, link, reason) => {
  if (link) await logEvent(req, link.fileId, 'link.denied', { actorType: 'link', actorId: String(link._id), detail: { reason } });
  throw new HttpError(404, 'Link not found or no longer valid');
};

pub.get('/links/:token/info', async (req, res) => {
  const link = await findLink(req.params.token);
  if (!link) throw new HttpError(404, 'Link not found or no longer valid');
  res.json({ hasPassword: !!link.kdf, kdf: link.kdf || null, requireMfa: link.requireMfa });
});

/** Consumes one download (atomically honouring maxDownloads) and issues a short-lived chunk grant. */
pub.post('/links/:token/open', optionalAuth, async (req, res) => {
  const link = await findLink(req.params.token);
  if (!link) throw new HttpError(404, 'Link not found or no longer valid');
  if (link.requireMfa && !(req.user && req.user.mfa)) {
    await logEvent(req, link.fileId, 'link.denied', { actorType: 'link', actorId: String(link._id), detail: { reason: 'mfa required' } });
    throw new HttpError(401, 'This link requires a signed-in session with MFA');
  }
  // maxDownloads is immutable after creation, so it is safe to build the atomic guard from the loaded doc.
  const guard = { _id: link._id, revokedAt: null };
  if (link.maxDownloads != null) guard.downloads = { $lt: link.maxDownloads };
  const consumed = await ShareLink.findOneAndUpdate(guard, { $inc: { downloads: 1 } }, { returnDocument: 'after' });
  if (!consumed) return denyLink(req, link, 'download limit reached');
  const file = await File.findOne({ _id: link.fileId, status: 'ready' });
  if (!file || file.current.version !== link.keyVersion) return denyLink(req, link, 'file gone or key rotated');
  await logEvent(req, file._id, 'link.open', {
    actorType: 'link', actorId: String(link._id), detail: { viaUser: req.user?.id || null, downloads: consumed.downloads },
  });
  const c = file.current;
  res.json({
    id: String(file._id), version: c.version, chunkCount: c.chunkCount, chunkCipherSize: c.chunkCipherSize,
    cipherSize: c.cipherSize, encMeta: file.encMeta, wrappedKey: link.wrappedKey, kdf: link.kdf || null,
    grant: signDownloadGrant({ linkId: link._id, fileId: file._id, version: c.version }),
  });
});

pub.get('/links/:token/chunks/:index', async (req, res) => {
  const link = await findLink(req.params.token);
  if (!link) throw new HttpError(404, 'Link not found or no longer valid');
  let grant;
  try {
    grant = verifyScoped(req.get('x-download-grant') || '', 'link-grant');
  } catch (_) {
    throw new HttpError(401, 'Missing or expired download grant');
  }
  if (grant.sub !== String(link._id)) throw new HttpError(403, 'Grant does not match link');
  const file = await File.findOne({ _id: link.fileId, status: 'ready' });
  if (!file || file.current.version !== grant.version) throw new HttpError(409, 'File changed; reopen the link');
  const c = file.current;
  const index = Number(req.params.index);
  if (!Number.isInteger(index) || index < 0 || index >= c.chunkCount) throw new HttpError(400, 'Chunk index out of range');
  const { stream, length } = await getStorage().getChunk({
    storageKey: c.storageKey, index, chunkCipherSize: c.chunkCipherSize, cipherSize: c.cipherSize,
  });
  res.set({ 'Content-Type': 'application/octet-stream', 'Content-Length': String(length), 'Cache-Control': 'no-store' });
  stream.on('error', (e) => res.destroy(e));
  stream.pipe(res);
});

module.exports = { manage, pub };
