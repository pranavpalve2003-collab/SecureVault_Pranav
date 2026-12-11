'use strict';
const express = require('express');
const { AuditEvent, User } = require('../models');
const { requireAuth } = require('../middleware/auth');
const { authorizeFile } = require('../services/access');
const { logEvent, verifyFileChain } = require('../services/audit');

const router = express.Router();

/**
 * GET /audit/:fileId  — owner-only trail of every access, grant, revoke, link and rotation.
 * Query: limit (<=200, default 50), before (seq cursor, newest first), verify=1 (full chain check).
 */
router.get('/audit/:fileId', requireAuth, async (req, res) => {
  const { file } = await authorizeFile(req, req.params.fileId, { role: 'owner', allowStatuses: ['ready', 'uploading', 'deleted'] });
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 200);
  const q = { fileId: file._id };
  if (req.query.before !== undefined) q.seq = { $lt: Number(req.query.before) };
  const events = await AuditEvent.find(q).sort({ seq: -1 }).limit(limit).lean();

  const ids = [...new Set(events.filter((e) => e.actorType === 'user' && e.actorId).map((e) => e.actorId))];
  const users = ids.length ? await User.find({ _id: { $in: ids } }).select('email').lean() : [];
  const emailOf = new Map(users.map((u) => [String(u._id), u.email]));

  let chain;
  if (req.query.verify === '1') chain = await verifyFileChain(file._id);
  await logEvent(req, file._id, 'audit.view', { actorId: req.user.id, detail: { verify: req.query.verify === '1' } });

  res.json({
    fileId: String(file._id),
    chain,
    nextBefore: events.length === limit ? events[events.length - 1].seq : null,
    events: events.map((e) => ({
      seq: e.seq, ts: e.ts, action: e.action, actorType: e.actorType, actorId: e.actorId,
      actorEmail: emailOf.get(e.actorId), ip: e.ip, userAgent: e.ua, detail: e.detail, hash: e.hash,
    })),
  });
});

module.exports = router;
