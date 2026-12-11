'use strict';
const mongoose = require('mongoose');
const { File, AclEntry } = require('../models');
const { HttpError } = require('../middleware/auth');
const { logEvent } = require('./audit');

function oid(value, what = 'id') {
  if (typeof value !== 'string' || !/^[0-9a-f]{24}$/i.test(value)) throw new HttpError(400, `Invalid ${what}`);
  return new mongoose.Types.ObjectId(value);
}

/**
 * Central ACL decision. Every file/chunk/share/audit route goes through here.
 *  - needs a valid user (req.user is set by requireAuth, so no JWT => 401 before we get here)
 *  - needs a live ACL entry (not expired) with a sufficient role
 *  - honours per-entry MFA requirement
 * Every refusal is written to the file's hash-chained audit log.
 */
async function authorizeFile(req, fileId, { role = 'viewer', allowStatuses = ['ready'] } = {}) {
  const id = oid(fileId, 'file id');
  const file = await File.findById(id);
  if (!file || !allowStatuses.includes(file.status)) throw new HttpError(404, 'File not found');

  const deny = async (reason, status = 403) => {
    await logEvent(req, id, 'access.denied', {
      actorId: req.user.id,
      detail: { reason, route: `${req.method} ${req.baseUrl}${req.path}`, need: role },
    });
    throw new HttpError(status, status === 403 ? 'Forbidden' : reason);
  };

  const acl = await AclEntry.findOne({ fileId: id, userId: req.user.id });
  if (!acl) return deny('no acl entry');
  if (acl.expiresAt && acl.expiresAt <= new Date()) return deny('acl expired');
  if (role === 'owner' && acl.role !== 'owner') return deny('owner role required');
  if (acl.requireMfa && !req.user.mfa) return deny('mfa required', 403);
  return { file, acl };
}

module.exports = { authorizeFile, oid };
