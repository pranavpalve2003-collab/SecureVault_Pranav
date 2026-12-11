'use strict';
const jwt = require('jsonwebtoken');
const config = require('../config');

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

const ALG = { algorithms: ['HS256'] };

function signAccessToken(user, { mfa }) {
  return jwt.sign({ email: user.email, mfa: !!mfa, scope: 'access' }, config.jwtSecret, {
    subject: String(user._id),
    expiresIn: config.jwtTtl,
    algorithm: 'HS256',
  });
}

function signMfaPendingToken(user) {
  return jwt.sign({ scope: 'mfa-pending' }, config.jwtSecret, {
    subject: String(user._id),
    expiresIn: '5m',
    algorithm: 'HS256',
  });
}

function verifyScoped(token, scope) {
  const p = jwt.verify(token, config.jwtSecret, ALG);
  if (p.scope !== scope) throw new Error('wrong token scope');
  return p;
}

function signDownloadGrant({ linkId, fileId, version }) {
  return jwt.sign({ scope: 'link-grant', fileId: String(fileId), version }, config.jwtSecret, {
    subject: String(linkId),
    expiresIn: '2h',
    algorithm: 'HS256',
  });
}

function bearer(req) {
  const h = req.get('authorization') || '';
  const m = /^Bearer\s+(\S+)$/i.exec(h);
  return m ? m[1] : null;
}

/** 401 unless a valid *access* JWT is present. */
function requireAuth(req, _res, next) {
  const token = bearer(req);
  if (!token) return next(new HttpError(401, 'Authentication required'));
  try {
    const p = verifyScoped(token, 'access');
    req.user = { id: p.sub, email: p.email, mfa: !!p.mfa };
    next();
  } catch (_) {
    next(new HttpError(401, 'Invalid or expired token'));
  }
}

/** Attaches req.user when a valid access JWT is present, never fails. */
function optionalAuth(req, _res, next) {
  const token = bearer(req);
  if (token) {
    try {
      const p = verifyScoped(token, 'access');
      req.user = { id: p.sub, email: p.email, mfa: !!p.mfa };
    } catch (_) { /* treated as anonymous */ }
  }
  next();
}

function errorHandler(err, req, res, _next) {
  if (res.headersSent) return res.destroy(err);
  if (err instanceof HttpError) {
    return res.status(err.status).json({ error: err.message, ...(err.extra || {}) });
  }
  if (err && err.name === 'CastError') return res.status(400).json({ error: 'Malformed identifier' });
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Body too large' });
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON' });
  console.error('[error]', req.method, req.path, err);
  res.status(500).json({ error: 'Internal server error' });
}

module.exports = {
  HttpError,
  requireAuth,
  optionalAuth,
  errorHandler,
  signAccessToken,
  signMfaPendingToken,
  signDownloadGrant,
  verifyScoped,
};
