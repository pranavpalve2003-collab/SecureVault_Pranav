'use strict';
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const config = require('./config');
const { errorHandler, requireAuth, HttpError } = require('./middleware/auth');
const { auth, users } = require('./routes/auth');
const links = require('./routes/links');
const auditRouter = require('./routes/audit');
const filesRouter = require('./routes/files');

function buildApp() {
  const app = express();
  app.set('trust proxy', config.isProd ? 1 : false);
  app.disable('x-powered-by');
  app.use(helmet());
  app.use(cors({ origin: config.corsOrigin.split(','), exposedHeaders: ['X-Key-Version', 'Retry-After'] }));
  app.use(express.json({ limit: '256kb' })); // only parses application/json; chunk PUTs are octet-stream

  const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false });
  const generalLimiter = rateLimit({ windowMs: 60 * 1000, limit: 3000, standardHeaders: 'draft-7', legacyHeaders: false });
  const lookupLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false });
  app.use('/api', generalLimiter);

  app.get('/api/health', (_req, res) => res.json({ ok: true, storage: config.storage.driver }));

  // Public routers first; the authenticated files router (which applies requireAuth to everything) last.
  app.use('/api/auth', authLimiter, auth);
  app.use('/api/users', lookupLimiter, users);
  app.use('/api', links.pub);
  app.use('/api', links.manage);
  app.use('/api', auditRouter);
  // Spec endpoint alias without the /api prefix: GET /audit/:fileId
  app.use('/', auditRouter);
  app.use('/api', requireAuth, filesRouter);

  app.use((_req, _res, next) => next(new HttpError(404, 'Not found')));
  app.use(errorHandler);
  return app;
}

module.exports = { buildApp };
