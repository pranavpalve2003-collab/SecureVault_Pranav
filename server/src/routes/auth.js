'use strict';
const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const config = require('../config');
const { User } = require('../models');
const {
  HttpError, requireAuth, signAccessToken, signMfaPendingToken, verifyScoped,
} = require('../middleware/auth');
const v = require('../services/validate');
const totp = require('../services/totp');
const secretbox = require('../services/secretbox');

const DEFAULT_ITERATIONS = 600000;
const MAX_FAILED = 5;
const LOCK_MS = 15 * 60 * 1000;
// Used to equalise timing when the account does not exist.
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', 12);

function fakeSalt(email) {
  return crypto.createHmac('sha256', config.saltPepper).update(`salt:${email}`).digest().subarray(0, 16).toString('base64');
}

function userPayload(u) {
  return {
    id: String(u._id),
    email: u.email,
    publicKey: u.publicKey,
    kdfSalt: u.kdfSalt,
    kdfIterations: u.kdfIterations,
    encPrivateKey: u.encPrivateKey,
    mfaEnabled: !!u.mfa?.enabled,
  };
}

const auth = express.Router();

/** KDF parameters for the login form. Unknown emails get a deterministic fake salt (no enumeration). */
auth.get('/params', async (req, res) => {
  const email = v.email(String(req.query.email || ''));
  const u = await User.findOne({ email }).select('kdfSalt kdfIterations').lean();
  res.json({ kdfSalt: u?.kdfSalt ?? fakeSalt(email), kdfIterations: u?.kdfIterations ?? DEFAULT_ITERATIONS });
});

auth.post('/register', async (req, res) => {
  const b = req.body || {};
  const email = v.email(b.email);
  const doc = {
    email,
    authHash: await bcrypt.hash(v.b64(b.authSecret, 'authSecret', { bytes: 32 }), 12),
    kdfSalt: v.b64(b.kdfSalt, 'kdfSalt', { bytes: 16 }),
    kdfIterations: v.int(b.kdfIterations, 'kdfIterations', { min: config.limits.minKdfIterations, max: 5_000_000 }),
    publicKey: v.b64(b.publicKey, 'publicKey', { bytes: 65 }),
    encPrivateKey: v.sealed(b.encPrivateKey, 'encPrivateKey', 512),
  };
  try {
    await User.create(doc);
  } catch (e) {
    if (e.code === 11000) throw new HttpError(409, 'Unable to register with those details');
    throw e;
  }
  res.status(201).json({ ok: true });
});

auth.post('/login', async (req, res) => {
  const b = req.body || {};
  const email = v.email(b.email);
  const authSecret = v.b64(b.authSecret, 'authSecret', { bytes: 32 });
  const user = await User.findOne({ email });

  if (user?.lockUntil && user.lockUntil > new Date()) {
    throw new HttpError(429, 'Account temporarily locked. Try again later.');
  }
  const ok = await bcrypt.compare(authSecret, user ? user.authHash : DUMMY_HASH);
  if (!user || !ok) {
    if (user) {
      const upd = await User.findByIdAndUpdate(user._id, { $inc: { failedLogins: 1 } }, { returnDocument: 'after' });
      if (upd.failedLogins >= MAX_FAILED) {
        await User.updateOne({ _id: user._id }, { $set: { lockUntil: new Date(Date.now() + LOCK_MS), failedLogins: 0 } });
      }
    }
    throw new HttpError(401, 'Invalid email or password');
  }
  await User.updateOne({ _id: user._id }, { $set: { failedLogins: 0 }, $unset: { lockUntil: 1 } });

  if (user.mfa?.enabled) {
    return res.json({ mfaRequired: true, mfaToken: signMfaPendingToken(user) });
  }
  res.json({ token: signAccessToken(user, { mfa: false }), user: userPayload(user) });
});

auth.post('/mfa/verify', async (req, res) => {
  let payload;
  try {
    payload = verifyScoped(String(req.body?.mfaToken || ''), 'mfa-pending');
  } catch (_) {
    throw new HttpError(401, 'MFA session expired');
  }
  const user = await User.findById(payload.sub);
  if (!user?.mfa?.enabled) throw new HttpError(401, 'MFA not enabled');
  const step = totp.verifyTotp(secretbox.open(user.mfa.secretEnc), req.body?.code);
  if (step === null) throw new HttpError(401, 'Invalid code');
  // Replay protection: a TOTP step can only be consumed once.
  const claimed = await User.updateOne({ _id: user._id, 'mfa.lastStep': { $lt: step } }, { $set: { 'mfa.lastStep': step } });
  if (claimed.modifiedCount !== 1) throw new HttpError(401, 'Code already used');
  res.json({ token: signAccessToken(user, { mfa: true }), user: userPayload(user) });
});

auth.get('/me', requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id);
  if (!user) throw new HttpError(401, 'Unknown user');
  res.json({ user: userPayload(user), mfaSession: req.user.mfa });
});

auth.post('/mfa/setup', requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id);
  if (user.mfa?.enabled) throw new HttpError(409, 'MFA already enabled');
  const secret = totp.generateSecret();
  await User.updateOne({ _id: user._id }, { $set: { 'mfa.pendingSecretEnc': secretbox.seal(secret) } });
  res.json({ secret, otpauthUrl: totp.otpauthUrl(user.email, secret) });
});

auth.post('/mfa/enable', requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id);
  if (!user.mfa?.pendingSecretEnc) throw new HttpError(409, 'Run MFA setup first');
  const step = totp.verifyTotp(secretbox.open(user.mfa.pendingSecretEnc), req.body?.code);
  if (step === null) throw new HttpError(401, 'Invalid code');
  await User.updateOne(
    { _id: user._id },
    { $set: { 'mfa.enabled': true, 'mfa.secretEnc': user.mfa.pendingSecretEnc, 'mfa.lastStep': step }, $unset: { 'mfa.pendingSecretEnc': 1 } }
  );
  // The user just proved possession of the second factor, so upgrade this session.
  res.json({ token: signAccessToken(user, { mfa: true }), mfaEnabled: true });
});

auth.post('/mfa/disable', requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id);
  if (!user.mfa?.enabled) throw new HttpError(409, 'MFA not enabled');
  const step = totp.verifyTotp(secretbox.open(user.mfa.secretEnc), req.body?.code);
  if (step === null || step <= user.mfa.lastStep) throw new HttpError(401, 'Invalid code');
  await User.updateOne({ _id: user._id }, { $set: { 'mfa.enabled': false }, $unset: { 'mfa.secretEnc': 1 } });
  res.json({ mfaEnabled: false });
});

const users = express.Router();

/** Look up a recipient's public key for sharing (authenticated, rate-limited at mount). */
users.get('/lookup', requireAuth, async (req, res) => {
  const email = v.email(String(req.query.email || ''));
  const u = await User.findOne({ email }).select('email publicKey').lean();
  if (!u) throw new HttpError(404, 'No such user');
  res.json({ id: String(u._id), email: u.email, publicKey: u.publicKey });
});

module.exports = { auth, users };
