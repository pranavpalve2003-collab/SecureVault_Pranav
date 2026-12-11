'use strict';
const path = require('path');
try { require('dotenv').config(); } catch (_) { /* optional */ }

const env = process.env;
const isProd = env.NODE_ENV === 'production';

function secret(name, devValue) {
  if (env[name]) return env[name];
  if (isProd) throw new Error(`${name} must be set in production`);
  return devValue;
}

const MiB = 1024 * 1024;

module.exports = {
  isProd,
  port: Number(env.PORT) || 4000,
  mongoUri: env.MONGO_URI || 'mongodb://127.0.0.1:27017/securevault',
  jwtSecret: secret('JWT_SECRET', 'dev-only-jwt-secret-change-me'),
  jwtTtl: env.JWT_TTL || '1h',
  saltPepper: secret('SALT_PEPPER', 'dev-only-salt-pepper-change-me'),
  // 32-byte key (hex) used to encrypt TOTP secrets at rest.
  mfaEncKey: Buffer.from(
    secret('MFA_ENC_KEY', 'a'.repeat(64)),
    'hex'
  ),
  corsOrigin: env.CORS_ORIGIN || 'http://localhost:5173',
  storage: {
    driver: env.STORAGE_DRIVER || 'local',
    localDir: path.resolve(env.LOCAL_STORAGE_DIR || path.join(__dirname, '..', 'data')),
    s3: {
      bucket: env.S3_BUCKET,
      region: env.S3_REGION || 'us-east-1',
      endpoint: env.S3_ENDPOINT || undefined,
      forcePathStyle: env.S3_FORCE_PATH_STYLE === 'true',
    },
  },
  limits: {
    maxFileBytes: Number(env.MAX_FILE_BYTES) || 2 * 1024 * MiB,
    // Ciphertext chunk size bounds. S3 requires >= 5 MiB for every part except the last.
    minChunkCipherBytes: 64 * 1024,
    maxChunkCipherBytes: 64 * MiB,
    s3MinPartBytes: 5 * MiB,
    minKdfIterations: 300000,
  },
};
