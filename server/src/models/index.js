'use strict';
const mongoose = require('mongoose');
const { Schema } = mongoose;

/**
 * SHARDING NOTE
 * Every collection except User carries `ownerId` and every hot index is prefixed with it,
 * so `sh.shardCollection('securevault.<coll>', { ownerId: 'hashed' })` keeps one user's
 * files, ACLs, uploads, links and audit trail together. See scripts/shard-setup.js.
 */

const Wrapped = new Schema(
  {
    epk: { type: String, required: true }, // ephemeral ECDH public key (raw, base64)
    iv: { type: String, required: true },
    ct: { type: String, required: true },
  },
  { _id: false }
);

const Sealed = new Schema(
  { iv: { type: String, required: true }, ct: { type: String, required: true } },
  { _id: false }
);

const userSchema = new Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    // bcrypt(authSecret). authSecret is HKDF output from the password on the client; the
    // password itself and the key-wrapping key never reach the server.
    authHash: { type: String, required: true },
    kdfSalt: { type: String, required: true },
    kdfIterations: { type: Number, required: true },
    publicKey: { type: String, required: true }, // ECDH P-256 raw public key, base64
    encPrivateKey: { type: Sealed, required: true }, // PKCS8 sealed with password-derived key
    mfa: {
      enabled: { type: Boolean, default: false },
      secretEnc: { type: String }, // AES-GCM(server key, base32 secret)
      pendingSecretEnc: { type: String },
      lastStep: { type: Number, default: 0 }, // replay protection
    },
    failedLogins: { type: Number, default: 0 },
    lockUntil: { type: Date },
  },
  { timestamps: true }
);

const fileSchema = new Schema(
  {
    ownerId: { type: Schema.Types.ObjectId, required: true },
    encMeta: { type: Sealed, required: true }, // {name,type,size} sealed with the file key
    status: { type: String, enum: ['uploading', 'ready', 'deleted'], default: 'uploading' },
    current: {
      version: { type: Number, default: 1 },
      storageKey: String,
      chunkCount: Number,
      chunkCipherSize: Number,
      cipherSize: Number,
    },
    needsRotation: { type: Boolean, default: false }, // set when a viewer with the key is revoked
    auditSeq: { type: Number, default: 0 },
    auditHead: { type: String, default: '0'.repeat(64) },
    deletedAt: Date,
  },
  { timestamps: true }
);
fileSchema.index({ ownerId: 1, createdAt: -1 });

const aclSchema = new Schema(
  {
    ownerId: { type: Schema.Types.ObjectId, required: true },
    fileId: { type: Schema.Types.ObjectId, required: true },
    userId: { type: Schema.Types.ObjectId, required: true },
    role: { type: String, enum: ['owner', 'viewer'], required: true },
    keyVersion: { type: Number, required: true },
    wrappedKey: { type: Wrapped, required: true }, // file key wrapped to this user's public key
    requireMfa: { type: Boolean, default: false },
    expiresAt: Date,
    grantedBy: { type: Schema.Types.ObjectId },
  },
  { timestamps: true }
);
aclSchema.index({ ownerId: 1, fileId: 1, userId: 1 }, { unique: true });
aclSchema.index({ userId: 1, fileId: 1 });

const uploadSchema = new Schema(
  {
    ownerId: { type: Schema.Types.ObjectId, required: true },
    fileId: { type: Schema.Types.ObjectId, required: true },
    kind: { type: String, enum: ['initial', 'rotation'], required: true },
    version: { type: Number, required: true },
    storageKey: { type: String, required: true },
    s3UploadId: String,
    chunkCount: { type: Number, required: true },
    chunkCipherSize: { type: Number, required: true },
    cipherSize: { type: Number, required: true },
    status: { type: String, enum: ['open', 'completed', 'aborted'], default: 'open' },
  },
  { timestamps: true }
);
uploadSchema.index({ ownerId: 1, fileId: 1 });

// One tiny document per received chunk: parallel chunk uploads never contend on a single
// document, and an upsert on (uploadId, i) makes retries idempotent.
const partSchema = new Schema(
  {
    ownerId: { type: Schema.Types.ObjectId, required: true },
    uploadId: { type: Schema.Types.ObjectId, required: true },
    i: { type: Number, required: true },
    etag: String,
  },
  { timestamps: true }
);
partSchema.index({ ownerId: 1, uploadId: 1, i: 1 }, { unique: true });

const linkSchema = new Schema(
  {
    ownerId: { type: Schema.Types.ObjectId, required: true },
    fileId: { type: Schema.Types.ObjectId, required: true },
    createdBy: { type: Schema.Types.ObjectId, required: true },
    tokenHash: { type: String, required: true, unique: true }, // sha256(token)
    keyVersion: { type: Number, required: true },
    wrappedKey: { type: Sealed, required: true }, // file key sealed with fragment(+password) key
    kdf: { salt: String, iterations: Number }, // present => password-protected
    requireMfa: { type: Boolean, default: false },
    expiresAt: { type: Date },
    maxDownloads: { type: Number },
    downloads: { type: Number, default: 0 },
    revokedAt: Date,
  },
  { timestamps: true }
);
linkSchema.index({ ownerId: 1, fileId: 1 });

const auditSchema = new Schema({
  ownerId: { type: Schema.Types.ObjectId, required: true },
  fileId: { type: Schema.Types.ObjectId, required: true },
  seq: { type: Number, required: true },
  ts: { type: Date, required: true },
  action: { type: String, required: true },
  actorId: String,
  actorType: { type: String, enum: ['user', 'link', 'anonymous'], required: true },
  ip: String,
  ua: String,
  detail: Schema.Types.Mixed,
  canonical: { type: String, required: true },
  prevHash: { type: String, required: true },
  hash: { type: String, required: true },
});
auditSchema.index({ ownerId: 1, fileId: 1, seq: 1 }, { unique: true });

const m = (name, schema) => mongoose.models[name] || mongoose.model(name, schema);

module.exports = {
  User: m('User', userSchema),
  File: m('File', fileSchema),
  AclEntry: m('AclEntry', aclSchema),
  Upload: m('Upload', uploadSchema),
  UploadPart: m('UploadPart', partSchema),
  ShareLink: m('ShareLink', linkSchema),
  AuditEvent: m('AuditEvent', auditSchema),
};
