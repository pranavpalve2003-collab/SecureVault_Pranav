/**
 * Application-level orchestration: ties the crypto library to the API.
 * Secrets (private key, file keys) only ever live in this module's memory / the session object.
 */
import * as V from './crypto/vault.js';
import { encryptAndUpload, downloadAndDecrypt } from './crypto/transfer.js';
import { get, post, del, request } from './api.js';

/* ------------------------------------------------------------- account */
export async function register(email, password) {
  const m = await V.createAccountMaterial(password);
  await post('/api/auth/register', { email, ...m });
}

async function finishLogin(d, wrapKey) {
  const priv = await V.unlockPrivateKey(wrapKey, d.user.encPrivateKey);
  return {
    token: d.token, user: d.user, publicKey: d.user.publicKey, priv,
    mfa: d.mfa ?? false, keys: new Map(), // fileId+version -> CryptoKey cache
  };
}

/** Returns {session} or {mfa: {mfaToken, complete(code)}} when a TOTP code is needed. */
export async function login(email, password) {
  const p = await get(`/api/auth/params?email=${encodeURIComponent(email)}`);
  const { authSecret, wrapKey } = await V.deriveAccountKeys(password, p.kdfSalt, p.kdfIterations);
  const r = await post('/api/auth/login', { email, authSecret });
  if (r.mfaRequired) {
    return {
      mfa: {
        complete: async (code) => {
          const d = await post('/api/auth/mfa/verify', { mfaToken: r.mfaToken, code });
          return finishLogin({ ...d, mfa: true }, wrapKey);
        },
      },
    };
  }
  return { session: await finishLogin(r, wrapKey) };
}

/* ------------------------------------------------------------- files */
export async function listFiles(s) {
  const { files } = await get('/api/files', { token: s.token });
  return Promise.all(files.map(async (f) => {
    try {
      const K = await V.unwrapKey(s.priv, s.publicKey, f.wrappedKey);
      s.keys.set(`${f.id}:${f.keyVersion}`, K);
      return { ...f, meta: await V.openMeta(K, f.encMeta) };
    } catch {
      return { ...f, meta: { name: '⚠ cannot decrypt', size: 0 }, broken: true };
    }
  }));
}

export async function uploadFile(s, file, { onProgress, signal } = {}) {
  const K = await V.generateFileKey();
  const g = V.chunkGeometry(file.size);
  const init = await post('/api/files/init', {
    ...g,
    encMeta: await V.sealMeta(K, { name: file.name, type: file.type || 'application/octet-stream', size: file.size, modified: file.lastModified }),
    wrappedKey: await V.wrapKeyFor(s.publicKey, K),
  }, { token: s.token });
  await encryptAndUpload(file, {
    key: K, fileId: init.fileId, version: 1, onProgress, signal,
    putChunk: (i, bytes) => request('PUT', `/api/uploads/${init.uploadId}/chunks/${i}`, {
      token: s.token, raw: bytes, headers: { 'content-type': 'application/octet-stream' }, signal,
    }),
  });
  await post(`/api/uploads/${init.uploadId}/complete`, {}, { token: s.token });
  return init.fileId;
}

async function fetchManifestAndKey(s, fileId) {
  const m = await get(`/api/files/${fileId}`, { token: s.token });
  const K = await V.unwrapKey(s.priv, s.publicKey, m.wrappedKey);
  return { m, K };
}

/** Streams to disk when the File System Access API is available (constant memory), else a Blob. */
export async function downloadFile(s, fileId, { onProgress, saveAs = true } = {}) {
  const { m, K } = await fetchManifestAndKey(s, fileId);
  const meta = await V.openMeta(K, m.encMeta);
  let writable = null;
  if (saveAs && window.showSaveFilePicker) {
    const handle = await window.showSaveFilePicker({ suggestedName: meta.name });
    writable = await handle.createWritable();
  }
  const parts = [];
  try {
    await downloadAndDecrypt(m, {
      key: K, onProgress,
      getChunk: (i) => get(`/api/files/${fileId}/chunks/${i}`, { token: s.token }),
      sink: async (_i, plain) => { if (writable) await writable.write(plain); else parts.push(plain); },
    });
    if (writable) await writable.close();
  } catch (e) {
    await writable?.abort?.();
    throw e;
  }
  const blob = writable ? null : new Blob(parts, { type: meta.type || 'application/octet-stream' });
  return { meta, blob };
}

export function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export async function deleteFile(s, fileId) { await del(`/api/files/${fileId}`, { token: s.token }); }

/* ------------------------------------------------------------- sharing */
export async function lookupUser(s, email) {
  const u = await get(`/api/users/lookup?email=${encodeURIComponent(email)}`, { token: s.token });
  return { ...u, fingerprint: await V.fingerprint(u.publicKey) };
}

export async function shareWithUser(s, fileId, recipient, { requireMfa, expiresAt } = {}) {
  const { m, K } = await fetchManifestAndKey(s, fileId);
  await post(`/api/files/${fileId}/acl`, {
    userId: recipient.id, keyVersion: m.version, requireMfa: !!requireMfa, expiresAt: expiresAt || undefined,
    wrappedKey: await V.wrapKeyFor(recipient.publicKey, K),
  }, { token: s.token });
}

export const getAcl = (s, fileId) => get(`/api/files/${fileId}/acl`, { token: s.token });
export const revokeUser = (s, fileId, userId) => del(`/api/files/${fileId}/acl/${userId}`, { token: s.token });
export const getLinks = (s, fileId) => get(`/api/files/${fileId}/links`, { token: s.token });
export const revokeLink = (s, fileId, linkId) => del(`/api/files/${fileId}/links/${linkId}`, { token: s.token });
export const getAudit = (s, fileId, verify) => get(`/audit/${fileId}?limit=100${verify ? '&verify=1' : ''}`, { token: s.token });

export async function createLink(s, fileId, { password, expiresAt, maxDownloads, requireMfa }) {
  const { m, K } = await fetchManifestAndKey(s, fileId);
  const w = await V.wrapForLink(K, password || null);
  const r = await post(`/api/files/${fileId}/links`, {
    keyVersion: m.version, wrappedKey: w.wrappedKey, kdf: w.kdf || undefined,
    expiresAt: expiresAt || undefined, maxDownloads: maxDownloads || undefined, requireMfa: !!requireMfa,
  }, { token: s.token });
  return `${window.location.origin}/s/${r.token}#${w.fragment}`;
}

/**
 * Revoke a viewer and re-key the file so a retained key cannot decrypt future ciphertext.
 * Downloads each chunk, decrypts with the old key, re-encrypts with a fresh key, uploads as a new
 * version, then atomically swaps. Streams chunk-by-chunk; memory use stays bounded.
 */
export async function revokeAndRotate(s, fileId, userId, { onProgress } = {}) {
  if (userId) await revokeUser(s, fileId, userId);
  return rotateFile(s, fileId, { onProgress });
}

export async function rotateFile(s, fileId, { onProgress } = {}) {
  const { m, K: oldK } = await fetchManifestAndKey(s, fileId);
  const meta = await V.openMeta(oldK, m.encMeta);
  const newK = await V.generateFileKey();
  const { chunkCount, chunkCipherSize, cipherSize } = m;
  const start = await post(`/api/files/${fileId}/rotate/start`, { chunkCount, chunkCipherSize, cipherSize }, { token: s.token });
  const newVersion = start.version;
  let done = 0;
  // Pipelined re-encryption: fetch + decrypt old chunk i, encrypt + upload as new chunk i.
  const reEncrypt = async (i) => {
    const blob = await get(`/api/files/${fileId}/chunks/${i}`, { token: s.token });
    const plain = await V.decryptChunk(oldK, blob, V.chunkAad(fileId, m.version, i, chunkCount));
    const sealed = await V.encryptChunk(newK, plain, V.chunkAad(fileId, newVersion, i, chunkCount));
    await request('PUT', `/api/uploads/${start.uploadId}/chunks/${i}`, {
      token: s.token, raw: sealed, headers: { 'content-type': 'application/octet-stream' },
    });
    onProgress?.({ done: ++done, total: chunkCount });
  };
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(3, chunkCount) }, async () => {
    for (let i = next++; i < chunkCount; i = next++) await reEncrypt(i);
  }));
  const { entries } = await getAcl(s, fileId);
  const wrappedKeys = [];
  for (const e of entries) {
    const pub = e.userId === s.user.id ? s.publicKey : (await lookupUser(s, e.email)).publicKey;
    wrappedKeys.push({ userId: e.userId, wrappedKey: await V.wrapKeyFor(pub, newK) });
  }
  await post(`/api/files/${fileId}/rotate/commit`, { uploadId: start.uploadId, encMeta: await V.sealMeta(newK, meta), wrappedKeys }, { token: s.token });
}

/* ------------------------------------------------------------- MFA */
export const mfaSetup = (s) => post('/api/auth/mfa/setup', {}, { token: s.token });
export async function mfaEnable(s, code) {
  const r = await post('/api/auth/mfa/enable', { code }, { token: s.token });
  s.token = r.token; s.mfa = true; s.user.mfaEnabled = true;
}
export async function mfaDisable(s, code) {
  await post('/api/auth/mfa/disable', { code }, { token: s.token });
  s.user.mfaEnabled = false;
}

/* ------------------------------------------------------------- link recipient (no account needed) */
export async function openLink(token, fragment, password, authToken) {
  const info = await get(`/api/links/${token}/info`);
  const open = await post(`/api/links/${token}/open`, undefined, { token: authToken });
  const K = await V.unwrapFromLink(fragment, open.wrappedKey, open.kdf, password);
  return { info, open, K, meta: await V.openMeta(K, open.encMeta) };
}

export async function downloadFromLink(token, { open, K, meta }, { onProgress, saveAs = true } = {}) {
  let writable = null;
  if (saveAs && window.showSaveFilePicker) writable = await (await window.showSaveFilePicker({ suggestedName: meta.name })).createWritable();
  const parts = [];
  await downloadAndDecrypt(open, {
    key: K, onProgress,
    getChunk: (i) => get(`/api/links/${token}/chunks/${i}`, { headers: { 'x-download-grant': open.grant } }),
    sink: async (_i, plain) => { if (writable) await writable.write(plain); else parts.push(plain); },
  });
  if (writable) await writable.close();
  return writable ? null : new Blob(parts, { type: meta.type || 'application/octet-stream' });
}

export { V };
