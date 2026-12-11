/**
 * SecureVault client-side crypto (WebCrypto only, no dependencies). Runs unchanged in browsers
 * and Node >= 20, which is how the test-suite and benchmark exercise the real code.
 *
 * Key hierarchy
 *   password --PBKDF2-SHA256(600k, per-user salt)--> stretched
 *   stretched --HKDF "auth"--> authSecret   (sent to server, bcrypt'd there)
 *   stretched --HKDF "wrap"--> wrapKey      (AES-256-GCM; never leaves the browser)
 *   wrapKey seals the user's ECDH P-256 private key (PKCS8); server stores only the sealed blob.
 *
 *   file key K (AES-256-GCM, random per file version)
 *     - encrypts every chunk and the metadata
 *     - is wrapped per principal with ephemeral-static ECDH (P-256) -> HKDF -> AES-256-GCM
 *     - is wrapped for share links with a key from (URL-fragment secret [+ password via PBKDF2])
 */
const subtle = globalThis.crypto.subtle;
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const te = new TextEncoder();
const td = new TextDecoder();

export const PBKDF2_ITERATIONS = 600_000;
export const CHUNK_SIZE = 8 * 1024 * 1024; // plaintext bytes per chunk
export const IV_LEN = 12;
export const TAG_LEN = 16;
export const CHUNK_OVERHEAD = IV_LEN + TAG_LEN;

/* ----------------------------------------------------------------- encoding helpers */
export function b64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
export const b64url = (bytes) => b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64url = (s) => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

/* ----------------------------------------------------------------- password -> keys */
export async function stretchPassword(password, saltBytes, iterations = PBKDF2_ITERATIONS) {
  const base = await subtle.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations }, base, 256);
  return subtle.importKey('raw', bits, 'HKDF', false, ['deriveBits', 'deriveKey']);
}

export async function deriveAccountKeys(password, saltB64, iterations = PBKDF2_ITERATIONS) {
  const master = await stretchPassword(password, unb64(saltB64), iterations);
  const hkdf = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode(info) });
  const authBits = await subtle.deriveBits(hkdf('securevault/auth/v1'), master, 256);
  const wrapKey = await subtle.deriveKey(hkdf('securevault/wrap/v1'), master, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { authSecret: b64(authBits), wrapKey };
}

const PRIV_AAD = te.encode('securevault/privkey/v1');

export async function createAccountMaterial(password, iterations = PBKDF2_ITERATIONS) {
  const kdfSalt = b64(rand(16));
  const { authSecret, wrapKey } = await deriveAccountKeys(password, kdfSalt, iterations);
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
  const publicKey = b64(new Uint8Array(await subtle.exportKey('raw', kp.publicKey)));
  const iv = rand(IV_LEN);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: PRIV_AAD }, wrapKey, pkcs8));
  pkcs8.fill(0);
  return { kdfSalt, kdfIterations: iterations, authSecret, publicKey, encPrivateKey: { iv: b64(iv), ct: b64(ct) } };
}

/** Decrypts the sealed private key and re-imports it as NON-extractable. */
export async function unlockPrivateKey(wrapKey, encPrivateKey) {
  const pkcs8 = await subtle.decrypt(
    { name: 'AES-GCM', iv: unb64(encPrivateKey.iv), additionalData: PRIV_AAD }, wrapKey, unb64(encPrivateKey.ct));
  return subtle.importKey('pkcs8', pkcs8, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

export async function fingerprint(publicKeyB64) {
  const h = new Uint8Array(await subtle.digest('SHA-256', unb64(publicKeyB64)));
  return Array.from(h.subarray(0, 10), (x) => x.toString(16).padStart(2, '0')).join('').match(/.{4}/g).join(' ');
}

/* ----------------------------------------------------------------- file keys */
export const generateFileKey = () => subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
const importFileKey = (raw) => subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

/* ----------------------------------------------------------------- ECDH key wrapping */
async function deriveShareKey(privOrEph, otherPubRaw, epkRaw, recipientPubRaw, usage) {
  const otherPub = await subtle.importKey('raw', otherPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: otherPub }, privOrEph, 256);
  const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const salt = new Uint8Array(await subtle.digest('SHA-256', concat(epkRaw, recipientPubRaw)));
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode('securevault/share/v1') }, ikm,
    { name: 'AES-GCM', length: 256 }, false, usage);
}

/** Wrap `fileKey` so that only the holder of recipientPublicKeyB64's private key can open it. */
export async function wrapKeyFor(recipientPublicKeyB64, fileKey) {
  const recipRaw = unb64(recipientPublicKeyB64);
  const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const epkRaw = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const wk = await deriveShareKey(eph.privateKey, recipRaw, epkRaw, recipRaw, ['encrypt']);
  const iv = rand(IV_LEN);
  const raw = new Uint8Array(await subtle.exportKey('raw', fileKey));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: epkRaw }, wk, raw));
  raw.fill(0);
  return { epk: b64(epkRaw), iv: b64(iv), ct: b64(ct) };
}

export async function unwrapKey(privateKey, myPublicKeyB64, wrapped) {
  const epkRaw = unb64(wrapped.epk);
  const wk = await deriveShareKey(privateKey, epkRaw, epkRaw, unb64(myPublicKeyB64), ['decrypt']);
  const raw = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(wrapped.iv), additionalData: epkRaw }, wk, unb64(wrapped.ct));
  return importFileKey(raw);
}

/* ----------------------------------------------------------------- chunk + metadata AEAD */
export const chunkAad = (fileId, version, index, count) => te.encode(`securevault/chunk/v1|${fileId}|${version}|${index}|${count}`);
const META_AAD = te.encode('securevault/meta/v1');

/** Output layout: IV(12) || ciphertext || tag(16). AAD binds chunk to file, key version, position, total. */
export async function encryptChunk(key, plain, aad) {
  const iv = rand(IV_LEN);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plain));
  return concat(iv, ct);
}
export async function decryptChunk(key, blob, aad) {
  if (blob.length < CHUNK_OVERHEAD) throw new Error('chunk too short');
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: blob.subarray(0, IV_LEN), additionalData: aad }, key, blob.subarray(IV_LEN)));
}

export async function sealMeta(key, obj) {
  const iv = rand(IV_LEN);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: META_AAD }, key, te.encode(JSON.stringify(obj))));
  return { iv: b64(iv), ct: b64(ct) };
}
export async function openMeta(key, sealed) {
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(sealed.iv), additionalData: META_AAD }, key, unb64(sealed.ct));
  return JSON.parse(td.decode(pt));
}

export function chunkGeometry(plainSize, chunkSize = CHUNK_SIZE) {
  const chunkCount = Math.max(1, Math.ceil(plainSize / chunkSize));
  return { chunkCount, chunkCipherSize: chunkSize + CHUNK_OVERHEAD, cipherSize: plainSize + chunkCount * CHUNK_OVERHEAD };
}

/* ----------------------------------------------------------------- share links */
const LINK_INFO = te.encode('securevault/link/v1');

async function linkKey(fragmentBytes, password, saltB64, iterations, usage) {
  let ikmBytes = fragmentBytes;
  if (password) {
    const base = await subtle.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    const pw = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations }, base, 256));
    ikmBytes = concat(fragmentBytes, pw);
  }
  const ikm = await subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: LINK_INFO }, ikm, { name: 'AES-GCM', length: 256 }, false, usage);
}

/**
 * Seal the file key for a share link. The 256-bit `fragment` goes in the URL after '#' (never
 * sent to any server). If a password is given it is mixed in, so the link alone is not enough.
 */
export async function wrapForLink(fileKey, password, iterations = PBKDF2_ITERATIONS) {
  const fragmentBytes = rand(32);
  const salt = password ? b64(rand(16)) : null;
  const wk = await linkKey(fragmentBytes, password, salt, iterations, ['encrypt']);
  const iv = rand(IV_LEN);
  const raw = new Uint8Array(await subtle.exportKey('raw', fileKey));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, wk, raw));
  raw.fill(0);
  return { fragment: b64url(fragmentBytes), wrappedKey: { iv: b64(iv), ct: b64(ct) }, kdf: password ? { salt, iterations } : null };
}

export async function unwrapFromLink(fragment, wrappedKey, kdf, password) {
  const wk = await linkKey(unb64url(fragment), kdf ? password : null, kdf?.salt, kdf?.iterations, ['decrypt']);
  const raw = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(wrappedKey.iv) }, wk, unb64(wrappedKey.ct));
  return importFileKey(raw);
}
