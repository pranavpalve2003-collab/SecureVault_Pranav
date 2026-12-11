# SecureVault — zero-knowledge file sharing

React (WebCrypto) + Node/Express + MongoDB + S3 (or local-disk simulation). Files are encrypted in the
browser before any byte is sent; the server stores only ciphertext, sealed metadata and wrapped keys.

```
client/   React + Vite UI, and src/crypto/ (the WebCrypto library, runs in browser and Node)
server/   Express API, Mongoose models, storage drivers (local, s3), tests, scripts/shard-setup.js
```

## Run

```bash
# server (needs MongoDB; STORAGE_DRIVER=local by default, s3 via env)
cd server && cp .env.example .env && npm install && npm start      # :4000
# client
cd client && npm install && npm run dev                            # :5173, proxies /api and /audit
# tests
cd server && npm test                                              # unit, no DB needed
cd server && MONGO_URI=mongodb://127.0.0.1:27017/sv_e2e npm run test:e2e
cd client && npm test                                              # crypto library
```

## Verified results (this environment)

| Suite | Result |
|---|---|
| Client crypto (`client/test`) | 8/8 pass |
| Server unit (`server/test/unit.test.js`) | 5/5 pass: TOTP RFC 6238 vectors, audit chain, storage driver, 401 gate for all protected routes, forged / `alg:none` / expired / wrong-scope JWTs |
| End-to-end (`server/test/e2e.test.mjs`) | 11/11 pass: real Express + real client crypto + local-disk storage |
| React production build | succeeds (`vite build`) |

Caveat: the e2e suite ran against **FerretDB** (a MongoDB-wire-compatible server, SQLite backend) because real
`mongod` could not be downloaded in the build sandbox. Run it against real MongoDB before relying on it.
The S3 driver and the browser UI were **not** exercised here (no S3 endpoint, no interactive browser).

## Performance

**Not measured.** The brief asks for a 1 GB upload in under 5 minutes. I attempted a benchmark run in the
build sandbox but it was blocked, so there are no numbers and I make no claim that the target is met.
What the design does to make it achievable: 8 MiB chunks, 4 parallel encrypt+PUT streams, server streams each
chunk straight to storage with no buffering (constant memory), AES-GCM via native WebCrypto. Needed bandwidth is
~3.4 MiB/s sustained for 1 GiB in 5 min, so the limit is the network and S3, not the code. Please measure on your
own hardware with a 1 GiB file and record it here.

## Cryptography

- Password → PBKDF2-SHA256 (600k iterations, per-user salt) → HKDF into two independent keys:
  `authSecret` (sent to the server, bcrypt-hashed there) and `wrapKey` (never leaves the browser).
- Each user has an ECDH P-256 key pair. The private key is AES-256-GCM sealed under `wrapKey`; the server stores
  only the sealed blob and the public key. After unlock it is re-imported **non-extractable**.
- Each file version has a random AES-256-GCM key. Files are split into 8 MiB chunks; each chunk uses a fresh
  96-bit IV and AAD = `fileId | keyVersion | index | chunkCount`, so reordering, swapping, truncation, cross-file
  and cross-version replay all fail authentication (tested). File name/type/size are sealed with the same key.
- Sharing with a user: ephemeral-static ECDH → HKDF → AES-GCM wraps the file key to the recipient's public key.
- Share link: `/s/<token>#<fragment>`. The 256-bit fragment never reaches a server; optional password is mixed in
  via PBKDF2. The server stores only `sha256(token)` and the sealed key.

## Access control

- Roles `owner` / `viewer` in `AclEntry`. Every file, chunk, ACL, link, rotation and audit route goes through one
  function (`authorizeFile`): no JWT → 401; no live ACL entry, expired, wrong role, or MFA required but session
  lacks it → 403 and an `access.denied` audit event.
- Revoking a viewer deletes the grant (denied on the next request), revokes all share links, and flags the file
  `needsRotation`. Rotating re-encrypts under a new key and version, wraps it for the remaining principals
  only, deletes the old object and all old links.
- MFA (bonus): TOTP (own RFC 6238 implementation), secret encrypted at rest, replay-protected, per-grant and
  per-link `requireMfa`.

### Revocation: the honest answer
If a revoked user already downloaded the file key and a ciphertext copy, **they can still read that copy**. No
E2E system can undo this. What SecureVault guarantees: they are refused immediately by the server, the key is
rotated so they cannot decrypt anything stored or uploaded afterwards, and the audit log shows what they
accessed. The e2e test demonstrates both the limitation and the protection.

## Audit
`GET /audit/:fileId` (also under `/api`), owner-only. Every open, download, grant, revoke, link event, denial,
rotation and delete is recorded with actor, IP and user agent in a per-file SHA-256 hash chain; `?verify=1`
re-walks the chain. Edits, deletions, reordering and tail truncation are detected (tested).

## Scale
Chunks map 1:1 to S3 multipart parts (≥5 MiB enforced), streamed with no server buffering. Chunks are tracked as
one tiny document each so parallel uploads don't contend. Every collection except `users` is keyed by `ownerId`;
`server/scripts/shard-setup.js` shards them on hashed `ownerId` (not tested against a real sharded cluster; see
its note about unique indexes).

## Known limitations
- Public-key directory is trusted: UI shows a key fingerprint to verify out-of-band, but there is no key
  transparency.
- Forgotten password = unrecoverable data (by design).
- Preview/download without the File System Access API buffers the decrypted file in memory (fine for PDFs).
- Link recipients needing an MFA link must paste an MFA-verified access token (basic flow).
- Not implemented: homomorphic encrypted search (bonus), account recovery, key transparency.
- Not done: dependency audit, penetration test, S3 integration test, browser UI interaction test.
