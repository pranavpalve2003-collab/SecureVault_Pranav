SecureVault — Zero-Knowledge File Sharing
React (WebCrypto) + Node/Express + MongoDB + S3 (or local-disk simulation).
Files are encrypted in the browser before any byte is sent to the server. The server stores only ciphertext, sealed metadata, and wrapped keys.
Project Structure
client/   React + Vite UI and src/crypto/ (WebCrypto library)
server/   Express API, Mongoose models, storage drivers (local, S3),
          tests, and scripts/shard-setup.js

Installation and Running
1. Start the server
Requires MongoDB. STORAGE_DRIVER defaults to local.
cd server
cp .env.example .env
npm install
npm start

Server runs on port 4000.
2. Start the client
Open another terminal:
cd client
npm install
npm run dev

Client runs on port 5173.
3. Run tests
Server unit tests:
cd server
npm test

End-to-end tests:
cd server
MONGO_URI=mongodb://127.0.0.1:27017/sv_e2e npm run test:e2e

Client crypto tests:
cd client
npm test

Verified Results



Suite
Result




Client crypto (client/test)
8/8 pass


Server unit (server/test/unit.test.js)
5/5 pass


End-to-end (server/test/e2e.test.mjs)
11/11 pass


React production build
Successful (vite build)



The end-to-end suite ran against FerretDB, a MongoDB-wire-compatible server with a SQLite backend, because real MongoDB could not be downloaded in the build environment.
The S3 driver and browser UI were not exercised in that environment.
Performance
Performance has not been measured.
The project design uses:

8 MiB chunks.
Four parallel encryption and upload streams.
Server-side streaming to storage.
Native WebCrypto AES-GCM.

The requested 1 GB upload target of under five minutes still needs to be benchmarked on actual hardware and network infrastructure.
Cryptography

Passwords use PBKDF2-SHA256 with 600,000 iterations and a per-user salt.
HKDF derives independent authentication and wrapping keys.
User key pairs use ECDH P-256.
Private keys are encrypted using AES-256-GCM.
File versions use random AES-256-GCM keys.
Files are divided into 8 MiB chunks.
Each chunk uses a fresh 96-bit IV and authenticated additional data.
File names, types, and sizes are encrypted.
File sharing uses ephemeral-static ECDH and HKDF.
Share links use a 256-bit secret fragment that is never sent to the server.

Access Control
SecureVault supports two roles:

owner
viewer

Every file, chunk, ACL, link, rotation, and audit route passes through centralized authorization.
Unauthorized requests are rejected, and access-denied events are audited.
Revoking a viewer removes their grant, revokes share links, and flags the file for key rotation.
Rotating a file encrypts it under a new key and version and removes old stored objects and links.
Multi-Factor Authentication
SecureVault supports TOTP-based MFA using RFC 6238.
MFA secrets are encrypted at rest, and replay protection is implemented.
Revocation Limitation
If a revoked user has already downloaded the file key and ciphertext, they may still be able to read that downloaded copy.
No end-to-end encryption system can remotely erase information already downloaded by another user.
SecureVault prevents revoked users from accessing future server-held data and supports key rotation to protect subsequent versions.
Audit Logging
The endpoint:
GET /audit/:fileId

is owner-only.
Audit events include:

File opens and downloads.
Grants and revocations.
Share-link events.
Access denials.
Key rotations.
File deletions.

Events are stored in a per-file SHA-256 hash chain.
The ?verify=1 option verifies the chain.
Scalability

Chunks map to S3 multipart parts.
Server-side streaming avoids buffering entire files.
Upload chunks are tracked individually.
Collections except users are keyed by ownerId.
server/scripts/shard-setup.js contains sharding setup.

Real sharded-cluster behavior has not yet been verified.
Known Limitations

Public-key directory has no key transparency.
Forgotten passwords result in unrecoverable data by design.
Preview and download may buffer decrypted files in memory when the File System Access API is unavailable.
Some MFA-protected share-link flows require an MFA-verified access token.
Homomorphic encrypted search is not implemented.
Account recovery is not implemented.
Key transparency is not implemented.
Dependency audit and penetration testing are still required.
S3 integration testing and browser UI interaction testing remain outstanding.

Technology Stack

React
Vite
WebCrypto API
Node.js
Express
MongoDB / Mongoose
AWS S3-compatible storage
AES-256-GCM
PBKDF2-SHA256
HKDF
ECDH P-256
TOTP MFA

Project Status
SecureVault implements browser-side encryption, encrypted file storage, sharing, access control, audit logging, and key rotation.
Additional security testing, performance benchmarking, and production deployment are recommended before real-world use.
