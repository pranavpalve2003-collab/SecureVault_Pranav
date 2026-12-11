'use strict';
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const { Transform } = require('stream');
const { pipeline } = require('stream/promises');

/**
 * Local-disk simulation of S3 multipart. Chunks are fixed size, so chunk i lives at byte
 * offset i * chunkCipherSize of a single `.part` file and can be written out of order and in
 * parallel. complete() renames it into place atomically.
 */
class LocalStorage {
  constructor(dir) {
    this.dir = dir;
    this.name = 'local';
  }

  _p(key) {
    const full = path.resolve(this.dir, key);
    if (!full.startsWith(this.dir + path.sep)) throw new Error('invalid storage key');
    return full;
  }

  async init({ storageKey }) {
    const p = this._p(storageKey) + '.part';
    await fsp.mkdir(path.dirname(p), { recursive: true });
    const fh = await fsp.open(p, 'w');
    await fh.close();
    return {};
  }

  /** Streams exactly `length` bytes from `stream` to the chunk's offset. */
  async putChunk({ storageKey, index, chunkCipherSize, stream, length }) {
    const p = this._p(storageKey) + '.part';
    const start = index * chunkCipherSize;
    let seen = 0;
    const limiter = new Transform({
      transform(chunk, _enc, cb) {
        seen += chunk.length;
        if (seen > length) return cb(new Error('chunk larger than declared'));
        cb(null, chunk);
      },
    });
    const out = fs.createWriteStream(p, { flags: 'r+', start });
    await pipeline(stream, limiter, out);
    if (seen !== length) throw new Error('chunk shorter than declared');
    return { etag: undefined };
  }

  async complete({ storageKey, cipherSize }) {
    const p = this._p(storageKey);
    const part = p + '.part';
    const st = await fsp.stat(part);
    if (st.size !== cipherSize) throw new Error(`assembled size ${st.size} != expected ${cipherSize}`);
    await fsp.rename(part, p);
  }

  async abort({ storageKey }) {
    await fsp.rm(this._p(storageKey) + '.part', { force: true });
  }

  getChunk({ storageKey, index, chunkCipherSize, cipherSize }) {
    const start = index * chunkCipherSize;
    const end = Math.min(start + chunkCipherSize, cipherSize) - 1;
    return {
      length: end - start + 1,
      stream: fs.createReadStream(this._p(storageKey), { start, end }),
    };
  }

  async remove(storageKey) {
    await fsp.rm(this._p(storageKey), { force: true });
    await fsp.rm(this._p(storageKey) + '.part', { force: true });
  }
}

module.exports = LocalStorage;
