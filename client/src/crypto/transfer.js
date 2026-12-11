/**
 * Chunked encrypt-and-upload / download-and-decrypt pipelines. Transport is injected so the
 * same code drives the browser (fetch + JWT), the Node e2e test and the benchmark.
 *
 * Memory: at most `concurrency` chunks (default 4 x 8 MiB plaintext) are held at once,
 * regardless of file size. The whole file is never in memory on upload.
 */
import { CHUNK_SIZE, CHUNK_OVERHEAD, chunkAad, encryptChunk, decryptChunk, chunkGeometry } from './vault.js';

async function pool(total, concurrency, worker, { signal } = {}) {
  let next = 0;
  let failure;
  const runners = Array.from({ length: Math.min(concurrency, total) }, async () => {
    while (!failure) {
      if (signal?.aborted) throw new Error('aborted');
      const i = next++;
      if (i >= total) return;
      try { await worker(i); } catch (e) { failure = failure || e; return; }
    }
  });
  await Promise.all(runners);
  if (failure) throw failure;
}

async function withRetry(fn, attempts = 4) {
  let last;
  for (let a = 0; a < attempts; a++) {
    try { return await fn(); } catch (e) {
      last = e;
      if (e && e.fatal) throw e;
      await new Promise((r) => setTimeout(r, 250 * 2 ** a));
    }
  }
  throw last;
}

/**
 * @param blob       File/Blob (or anything with size + slice().arrayBuffer())
 * @param opts.key   AES-GCM file key (CryptoKey)
 * @param opts.fileId, opts.version   bound into every chunk's AAD
 * @param opts.putChunk (index, Uint8Array) => Promise
 * @param opts.skip  Set of chunk indexes already stored (resume)
 */
export async function encryptAndUpload(blob, { key, fileId, version, putChunk, chunkSize = CHUNK_SIZE, concurrency = 4, onProgress, skip, signal }) {
  const { chunkCount } = chunkGeometry(blob.size, chunkSize);
  let done = skip ? skip.size : 0;
  await pool(chunkCount, concurrency, async (i) => {
    if (skip && skip.has(i)) return;
    const start = i * chunkSize;
    const plain = new Uint8Array(await blob.slice(start, Math.min(start + chunkSize, blob.size)).arrayBuffer());
    const sealed = await encryptChunk(key, plain, chunkAad(fileId, version, i, chunkCount));
    await withRetry(() => putChunk(i, sealed));
    done++;
    onProgress?.({ done, total: chunkCount, bytes: Math.min(done * chunkSize, blob.size) });
  }, { signal });
  return { chunkCount };
}

/**
 * Fetches, authenticates and decrypts every chunk. Chunks may arrive out of order but are
 * handed to `sink(index, plainBytes)` strictly in order.
 * @param m  manifest {id, version, chunkCount}
 * @param opts.getChunk (index) => Promise<Uint8Array>
 */
export async function downloadAndDecrypt(m, { key, getChunk, sink, concurrency = 3, onProgress, signal }) {
  const pending = new Map();
  let writeNext = 0;
  let done = 0;
  let flushing = Promise.resolve();
  const flush = () => {
    flushing = flushing.then(async () => {
      while (pending.has(writeNext)) {
        const plain = pending.get(writeNext);
        pending.delete(writeNext);
        await sink(writeNext, plain);
        writeNext++;
      }
    });
    return flushing;
  };
  let failed = false;
  await pool(m.chunkCount, concurrency, async (i) => {
    try {
      // crude backpressure: don't run more than 2*concurrency chunks ahead of the writer
      while (i - writeNext > concurrency * 2) {
        if (failed) throw new Error('download aborted');
        await new Promise((r) => setTimeout(r, 10));
      }
      const blob = await withRetry(() => getChunk(i));
      const plain = await decryptChunk(key, blob, chunkAad(m.id, m.version, i, m.chunkCount)); // throws on any tampering
      pending.set(i, plain);
      done++;
      onProgress?.({ done, total: m.chunkCount });
      await flush();
    } catch (e) {
      failed = true;
      throw e;
    }
  }, { signal });
  await flush();
  if (writeNext !== m.chunkCount) throw new Error('download incomplete');
}

export { CHUNK_OVERHEAD };
