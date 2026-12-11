'use strict';
const {
  S3Client,
  CreateMultipartUploadCommand,
  UploadPartCommand,
  CompleteMultipartUploadCommand,
  AbortMultipartUploadCommand,
  GetObjectCommand,
  DeleteObjectCommand,
} = require('@aws-sdk/client-s3');

/**
 * S3 multipart driver. Each client chunk is exactly one S3 part (PartNumber = index + 1),
 * streamed straight from the request to S3 without buffering. Every chunk but the last must
 * be >= 5 MiB (enforced at upload init). Reads use ranged GETs on chunk boundaries.
 */
class S3Storage {
  constructor({ bucket, region, endpoint, forcePathStyle }) {
    if (!bucket) throw new Error('S3_BUCKET is required for the s3 driver');
    this.bucket = bucket;
    this.name = 's3';
    this.client = new S3Client({ region, endpoint, forcePathStyle });
  }

  async init({ storageKey }) {
    const r = await this.client.send(
      new CreateMultipartUploadCommand({
        Bucket: this.bucket,
        Key: storageKey,
        ServerSideEncryption: 'AES256', // defence in depth; data is already client-side encrypted
        ContentType: 'application/octet-stream',
      })
    );
    return { s3UploadId: r.UploadId };
  }

  async putChunk({ storageKey, s3UploadId, index, stream, length }) {
    const r = await this.client.send(
      new UploadPartCommand({
        Bucket: this.bucket,
        Key: storageKey,
        UploadId: s3UploadId,
        PartNumber: index + 1,
        Body: stream,
        ContentLength: length,
      })
    );
    return { etag: r.ETag };
  }

  async complete({ storageKey, s3UploadId, parts }) {
    const sorted = [...parts].sort((a, b) => a.i - b.i).map((p) => ({ PartNumber: p.i + 1, ETag: p.etag }));
    await this.client.send(
      new CompleteMultipartUploadCommand({
        Bucket: this.bucket,
        Key: storageKey,
        UploadId: s3UploadId,
        MultipartUpload: { Parts: sorted },
      })
    );
  }

  async abort({ storageKey, s3UploadId }) {
    if (!s3UploadId) return;
    await this.client.send(new AbortMultipartUploadCommand({ Bucket: this.bucket, Key: storageKey, UploadId: s3UploadId }));
  }

  async getChunk({ storageKey, index, chunkCipherSize, cipherSize }) {
    const start = index * chunkCipherSize;
    const end = Math.min(start + chunkCipherSize, cipherSize) - 1;
    const r = await this.client.send(
      new GetObjectCommand({ Bucket: this.bucket, Key: storageKey, Range: `bytes=${start}-${end}` })
    );
    return { length: end - start + 1, stream: r.Body };
  }

  async remove(storageKey) {
    await this.client.send(new DeleteObjectCommand({ Bucket: this.bucket, Key: storageKey }));
  }
}

module.exports = S3Storage;
