'use strict';
const crypto = require('crypto');
const { File, AuditEvent } = require('../models');

const GENESIS = '0'.repeat(64);

function sha256hex(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

/** Stable JSON (sorted keys) so the canonical string is reproducible. */
function stableStringify(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(',')}]`;
  return `{${Object.keys(v)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${stableStringify(v[k])}`)
    .join(',')}}`;
}

function canonicalize({ seq, ts, action, actorId, actorType, detail }) {
  return stableStringify({ seq, ts: new Date(ts).toISOString(), action, actorId: actorId || null, actorType, detail: detail || null });
}

function computeHash(prevHash, canonical) {
  return sha256hex(`${prevHash}|${canonical}`);
}

/**
 * Pure chain verifier: events must be sorted by seq ascending. Detects edits, deletions
 * (gap or broken link) and reordering. Truncation of the *tail* is detected by comparing
 * the last hash to File.auditHead (done in verifyFileChain).
 */
function verifyEvents(events, startPrev = GENESIS, startSeq = 0) {
  let prev = startPrev;
  let expectedSeq = startSeq;
  for (const e of events) {
    if (e.seq !== expectedSeq) return { ok: false, brokenAt: e.seq, reason: 'sequence gap' };
    if (e.prevHash !== prev) return { ok: false, brokenAt: e.seq, reason: 'prevHash mismatch' };
    if (computeHash(e.prevHash, e.canonical) !== e.hash) return { ok: false, brokenAt: e.seq, reason: 'hash mismatch' };
    prev = e.hash;
    expectedSeq++;
  }
  return { ok: true, count: expectedSeq - startSeq, head: prev };
}

/**
 * Append an event to the file's hash chain.
 *
 * The unique index on (ownerId, fileId, seq) is the only serialisation point: a writer reads the
 * current tip, computes seq+1 and the next hash, and inserts. If another writer got there first
 * the insert fails with a duplicate-key error and we retry against the new tip, so the chain can
 * never fork and a crash can never leave a gap. File.auditSeq/auditHead is a monotonic
 * checkpoint (best-effort) used to detect truncation of the tail. Never throws into a request.
 */
async function logEvent(req, fileId, action, { actorId, actorType = 'user', detail } = {}) {
  try {
    const file = await File.findById(fileId).select('ownerId').lean();
    if (!file) return null;
    for (let attempt = 0; attempt < 40; attempt++) {
      const tip = await AuditEvent.findOne({ ownerId: file.ownerId, fileId }).sort({ seq: -1 }).select('seq hash').lean();
      const seq = tip ? tip.seq + 1 : 0;
      const prevHash = tip ? tip.hash : GENESIS;
      const ts = new Date();
      const canonical = canonicalize({ seq, ts, action, actorId, actorType, detail });
      const hash = computeHash(prevHash, canonical);
      try {
        await AuditEvent.create({
          ownerId: file.ownerId, fileId, seq, ts, action,
          actorId: actorId ? String(actorId) : undefined,
          actorType,
          ip: req?.ip,
          ua: req?.get ? (req.get('user-agent') || '').slice(0, 200) : undefined,
          detail, canonical, prevHash, hash,
        });
      } catch (e) {
        if (e && e.code === 11000) {
          await new Promise((r) => setTimeout(r, Math.random() * 15 * (1 + attempt / 4)));
          continue; // someone else appended first; retry on the new tip
        }
        throw e;
      }
      // Checkpoint (only ever moves forward).
      await File.updateOne({ _id: fileId, auditSeq: { $lt: seq + 1 } }, { $set: { auditSeq: seq + 1, auditHead: hash } });
      return hash;
    }
    console.error('[audit] gave up appending', action, 'after repeated contention');
  } catch (err) {
    console.error('[audit] failed to log', action, err.message);
  }
  return null;
}

async function verifyFileChain(fileId) {
  const file = await File.findById(fileId).select('ownerId auditSeq auditHead').lean();
  if (!file) return { ok: false, reason: 'file not found' };
  let prev = GENESIS;
  let seq = 0;
  const cursor = AuditEvent.find({ fileId }).sort({ seq: 1 }).lean().cursor();
  for await (const e of cursor) {
    const r = verifyEvents([e], prev, seq);
    if (!r.ok) return r;
    prev = e.hash;
    seq++;
  }
  // The checkpoint may lag the tip by in-flight appends, but it must never be AHEAD of the chain
  // (that means events were deleted from the tail) and, when level, must carry the same hash.
  if (file.auditSeq > seq) return { ok: false, reason: 'events missing from the end of the chain', brokenAt: seq };
  if (file.auditSeq === seq && seq > 0 && file.auditHead !== prev) {
    return { ok: false, reason: 'chain head does not match checkpoint', brokenAt: seq - 1 };
  }
  return { ok: true, count: seq, head: prev };
}

module.exports = { logEvent, verifyEvents, verifyFileChain, computeHash, canonicalize, stableStringify, GENESIS };
