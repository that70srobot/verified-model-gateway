/**
 * Streaming SHA-256 / SHA-384 hashing and domain-separated SHA-384 binary Merkle tree.
 * Safe for multi-GB model weight shards without buffering whole files in RAM.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';

const LEAF_DOMAIN = Buffer.from([0x00]);
const NODE_DOMAIN = Buffer.from([0x01]);

export const DEFAULT_CHUNK_SIZE = 65536;
export const DEFAULT_STREAM_CHUNK_SIZE = 1024 * 1024;
const PINNED_DIGEST_RE = /@(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96})$/i;
const RAW_TAG_RE = /:([a-z0-9_.-]+)$/i;

export function sha384Buf(input) {
  const buf = input instanceof Uint8Array || Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha384').update(buf).digest();
}

export function sha384Prefixed(input) {
  return `sha384:${sha384Buf(input).toString('hex')}`;
}

export function sha256Prefixed(input) {
  const buf = input instanceof Uint8Array || Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return `sha256:${crypto.createHash('sha256').update(buf).digest('hex')}`;
}

function hashLeaf(chunkBuf) {
  return sha384Buf(Buffer.concat([LEAF_DOMAIN, chunkBuf]));
}

function hashNode(leftBuf, rightBuf) {
  return sha384Buf(Buffer.concat([NODE_DOMAIN, leftBuf, rightBuf]));
}

export function merkleRootFromLeaves(leaves) {
  if (!leaves || leaves.length === 0) {
    return `sha384:${'0'.repeat(96)}`;
  }
  let layer = leaves.slice();
  while (layer.length > 1) {
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i];
      const right = i + 1 < layer.length ? layer[i + 1] : left;
      next.push(hashNode(left, right));
    }
    layer = next;
  }
  return `sha384:${layer[0].toString('hex')}`;
}

/**
 * Computes SHA-256, SHA-384, and chunked domain-separated SHA-384 Merkle root for a Buffer.
 */
export function hashBuffer(input, { chunkSize = DEFAULT_CHUNK_SIZE } = {}) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (!Number.isSafeInteger(chunkSize) || chunkSize < 1) {
    throw new RangeError('chunkSize must be a positive integer.');
  }

  const h256 = crypto.createHash('sha256');
  const h384 = crypto.createHash('sha384');
  const leaves = [];

  if (buf.length === 0) {
    h256.update(buf);
    h384.update(buf);
    leaves.push(hashLeaf(buf));
  } else {
    for (let offset = 0; offset < buf.length; offset += chunkSize) {
      const slice = buf.subarray(offset, Math.min(offset + chunkSize, buf.length));
      h256.update(slice);
      h384.update(slice);
      leaves.push(hashLeaf(slice));
    }
  }

  return {
    sizeBytes: buf.length,
    sha256: `sha256:${h256.digest('hex')}`,
    sha384: `sha384:${h384.digest('hex')}`,
    merkleRoot: merkleRootFromLeaves(leaves),
    chunkSize,
    chunkCount: leaves.length,
  };
}

/**
 * Streams a file from disk to compute SHA-256, SHA-384, and chunked Merkle root.
 */
export async function hashFileStream(filePath, { chunkSize = DEFAULT_STREAM_CHUNK_SIZE } = {}) {
  if (!Number.isSafeInteger(chunkSize) || chunkSize < 1) {
    throw new RangeError('chunkSize must be a positive integer.');
  }

  const h256 = crypto.createHash('sha256');
  const h384 = crypto.createHash('sha384');
  const leaves = [];
  let sizeBytes = 0;
  let pending = Buffer.alloc(0);

  const stream = fs.createReadStream(filePath, { highWaterMark: chunkSize });
  for await (const chunk of stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    sizeBytes += buf.length;
    h256.update(buf);
    h384.update(buf);

    pending = pending.length ? Buffer.concat([pending, buf]) : buf;
    while (pending.length >= chunkSize) {
      leaves.push(hashLeaf(pending.subarray(0, chunkSize)));
      pending = pending.subarray(chunkSize);
    }
  }
  if (pending.length > 0 || sizeBytes === 0) {
    leaves.push(hashLeaf(pending));
  }

  return {
    sizeBytes,
    sha256: `sha256:${h256.digest('hex')}`,
    sha384: `sha384:${h384.digest('hex')}`,
    merkleRoot: merkleRootFromLeaves(leaves),
    chunkSize,
    chunkCount: leaves.length,
  };
}

/**
 * Validates an OCI/Ollama manifest reference or manifest JSON object.
 * Hard-blocks mutable tags (:latest, floating names) and unpinned references.
 */
export function resolveOciDigest(refOrManifest) {
  if (typeof refOrManifest === 'string') {
    const ref = refOrManifest.trim();
    const m = ref.match(PINNED_DIGEST_RE);
    if (!m) {
      const tagMatch = ref.match(RAW_TAG_RE);
      const reason = tagMatch && tagMatch[1].toLowerCase() === 'latest'
        ? 'Mutable tag ":latest" rejected — pin an exact @sha256: or @sha384: digest.'
        : 'Unpinned reference rejected — exact @sha256: or @sha384: digest is required.';
      return { ok: false, ref, digest: null, reason };
    }
    return {
      ok: true,
      ref,
      digest: m[1].toLowerCase(),
      alg: m[1].toLowerCase().startsWith('sha384:') ? 'sha384' : 'sha256',
      reason: 'Content-addressed digest pin verified.',
    };
  }

  if (refOrManifest && typeof refOrManifest === 'object') {
    const configDigest = refOrManifest.config?.digest || refOrManifest.digest || '';
    if (typeof configDigest === 'string' && /^(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96})$/i.test(configDigest)) {
      const layerDigests = (refOrManifest.layers || [])
        .map((l) => l?.digest)
        .filter((d) => typeof d === 'string' && /^(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96})$/i.test(d));
      const canonicalDigest = sha384Prefixed(JSON.stringify({ configDigest: configDigest.toLowerCase(), layerDigests }));
      return {
        ok: true,
        digest: configDigest.toLowerCase(),
        manifestSha384: canonicalDigest,
        layerCount: layerDigests.length,
        layerDigests,
        reason: 'OCI/Ollama manifest digest extracted.',
      };
    }
  }

  return {
    ok: false,
    digest: null,
    reason: 'Missing valid sha256/sha384 digest in OCI/Ollama manifest.',
  };
}
