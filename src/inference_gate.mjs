/**
 * Option A: Verifiable Local Inference Gatekeeper & TPTP v1.0.2 Attested Inference Leaves.
 * - Privacy-by-hash: ONLY SHA-384 digests of system prompt, input prompt, and output text are
 *   placed inside the signed TPTP leaf (never raw plaintext prompts or outputs).
 * - Uses real NIST FIPS 204 ML-DSA-65 (3,309-byte signatures) and RFC 8785 JCS wire-compatible
 *   with TPTP v1.0.2 (`tptp-verify --trusted-keys --artifact <output.txt>` -> PASS [SEALED]).
 * - Supports private Unix domain sockets (`unix:///...`) and loopback HTTP (`127.0.0.1` / `localhost` / `::1`)
 *   with optional per-boot Bearer authentication in front of `llama-server`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

import { hashFileStream, sha384Buf, sha384Prefixed } from './hash_stream.mjs';
import { inspectArtifactBuffer } from './inspect_artifact.mjs';
import { ReceiptLedger, buildTptpMerkleTree } from './receipts.mjs';
import {
  ML_DSA_65_SIG_BYTES,
  TPTP_ALG,
  TPTP_PROTO,
  generateMlDsa65KeyPair,
  isSha384Prefixed,
  publicKeyDescriptor,
  signTptpRecord,
  validatePublicKeyDescriptor,
  verifyTptpRecord,
} from './signing.mjs';

export const INFERENCE_BOUNDARY_NOTE =
  'Attested execution receipt: proves non-tampering and chain-of-custody of model, runner, prompt hashes, sampling params, and output under FIPS 204 ML-DSA-65. Security stops at the host root/TEE boundary and does not guarantee bit-for-bit cross-GPU floating-point reproduction (ZKML).';

const LEAF_DOMAIN = Buffer.from([0x00]);
const NODE_DOMAIN = Buffer.from([0x01]);
const ALLOWED_BACKENDS = new Set(['metal', 'cuda', 'vulkan', 'cpu', 'unknown']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const SHA256_PREFIXED_RE = /^sha256:([a-f0-9]{64})$/i;
const MAX_GATEKEEPER_BUNDLES = 500;
const MAX_HEADER_SLICE_BYTES = 24 * 1024 * 1024;
const MAX_PROXY_BODY_BYTES = 4 * 1024 * 1024;

function normalizeBackend(val) {
  const b = String(val || 'unknown').trim().toLowerCase();
  return ALLOWED_BACKENDS.has(b) ? b : 'unknown';
}

function normalizeParams(raw = {}) {
  const num = (v, min, max) => {
    if (v === undefined || v === null || v === '') return null;
    const n = Number(v);
    if (!Number.isFinite(n)) return null;
    return Math.max(min, Math.min(max, Number(n.toFixed(4))));
  };
  const intVal = (v, min, max) => {
    if (v === undefined || v === null || v === '') return null;
    const n = Number(v);
    if (!Number.isFinite(n) || !Number.isInteger(n)) return null;
    if (n < min || n > max) return null;
    return n;
  };
  return {
    temperature: num(raw.temperature, 0, 2),
    top_p: num(raw.top_p ?? raw.topP, 0, 1),
    seed: intVal(raw.seed, 0, Number.MAX_SAFE_INTEGER),
    max_tokens: intVal(raw.max_tokens ?? raw.maxTokens, 1, 1_048_576),
  };
}

/**
 * Exact inverse of buildTptpMerkleTree() in src/receipts.mjs (and tptp-protocol/src/merkle.mjs).
 */
export function verifyTptpMerkleProof(recordId, proof, expectedRoot) {
  if (!isSha384Prefixed(String(recordId || '').trim().toLowerCase())) return false;
  if (!isSha384Prefixed(String(expectedRoot || '').trim().toLowerCase())) return false;
  if (!Array.isArray(proof)) return false;

  let cur = sha384Buf(Buffer.concat([LEAF_DOMAIN, Buffer.from(String(recordId).trim().toLowerCase(), 'utf8')]));
  for (const step of proof) {
    if (!step || (step.side !== 'L' && step.side !== 'R')) return false;
    const h = String(step.hash || '').trim().toLowerCase();
    if (!isSha384Prefixed(h)) return false;
    const sib = Buffer.from(h.slice(7), 'hex');
    const left = step.side === 'L' ? sib : cur;
    const right = step.side === 'L' ? cur : sib;
    cur = sha384Buf(Buffer.concat([NODE_DOMAIN, left, right]));
  }
  return `sha384:${cur.toString('hex')}` === String(expectedRoot).trim().toLowerCase();
}

/**
 * Seals a privacy-preserving TPTP v1.0.2 attested inference leaf with real FIPS 204 ML-DSA-65.
 * Raw systemPrompt, inputPrompt, and outputText are hashed with SHA-384 and NEVER embedded.
 */
export function attestInferenceRun({
  model,
  clearanceRecordId = null,
  runner = {},
  systemPrompt = '',
  inputPrompt,
  outputText,
  params = {},
  tokenCount = null,
  finishReason = 'stop',
  startedAt = null,
  completedAt = null,
  authorityKeyPair,
  ledger = null,
}) {
  const modelTag = String(model?.tag || '').trim();
  if (!modelTag) {
    throw Object.assign(new Error('model.tag is required to attest an inference run.'), { status: 400 });
  }
  if (typeof inputPrompt !== 'string' || inputPrompt.length === 0) {
    throw Object.assign(new Error('Non-empty inputPrompt string is required.'), { status: 400 });
  }
  if (typeof outputText !== 'string' || outputText.length === 0) {
    throw Object.assign(new Error('Non-empty outputText string is required.'), { status: 400 });
  }
  if (!authorityKeyPair) {
    throw new Error('authorityKeyPair is required to sign the attested inference leaf.');
  }

  const nowIso = new Date().toISOString();
  const inferenceId = `INF-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;

  const system_prompt_sha384 = sha384Prefixed(String(systemPrompt || ''));
  const input_prompt_sha384 = sha384Prefixed(String(inputPrompt));
  const output_sha384 = sha384Prefixed(String(outputText));

  const model_sha384 = isSha384Prefixed(model.sha384)
    ? model.sha384
    : isSha384Prefixed(model.digest)
      ? model.digest
      : sha384Prefixed(`model-ref:${modelTag}:${model.digest || 'catalog'}`);
  const model_legacy_sha256 = typeof model.digest === 'string' && SHA256_PREFIXED_RE.test(model.digest)
    ? model.digest.toLowerCase()
    : typeof model.legacySha256 === 'string' && SHA256_PREFIXED_RE.test(model.legacySha256)
      ? model.legacySha256.toLowerCase()
      : null;
  const model_header_sha384 = isSha384Prefixed(model.headerSha384) ? model.headerSha384 : null;
  const chat_template_sha384 = isSha384Prefixed(model.chatTemplateSha384) ? model.chatTemplateSha384 : null;
  const clearance_record_id = isSha384Prefixed(clearanceRecordId) ? clearanceRecordId : null;

  const runner_sha384 = isSha384Prefixed(runner?.sha384) ? runner.sha384 : null;
  const runner_version = String(runner?.version || 'llama-server').trim().slice(0, 80) || 'llama-server';
  const backend = normalizeBackend(runner?.backend);

  const cleanParams = normalizeParams(params);
  const parsedTokens = tokenCount !== null && tokenCount !== undefined && Number.isInteger(Number(tokenCount)) && Number(tokenCount) >= 0
    ? Number(tokenCount)
    : null;
  const cleanFinishReason = String(finishReason || 'stop').trim().slice(0, 32) || 'stop';
  const started_at = typeof startedAt === 'string' && startedAt.endsWith('Z') ? startedAt : nowIso;
  const completed_at = typeof completedAt === 'string' && completedAt.endsWith('Z') ? completedAt : nowIso;

  const infLedger = new ReceiptLedger({ authorityKeyPair, epoch: 1 });
  const subjectKeys = ['inference:attested', `model:${modelTag}`, `backend:${backend}`];

  const announceRec = infLedger.appendAnnounce({
    artifactId: output_sha384,
    originKind: 'tptp-inference-gatekeeper',
    originUri: `urn:superstack:airport:inference:${inferenceId}`,
    subjectKeys,
    meta: {
      model_tag: modelTag,
      model_sha384,
      runner_version,
      backend,
      token_count: parsedTokens,
      finish_reason: cleanFinishReason,
    },
  });

  const checks = {
    attestation_scope: 'attested_execution_receipt',
    privacy_hashes_only: true,
    model_tag: modelTag,
    model_sha384,
    ...(model_legacy_sha256 ? { model_legacy_sha256 } : {}),
    model_header_sha384,
    chat_template_sha384,
    clearance_record_id,
    runner_sha384,
    runner_version,
    backend,
    system_prompt_sha384,
    input_prompt_sha384,
    output_sha384,
    params: cleanParams,
    token_count: parsedTokens,
    finish_reason: cleanFinishReason,
    started_at,
    completed_at,
  };

  const verifyRec = infLedger.appendVerifyReport({
    artifactId: output_sha384,
    verdict: 'VERIFIED',
    checks,
    subjectKeys,
    notes: `Attested inference leaf ${inferenceId} for ${modelTag} (${runner_version}/${backend}; hashes only, no plaintext prompts/output embedded).`,
  });

  const tree = buildTptpMerkleTree([announceRec.record_id, verifyRec.record_id]);
  const seal = signTptpRecord({
    proto: TPTP_PROTO,
    type: 'SEAL',
    seq: 3,
    epoch: 1,
    issued_at: nowIso,
    custody_prev: verifyRec.record_id,
    merkle_root: tree.root,
    leaf_count: tree.leafCount,
    seq_from: 1,
    seq_to: 2,
    anchor: {
      kind: 'ai_root_port_inference_leaf',
      ref: `urn:superstack:airport:inference:${inferenceId}`,
    },
  }, authorityKeyPair);

  if (ledger) {
    ledger.appendVerifyReport({
      artifactId: output_sha384,
      verdict: 'VERIFIED',
      checks: {
        inference_attested: true,
        privacy_hashes_only: true,
        mldsa65_signed: true,
        model_sha384,
      },
      subjectKeys: ['inference:attested', `model:${modelTag}`],
      notes: `Attested inference ${inferenceId} (${modelTag}) sealed (${output_sha384.slice(0, 22)}…).`,
    });
  }

  const tptpBundle = {
    protocol: TPTP_PROTO,
    exported_at: nowIso,
    keys: [publicKeyDescriptor(authorityKeyPair)],
    record: verifyRec,
    announce: announceRec,
    verify_reports: [],
    challenges: [],
    seal,
    merkle_proof: tree.getProof(verifyRec.record_id),
    inference_summary: {
      inference_id: inferenceId,
      model_tag: modelTag,
      model_sha384,
      runner_version,
      backend,
      output_sha384,
      privacy_hashes_only: true,
      boundary_note: INFERENCE_BOUNDARY_NOTE,
    },
  };

  return {
    ok: true,
    inferenceId,
    createdAt: nowIso,
    model: {
      tag: modelTag,
      sha384: model_sha384,
      legacySha256: model_legacy_sha256,
      headerSha384: model_header_sha384,
      chatTemplateSha384: chat_template_sha384,
      clearanceRecordId: clearance_record_id,
    },
    runner: {
      sha384: runner_sha384,
      version: runner_version,
      backend,
    },
    params: cleanParams,
    hashes: {
      system_prompt_sha384,
      input_prompt_sha384,
      output_sha384,
    },
    tokenCount: parsedTokens,
    finishReason: cleanFinishReason,
    startedAt: started_at,
    completedAt: completed_at,
    recordId: verifyRec.record_id,
    merkleRoot: seal.merkle_root,
    signatureBytes: ML_DSA_65_SIG_BYTES,
    boundaryNote: INFERENCE_BOUNDARY_NOTE,
    tptpBundle,
  };
}

function normalizeTrustedKeyEntries(trustedKeys) {
  if (trustedKeys === null || trustedKeys === undefined) return null;
  let list;
  if (trustedKeys instanceof Map) list = [...trustedKeys.values()];
  else if (Array.isArray(trustedKeys)) list = trustedKeys;
  else if (typeof trustedKeys === 'object' && Array.isArray(trustedKeys.keys)) list = trustedKeys.keys;
  else throw new Error('trustedKeys must be an Array, Map, or { keys: [...] } object.');

  if (list.length === 0) throw new Error('trustedKeys cannot be empty when trust pinning is enabled.');
  const map = new Map();
  for (const desc of list) {
    const kc = validatePublicKeyDescriptor(desc);
    if (!kc.ok) throw new Error(`Invalid trusted key descriptor: ${kc.error}`);
    map.set(desc.key_id, desc);
  }
  return map;
}

/**
 * Offline verification of an attested inference TPTP v1.0.2 bundle against optional plaintext
 * system prompt, input prompt, and output text.
 */
export function verifyInferenceBundleOffline({
  bundle,
  systemPrompt = null,
  inputPrompt = null,
  outputText = null,
  trustedKeys = null,
}) {
  const errors = [];
  const checks = {
    keys_valid: false,
    trusted_keys_matched: null,
    record_sig_valid: false,
    seal_sig_valid: false,
    merkle_proof_valid: false,
    artifact_hash_consistent: false,
    system_prompt_matched: null,
    input_prompt_matched: null,
    output_matched: null,
  };

  if (!bundle || typeof bundle !== 'object') {
    return { ok: false, status: 'FAILED', checks, errors: ['Bundle must be a JSON object.'], summary: 'Invalid bundle object.' };
  }

  let pinnedTrust = null;
  try {
    pinnedTrust = normalizeTrustedKeyEntries(trustedKeys);
  } catch (err) {
    checks.trusted_keys_matched = false;
    return { ok: false, status: 'FAILED', checks, errors: [err.message], summary: err.message };
  }

  const keyMap = new Map();
  const rawKeys = Array.isArray(bundle.keys) ? bundle.keys : [];
  if (rawKeys.length === 0) {
    errors.push('Bundle contains no public keys.');
  } else {
    let allValid = true;
    for (const k of rawKeys) {
      const kc = validatePublicKeyDescriptor(k);
      if (!kc.ok) {
        allValid = false;
        errors.push(`Invalid embedded key: ${kc.error}`);
      } else {
        const prev = keyMap.get(k.key_id);
        if (prev && (prev.public_key_b64 !== k.public_key_b64 || prev.signer !== k.signer)) {
          allValid = false;
          errors.push(`Conflicting duplicate key_id: ${k.key_id}`);
        } else {
          keyMap.set(k.key_id, k);
        }
      }
    }
    checks.keys_valid = allValid;
  }

  const rec = bundle.record;
  if (!rec || rec.type !== 'VERIFY_REPORT' || rec.verdict !== 'VERIFIED') {
    errors.push(`Expected primary record to be VERIFY_REPORT with verdict "VERIFIED" (got ${rec?.type}/${rec?.verdict}).`);
  }
  const recSig = rec ? verifyTptpRecord(rec, keyMap) : { ok: false, error: 'Missing record.' };
  checks.record_sig_valid = recSig.ok;
  if (!recSig.ok) errors.push(`Record signature failed: ${recSig.error}`);

  const seal = bundle.seal;
  const sealSig = seal && seal.type === 'SEAL'
    ? verifyTptpRecord(seal, keyMap)
    : { ok: false, error: 'Missing or invalid SEAL record.' };
  checks.seal_sig_valid = sealSig.ok;
  if (!sealSig.ok) errors.push(`Seal signature failed: ${sealSig.error}`);

  if (pinnedTrust) {
    let trustOk = true;
    for (const [label, sigRes] of [['record', recSig], ['seal', sealSig]]) {
      if (!sigRes.ok) { trustOk = false; continue; }
      const pinned = pinnedTrust.get(sigRes.key_id);
      const emb = keyMap.get(sigRes.key_id);
      if (!pinned || !emb || pinned.public_key_b64 !== emb.public_key_b64 || pinned.signer !== emb.signer) {
        trustOk = false;
        errors.push(`${label} signer key_id is not trusted: ${sigRes.key_id}`);
      }
    }
    checks.trusted_keys_matched = trustOk;
  }

  const seqInRange = Boolean(
    rec && seal &&
    Number.isSafeInteger(rec.seq) &&
    Number.isSafeInteger(seal.seq_from) &&
    Number.isSafeInteger(seal.seq_to) &&
    rec.seq >= seal.seq_from &&
    rec.seq <= seal.seq_to,
  );
  const merkleOk = Boolean(
    seqInRange &&
    verifyTptpMerkleProof(rec.record_id, bundle.merkle_proof, seal.merkle_root),
  );
  checks.merkle_proof_valid = merkleOk;
  if (!seqInRange) errors.push('Record seq is outside SEAL range [seq_from, seq_to].');
  else if (!merkleOk) errors.push('Merkle inclusion proof failed against seal.merkle_root.');

  const rc = rec?.checks || {};
  const artifactConsistent = Boolean(
    rec?.artifact_id &&
    isSha384Prefixed(rc.output_sha384) &&
    rc.output_sha384 === rec.artifact_id,
  );
  checks.artifact_hash_consistent = artifactConsistent;
  if (!artifactConsistent) {
    errors.push('checks.output_sha384 does not match record.artifact_id.');
  }

  if (systemPrompt !== null && systemPrompt !== undefined) {
    const actual = sha384Prefixed(String(systemPrompt));
    const ok = actual === rc.system_prompt_sha384;
    checks.system_prompt_matched = ok;
    if (!ok) errors.push('System prompt SHA-384 mismatch — plaintext does not match signed leaf.');
  }
  if (inputPrompt !== null && inputPrompt !== undefined) {
    const actual = sha384Prefixed(String(inputPrompt));
    const ok = actual === rc.input_prompt_sha384;
    checks.input_prompt_matched = ok;
    if (!ok) errors.push('Input prompt SHA-384 mismatch — plaintext does not match signed leaf.');
  }
  if (outputText !== null && outputText !== undefined) {
    const actual = sha384Prefixed(String(outputText));
    const ok = actual === rc.output_sha384 && actual === rec?.artifact_id;
    checks.output_matched = ok;
    if (!ok) errors.push('Output text SHA-384 mismatch — output was altered after sealing.');
  }

  const ok = errors.length === 0;
  return {
    ok,
    status: ok ? 'SEALED_MATCH' : 'FAILED',
    checks,
    errors,
    recordId: rec?.record_id || null,
    merkleRoot: seal?.merkle_root || null,
    expectedHashes: {
      system_prompt_sha384: rc.system_prompt_sha384 || null,
      input_prompt_sha384: rc.input_prompt_sha384 || null,
      output_sha384: rc.output_sha384 || null,
    },
    summary: ok
      ? `PASS [SEALED_MATCH] — ${TPTP_ALG} record, SEAL, Merkle proof, and supplied hashes match.`
      : `FAIL [FAILED] — ${errors[0] || 'Verification failed.'}`,
  };
}

/**
 * Streams full-file SHA-256/SHA-384/Merkle hash for a model file (safe for multi-GB GGUFs),
 * inspects only the header slice (zero pickle execution / poisoned chat_template block),
 * and optionally enforces read-only (0o444) permissions.
 */
export async function inspectModelForGatekeeper(modelPath, { requireReadOnly = false } = {}) {
  const stat = fs.statSync(modelPath);
  const fullHashes = await hashFileStream(modelPath);

  const sliceLen = Math.min(stat.size, MAX_HEADER_SLICE_BYTES);
  const headerSlice = Buffer.alloc(sliceLen);
  const fd = fs.openSync(modelPath, 'r');
  try {
    if (sliceLen > 0) fs.readSync(fd, headerSlice, 0, sliceLen, 0);
  } finally {
    fs.closeSync(fd);
  }
  const headerInspection = inspectArtifactBuffer(headerSlice, path.basename(modelPath));
  if (headerInspection.blocked) {
    throw new Error(`Gatekeeper refused model "${path.basename(modelPath)}": ${headerInspection.reason}`);
  }

  const readOnly = (stat.mode & 0o222) === 0;
  if (requireReadOnly && !readOnly) {
    throw new Error(`Model file "${modelPath}" is writable. Lock it read-only first: chmod 0444 "${modelPath}"`);
  }

  return {
    tag: path.basename(modelPath),
    sha384: fullHashes.sha384,
    sha256: fullHashes.sha256,
    merkleRoot: fullHashes.merkleRoot,
    sizeBytes: fullHashes.sizeBytes,
    headerSha384: headerInspection.headerHash || null,
    chatTemplateSha384: headerInspection.chatTemplate?.chatTemplateHash || null,
    format: headerInspection.format,
    readOnly,
  };
}

/**
 * Invokes a private loopback HTTP or Unix-domain-socket llama-server backend.
 */
export function invokeUpstreamLlama({
  upstreamUrl = null,
  socketPath = null,
  bearerToken = '',
  endpointPath = '/v1/chat/completions',
  body,
  timeoutMs = 120_000,
  allowRemoteUpstream = false,
}) {
  let effectiveSocket = socketPath || null;
  let parsedUrl = null;

  if (upstreamUrl && /^unix:\/\//i.test(String(upstreamUrl))) {
    effectiveSocket = String(upstreamUrl).slice('unix://'.length);
  } else if (upstreamUrl && !effectiveSocket) {
    parsedUrl = new URL(upstreamUrl);
    if (parsedUrl.protocol !== 'http:') {
      throw new Error(`Unsupported upstream protocol "${parsedUrl.protocol}" — use http:// loopback or unix:// socket.`);
    }
    if (!allowRemoteUpstream && !LOOPBACK_HOSTS.has(parsedUrl.hostname.toLowerCase())) {
      throw new Error(`Refusing non-loopback llama-server host "${parsedUrl.hostname}" (bind llama-server to 127.0.0.1 or a 0600 Unix socket).`);
    }
  }

  if (!effectiveSocket && !parsedUrl) {
    throw new Error('Either upstreamUrl (loopback http:// or unix://) or socketPath is required.');
  }

  const payloadStr = JSON.stringify(body || {});
  const headers = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(payloadStr),
    ...(bearerToken ? { Authorization: `Bearer ${bearerToken}` } : {}),
  };

  const reqOpts = effectiveSocket
    ? { socketPath: effectiveSocket, path: endpointPath, method: 'POST', headers, timeout: timeoutMs }
    : {
        hostname: parsedUrl.hostname,
        port: Number(parsedUrl.port || 80),
        path: endpointPath,
        method: 'POST',
        headers,
        timeout: timeoutMs,
      };

  return new Promise((resolve, reject) => {
    const req = http.request(reqOpts, (res) => {
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > MAX_PROXY_BODY_BYTES) {
          req.destroy(new Error('Upstream llama-server response exceeded 4 MB limit.'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const rawText = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode < 200 || res.statusCode >= 300) {
          reject(Object.assign(new Error(`Upstream llama-server returned HTTP ${res.statusCode}: ${rawText.slice(0, 300)}`), { status: res.statusCode || 502 }));
          return;
        }
        let rawJson;
        try {
          rawJson = JSON.parse(rawText);
        } catch {
          reject(Object.assign(new Error('Upstream llama-server returned invalid JSON.'), { status: 502 }));
          return;
        }
        // Extract response fields for both OpenAI /v1/chat/completions and native /completion
        let outputText = '';
        let finishReason = 'stop';
        let tokenCount = null;
        if (Array.isArray(rawJson.choices) && rawJson.choices[0]) {
          const c0 = rawJson.choices[0];
          outputText = String(c0.message?.content ?? c0.text ?? '');
          finishReason = String(c0.finish_reason || 'stop');
          if (Number.isInteger(rawJson.usage?.completion_tokens)) {
            tokenCount = rawJson.usage.completion_tokens;
          }
        } else if (typeof rawJson.content === 'string') {
          outputText = rawJson.content;
          finishReason = rawJson.stopped_limit ? 'length' : 'stop';
          if (Number.isInteger(rawJson.tokens_predicted)) tokenCount = rawJson.tokens_predicted;
          else if (Number.isInteger(rawJson.usage?.completion_tokens)) tokenCount = rawJson.usage.completion_tokens;
        }
        resolve({ outputText, tokenCount, finishReason, rawJson });
      });
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('Upstream llama-server request timed out.'), { status: 504 })));
    req.on('error', reject);
    req.write(payloadStr);
    req.end();
  });
}

function readHttpJson(req, limitBytes = MAX_PROXY_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) {
        reject(Object.assign(new Error(`Request exceeds ${limitBytes} bytes limit.`), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text.trim()) return resolve({});
      try {
        resolve(JSON.parse(text));
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body.'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function sendJsonRes(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * Option A Node 22 ESM Gatekeeper HTTP server in front of a local llama-server instance.
 * Hashes model & runner binary on startup, verifies optional clearance bundle, proxies
 * /v1/chat/completions and /completion synchronously, and seals TPTP v1.0.2 ML-DSA-65 leaves.
 */
export async function createLlamaGatekeeperServer({
  modelPath,
  modelTag = null,
  upstreamUrl = null,
  socketPath = null,
  bearerToken = '',
  binaryPath = null,
  runnerVersion = 'llama-server',
  backend = 'metal',
  clearanceBundlePath = null,
  requireReadOnly = false,
  authorityKeyPair = null,
  ledgerPath = null,
}) {
  if (!modelPath) throw new Error('modelPath is required.');
  const modelMeta = await inspectModelForGatekeeper(modelPath, { requireReadOnly });
  if (modelTag) modelMeta.tag = String(modelTag).trim();

  let runnerSha384 = null;
  if (binaryPath) {
    const binHashes = await hashFileStream(binaryPath);
    runnerSha384 = binHashes.sha384;
  }

  let clearanceRecordId = null;
  if (clearanceBundlePath) {
    const cBundle = JSON.parse(fs.readFileSync(clearanceBundlePath, 'utf8'));
    const cKeyMap = new Map((cBundle.keys || []).map((k) => [k.key_id, k]));
    const recCheck = verifyTptpRecord(cBundle.record, cKeyMap);
    if (!recCheck.ok) {
      throw new Error(`Clearance bundle signature verification failed: ${recCheck.error}`);
    }
    if (cBundle.record.type === 'VERIFY_REPORT' && cBundle.record.verdict !== 'VERIFIED') {
      throw new Error(`Clearance bundle verdict is "${cBundle.record.verdict}" (expected "VERIFIED").`);
    }
    const targetId = cBundle.pull_target?.artifact_id;
    const legacy256 = cBundle.pull_target?.legacy_sha256;
    if (targetId && targetId !== modelMeta.sha384 && (!legacy256 || legacy256 !== modelMeta.sha256)) {
      throw new Error(`Clearance bundle digest mismatch against model "${modelPath}".`);
    }
    clearanceRecordId = cBundle.record.record_id;
  }

  const keyPair = authorityKeyPair || generateMlDsa65KeyPair('gatekeeper:local-llama');
  const ledger = new ReceiptLedger({ authorityKeyPair: keyPair, epoch: 1, filePath: ledgerPath });
  const bundles = new Map();
  const cleanBackend = normalizeBackend(backend);

  const meta = {
    brand: 'AI Root Port Inference Gatekeeper',
    version: '1.3.0',
    model: modelMeta,
    runner: {
      sha384: runnerSha384,
      version: String(runnerVersion || 'llama-server').trim().slice(0, 80),
      backend: cleanBackend,
    },
    clearanceRecordId,
    signer: publicKeyDescriptor(keyPair).signer,
    keyId: keyPair.key_id,
    alg: TPTP_ALG,
    proto: TPTP_PROTO,
    boundaryNote: INFERENCE_BOUNDARY_NOTE,
  };

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      const method = req.method || 'GET';

      if (method === 'GET' && url.pathname === '/health') {
        sendJsonRes(res, 200, { ok: true, ...meta, receiptCount: bundles.size });
        return;
      }

      if (method === 'GET' && url.pathname === '/receipts') {
        const list = [...bundles.values()].reverse().map((b) => ({
          inferenceId: b.inferenceId,
          createdAt: b.createdAt,
          recordId: b.recordId,
          merkleRoot: b.merkleRoot,
          modelTag: b.model.tag,
          outputSha384: b.hashes.output_sha384,
          tokenCount: b.tokenCount,
          finishReason: b.finishReason,
        }));
        sendJsonRes(res, 200, { ok: true, count: list.length, receipts: list });
        return;
      }

      if (method === 'GET' && url.pathname.startsWith('/receipts/')) {
        const id = decodeURIComponent(url.pathname.slice('/receipts/'.length)).trim();
        const found = bundles.get(id);
        if (!found) return sendJsonRes(res, 404, { ok: false, error: `Receipt "${id}" not found.` });
        sendJsonRes(res, 200, found.tptpBundle, {
          'Content-Disposition': `attachment; filename="${id}.tptp.json"`,
        });
        return;
      }

      if (method === 'POST' && (url.pathname === '/v1/chat/completions' || url.pathname === '/completion')) {
        const body = await readHttpJson(req);
        if (body.stream === true) {
          sendJsonRes(res, 400, {
            ok: false,
            error: 'Streaming SSE not supported in v1 synchronous sealing; omit stream or set stream: false.',
          });
          return;
        }

        let systemPrompt = '';
        let inputPrompt = '';
        if (url.pathname === '/v1/chat/completions' && Array.isArray(body.messages)) {
          systemPrompt = body.messages
            .filter((m) => m?.role === 'system')
            .map((m) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)))
            .join('\n');
          inputPrompt = body.messages
            .filter((m) => m?.role !== 'system')
            .map((m) => `${m?.role || 'user'}: ${typeof m.content === 'string' ? m.content : JSON.stringify(m.content)}`)
            .join('\n');
          if (!inputPrompt) inputPrompt = systemPrompt || JSON.stringify(body.messages);
        } else {
          systemPrompt = String(body.system_prompt || '');
          inputPrompt = String(body.prompt || '');
        }

        const startedAt = new Date().toISOString();
        const upstream = await invokeUpstreamLlama({
          upstreamUrl,
          socketPath,
          bearerToken,
          endpointPath: url.pathname,
          body,
        });
        const completedAt = new Date().toISOString();

        const sealed = attestInferenceRun({
          model: modelMeta,
          clearanceRecordId,
          runner: meta.runner,
          systemPrompt,
          inputPrompt,
          outputText: upstream.outputText,
          params: {
            temperature: body.temperature,
            top_p: body.top_p,
            seed: body.seed,
            max_tokens: body.max_tokens ?? body.n_predict,
          },
          tokenCount: upstream.tokenCount,
          finishReason: upstream.finishReason,
          startedAt,
          completedAt,
          authorityKeyPair: keyPair,
          ledger,
        });

        while (bundles.size >= MAX_GATEKEEPER_BUNDLES) {
          const oldest = bundles.keys().next().value;
          if (oldest) bundles.delete(oldest);
          else break;
        }
        bundles.set(sealed.inferenceId, sealed);

        sendJsonRes(res, 200, upstream.rawJson, {
          'X-TPTP-Proto': TPTP_PROTO,
          'X-TPTP-Alg': TPTP_ALG,
          'X-TPTP-Inference-Id': sealed.inferenceId,
          'X-TPTP-Record-Id': sealed.recordId,
          'X-TPTP-Merkle-Root': sealed.merkleRoot,
          'X-TPTP-Model-Sha384': sealed.model.sha384,
          'X-TPTP-Output-Sha384': sealed.hashes.output_sha384,
          'X-TPTP-Receipt-Path': `/receipts/${sealed.inferenceId}`,
        });
        return;
      }

      sendJsonRes(res, 404, { ok: false, error: 'Route not found.' });
    } catch (err) {
      const status = Number(err.status) || 500;
      sendJsonRes(res, status, { ok: false, error: err.message || 'Internal gatekeeper error.' });
    }
  });

  return {
    server,
    meta,
    ledger,
    getBundle: (id) => bundles.get(id) || null,
  };
}
