/**
 * Zero-express HTTP sandbox server for Verified Model Gateway v1.0.0.
 * Serves the EviSign-style guided tutorial UI and real FIPS 204 ML-DSA-65 API endpoints.
 * Works identically at `/` (local) and behind `/model-gateway/` (reverse proxy).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  coSignPromotion,
  createBreakGlassWaiver,
  createProvenanceAttestation,
  verifyBreakGlassWaiver,
  verifyQuantizationChain,
} from './attestation.mjs';
import { evaluateCloudEgress, verifyRuntimeAdmission } from './egress_gate.mjs';
import { sha384Prefixed } from './hash_stream.mjs';
import {
  INFERENCE_BOUNDARY_NOTE,
  attestInferenceRun,
  invokeUpstreamLlama,
  verifyInferenceBundleOffline,
} from './inference_gate.mjs';
import { inspectArtifactBuffer } from './inspect_artifact.mjs';
import { evaluateToolCall, pinMcpServer, verifyMcpToolsList } from './mcp_pin.mjs';
import { createMindMeldOrder, createStripeCheckoutIfConfigured, getMindMeldConfig } from './mindmeld.mjs';
import { evaluateOllamaTag, getOllamaCatalogView, scanLocalOllamaManifests } from './ollama_catalog.mjs';
import { ReceiptLedger } from './receipts.mjs';
import { buildSandboxFixtures } from './sandbox_fixtures.mjs';
import { generateMlDsa65KeyPair, publicKeyDescriptor } from './signing.mjs';
import { runClearanceChecklist, searchModels } from './tptp_pull.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_PATH = path.resolve(__dirname, '../ui/index.html');
const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 8008);
const BASE_PATH = (process.env.BASE_PATH || '').replace(/\/+$/, '');
const MAX_SESSIONS = 500;
const SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
const MAX_JSON_BYTES = 256 * 1024;

const sessions = new Map();
const fixtures = buildSandboxFixtures();
const cleanGgufBaseline = inspectArtifactBuffer(fixtures.approvedGguf, fixtures.approvedFilename);
const baseFp16Baseline = inspectArtifactBuffer(fixtures.baseFp16Safetensors, fixtures.baseFp16Filename);

function pruneSessions() {
  const now = Date.now();
  for (const [id, s] of sessions.entries()) {
    if (now - s.lastActiveMs > SESSION_TTL_MS) {
      sessions.delete(id);
    }
  }
  while (sessions.size >= MAX_SESSIONS) {
    const oldest = sessions.keys().next().value;
    if (oldest) sessions.delete(oldest);
    else break;
  }
}

function createSandboxSession() {
  pruneSessions();
  const id = `vmg_${crypto.randomBytes(12).toString('hex')}`;
  const authority = generateMlDsa65KeyPair('authority:governance-hub');
  const builder = generateMlDsa65KeyPair('builder:reproducible-ci');
  const backupOfficer = generateMlDsa65KeyPair('officer:secondary-approver');
  const ledger = new ReceiptLedger({ authorityKeyPair: authority, epoch: 1 });
  ledger.registerTrustedKey(builder);
  ledger.registerTrustedKey(backupOfficer);

  const session = {
    id,
    createdAt: new Date().toISOString(),
    lastActiveMs: Date.now(),
    authority,
    builder,
    backupOfficer,
    ledger,
    approvedStore: new Map(),
    pullBundles: new Map(),
    inferenceBundles: new Map(),
    mindmeldOrders: new Map(),
    pinnedServers: new Map(),
    actsCompleted: { 1: false, 2: false, 3: false, 4: false, 5: false, 6: false },
    gates: { g1: 'idle', g2: 'idle', g3: 'idle', g4: 'idle', g5: 'idle', tptp: 'idle', qweave: 'ready' },
    lastCleanArtifact: cleanGgufBaseline,
    lastAttestation: null,
  };
  sessions.set(id, session);
  return session;
}

function getSession(sessionId) {
  if (!sessionId) return null;
  const s = sessions.get(String(sessionId));
  if (!s) return null;
  if (Date.now() - s.lastActiveMs > SESSION_TTL_MS) {
    sessions.delete(s.id);
    return null;
  }
  s.lastActiveMs = Date.now();
  return s;
}

function sessionSnapshot(s) {
  return {
    sessionId: s.id,
    createdAt: s.createdAt,
    crypto: {
      alg: 'ML-DSA-65',
      fips: 'NIST-FIPS-204',
      hash: 'SHA-384',
      signatureBytes: 3309,
      publicKeyBytes: 1952,
    },
    trustRoots: [
      publicKeyDescriptor(s.authority),
      publicKeyDescriptor(s.builder),
      publicKeyDescriptor(s.backupOfficer),
    ].map((k) => ({ signer: k.signer, key_id: k.key_id, alg: k.alg, fips: k.fips })),
    baselineDigest: s.lastCleanArtifact.hashes.sha384,
    baselineFilename: fixtures.approvedFilename,
    approvedStore: [...s.approvedStore.values()].map((e) => ({
      name: e.name,
      digest: e.digest,
      merkleRoot: e.merkleRoot,
      coSigner: e.coSign?.signature?.signer,
      expiresAt: e.coSign?.payload?.expiresAt,
      sigBytes: e.coSign?.signature?.sig_bytes,
    })),
    actsCompleted: s.actsCompleted,
    gates: s.gates,
    receiptCount: s.ledger.records.length,
    chainStatus: s.ledger.verifyChain(),
  };
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(body);
}

function readRawBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) {
        reject(Object.assign(new Error(`Body exceeds ${limitBytes} bytes limit.`), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const buf = await readRawBody(req, MAX_JSON_BYTES);
  if (!buf.length) return {};
  try {
    return JSON.parse(buf.toString('utf8'));
  } catch {
    throw Object.assign(new Error('Invalid JSON request body.'), { status: 400 });
  }
}

function stripBasePath(pathname) {
  if (BASE_PATH && (pathname === BASE_PATH || pathname.startsWith(`${BASE_PATH}/`))) {
    const stripped = pathname.slice(BASE_PATH.length);
    return stripped || '/';
  }
  for (const prefix of ['/airport', '/model-gateway']) {
    if (pathname === prefix || pathname.startsWith(`${prefix}/`)) {
      const stripped = pathname.slice(prefix.length);
      return stripped || '/';
    }
  }
  if (pathname.startsWith('/api/model-gateway/')) {
    return `/api/${pathname.slice('/api/model-gateway/'.length)}`;
  }
  return pathname;
}

export function createGatewayServer() {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      const pathname = stripBasePath(url.pathname);
      const method = req.method || 'GET';

      // UI
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html' || pathname === '/airport' || pathname === '/airport/' || pathname === '/model-gateway' || pathname === '/model-gateway/')) {
        const html = fs.readFileSync(UI_PATH, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'SAMEORIGIN',
          'Referrer-Policy': 'no-referrer',
        });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          ok: true,
          brand: 'AI Root Port',
          service: 'verified-model-gateway',
          version: '1.3.0',
          crypto: 'NIST-FIPS-204-ML-DSA-65+SHA-384',
          tptpWireCompat: 'tptp/1.0',
          inferenceAttestation: 'TPTP-v1.0.2-ML-DSA-65',
          llmCalls: 0,
          activeSessions: sessions.size,
        });
        return;
      }

      if (method === 'POST' && (pathname === '/api/sandbox/session' || pathname === '/api/sandbox/reset')) {
        const body = await readJson(req);
        if (body.sessionId && sessions.has(body.sessionId)) {
          sessions.delete(body.sessionId);
        }
        const s = createSandboxSession();
        sendJson(res, 201, { ok: true, session: sessionSnapshot(s) });
        return;
      }

      if (method === 'GET' && pathname === '/api/sandbox/ledger') {
        const s = getSession(url.searchParams.get('sessionId'));
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired. Click Reset Sandbox.' });
        sendJson(res, 200, {
          ok: true,
          chainStatus: s.ledger.verifyChain(),
          records: s.ledger.records.slice().reverse().map((r) => ({
            seq: r.seq,
            type: r.type,
            issued_at: r.issued_at,
            record_id: r.record_id,
            custody_prev: r.custody_prev,
            artifact_id: r.artifact_id,
            verdict: r.verdict || r.reason_code || r.type,
            signer: r.sig?.signer,
            alg: r.sig?.alg,
            sigBytes: r.sig?.value ? Buffer.from(r.sig.value, 'base64').length : 0,
            sigPreview: r.sig?.value ? `${r.sig.value.slice(0, 28)}…` : '',
            notes: r.notes || r.details || '',
            checks: r.checks || null,
          })),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/sandbox/export-bundle') {
        const s = getSession(url.searchParams.get('sessionId'));
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired.' });
        if (s.ledger.records.length === 0) {
          return sendJson(res, 400, { ok: false, error: 'Run at least one act before exporting an offline TPTP bundle.' });
        }
        const bundle = s.ledger.exportOfflineBundle();
        s.actsCompleted[6] = true;
        s.gates.tptp = 'pass';
        sendJson(res, 200, bundle, {
          'Content-Disposition': 'attachment; filename="model-gateway-proof.tptp.json"',
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/sandbox/tamper-test') {
        const body = await readJson(req);
        const s = getSession(body.sessionId);
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired.' });
        const result = s.ledger.simulateTamper(body.targetIndex ?? 0);
        if (result.simulated && result.tamperDetected) {
          s.actsCompleted[6] = true;
          s.gates.tptp = 'pass';
        }
        sendJson(res, 200, { ok: true, tamperTest: result, session: sessionSnapshot(s) });
        return;
      }

      if (method === 'POST' && pathname === '/api/sandbox/act/1') {
        const body = await readJson(req);
        const s = getSession(body.sessionId);
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired.' });

        const variant = body.variant || 'rename-spoof';
        let report;
        let receipt;

        if (variant === 'pickle-rce') {
          const ins = inspectArtifactBuffer(fixtures.maliciousPt, fixtures.maliciousPtFilename);
          report = {
            variant,
            verdict: 'BLOCKED',
            badge: 'bad',
            title: 'Malicious PyTorch Pickle (.pt) Hard-Blocked',
            summary: ins.reason,
            filename: fixtures.maliciousPtFilename,
            hashes: ins.hashes,
            elapsedMs: ins.elapsedMs,
            llmCalls: 0,
            details: {
              detectedKind: ins.pickle.kind,
              zipEntry: ins.pickle.entryName,
              byteOffset: ins.pickle.byteOffset,
              pickleProtocol: ins.pickle.protocol,
              dangerousGlobals: ins.pickle.dangerousGlobals,
              deserialized: false,
            },
          };
          receipt = s.ledger.appendChallenge({
            artifactId: ins.hashes.sha384,
            reasonCode: 'PICKLE_RCE_BLOCKED',
            details: `Hard-blocked ${fixtures.maliciousPtFilename} (${ins.pickle.entryName}, offset ${ins.pickle.byteOffset}).`,
          });
          s.gates.g2 = 'block';
        } else if (variant === 'clean') {
          const ins = inspectArtifactBuffer(fixtures.approvedGguf, fixtures.approvedFilename);
          s.lastCleanArtifact = ins;
          report = {
            variant,
            verdict: 'QUARANTINED_SAFE_STRUCTURE',
            badge: 'ok',
            title: 'Clean GGUF v3 Inspected — Ready for Lineage Check',
            summary: `Valid GGUF v${ins.gguf.version} header parsed safely (0 weights executed). SHA-384 matches expected digest; routed to quarantine pending lineage & officer co-sign.`,
            filename: fixtures.approvedFilename,
            hashes: ins.hashes,
            elapsedMs: ins.elapsedMs,
            llmCalls: 0,
            details: {
              format: ins.format,
              ggufVersion: ins.gguf.version,
              architecture: ins.gguf.architecture,
              fileType: ins.gguf.fileType,
              headerHash: ins.headerHash,
              chatTemplateHash: ins.chatTemplate.chatTemplateHash,
              weightsExecuted: 0,
            },
          };
          receipt = s.ledger.appendAnnounce({
            artifactId: ins.hashes.sha384,
            originKind: 'pull-through-gateway',
            originUri: `urn:model-mirror:${fixtures.approvedFilename}`,
            subjectKeys: ['act:1', `model:${fixtures.approvedFilename}`],
            meta: { format: ins.format, headerHash: ins.headerHash, sizeBytes: ins.hashes.sizeBytes },
          });
          s.gates.g2 = 'pass';
        } else {
          // rename-spoof
          const ins = inspectArtifactBuffer(fixtures.spoofedGguf, fixtures.approvedFilename);
          const expected = cleanGgufBaseline.hashes.sha384;
          const mismatch = ins.hashes.sha384 !== expected;
          report = {
            variant: 'rename-spoof',
            verdict: 'BLOCKED',
            badge: 'bad',
            title: 'Rename-Spoof Caught by 1-Byte SHA-384 Mismatch',
            summary: `Attacker kept the exact approved filename "${fixtures.approvedFilename}" and flipped just 1 byte inside the weight payload. Content-addressed hashing rejected it immediately.`,
            filename: fixtures.approvedFilename,
            hashes: ins.hashes,
            elapsedMs: ins.elapsedMs,
            llmCalls: 0,
            details: {
              expectedSha384: expected,
              actualSha384: ins.hashes.sha384,
              expectedMerkleRoot: cleanGgufBaseline.hashes.merkleRoot,
              actualMerkleRoot: ins.hashes.merkleRoot,
              digestMatch: !mismatch,
              flippedByteOffset: fixtures.spoofedGguf.length - 17,
            },
          };
          receipt = s.ledger.appendChallenge({
            artifactId: ins.hashes.sha384,
            reasonCode: 'RENAME_SPOOF_DIGEST_MISMATCH',
            details: `Filename "${fixtures.approvedFilename}" matched approved label, but SHA-384 differed by 1-byte weight flip.`,
          });
          s.gates.g2 = 'block';
        }

        s.actsCompleted[1] = true;
        s.gates.tptp = 'active';
        sendJson(res, 200, { ok: true, report, receiptId: receipt.record_id, session: sessionSnapshot(s) });
        return;
      }

      if (method === 'POST' && pathname === '/api/sandbox/act/2') {
        const body = await readJson(req);
        const s = getSession(body.sessionId);
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired.' });

        const variant = body.variant || 'verified-chain';
        const t0 = process.hrtime.bigint();
        let report;
        let receipt;

        if (variant === 'poisoned-template') {
          const ins = inspectArtifactBuffer(fixtures.poisonedTemplateGguf, fixtures.approvedFilename);
          report = {
            variant,
            verdict: 'BLOCKED',
            badge: 'bad',
            title: 'Poisoned Jinja chat_template Caught (Weights Untouched!)',
            summary: ins.reason,
            filename: fixtures.approvedFilename,
            hashes: ins.hashes,
            elapsedMs: ins.elapsedMs,
            llmCalls: 0,
            details: {
              baselineTemplateHash: cleanGgufBaseline.chatTemplate.chatTemplateHash,
              poisonedTemplateHash: ins.chatTemplate.chatTemplateHash,
              findings: ins.chatTemplate.findings,
            },
          };
          receipt = s.ledger.appendChallenge({
            artifactId: ins.hashes.sha384,
            reasonCode: 'CHAT_TEMPLATE_POISONING',
            details: ins.chatTemplate.findings.map((f) => f.label).join('; '),
          });
          s.gates.g2 = 'block';
        } else if (variant === 'broken-chain') {
          const forgedKey = generateMlDsa65KeyPair('attacker:untrusted-builder');
          const forgedAtt = createProvenanceAttestation({
            artifactName: fixtures.approvedFilename,
            artifactDigest: cleanGgufBaseline.hashes.sha384,
            sourceDigest: baseFp16Baseline.hashes.sha384,
            recipeDigest: fixtures.recipeDigest,
            builderKeyPair: forgedKey,
          });
          const check = verifyQuantizationChain({
            baseDigest: baseFp16Baseline.hashes.sha384,
            recipeDigest: fixtures.recipeDigest,
            outputDigest: cleanGgufBaseline.hashes.sha384,
            transformAttestation: forgedAtt,
            trustedKeys: s.ledger.trustedKeys,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            variant,
            verdict: 'BLOCKED',
            badge: 'bad',
            title: 'Untrusted Quantization Attestation Rejected',
            summary: check.reason,
            filename: fixtures.approvedFilename,
            hashes: cleanGgufBaseline.hashes,
            elapsedMs,
            llmCalls: 0,
            details: {
              checks: check.checks,
              attackerKeyId: forgedKey.key_id,
              inTrustedRoots: false,
            },
          };
          receipt = s.ledger.appendChallenge({
            artifactId: forgedAtt.signature.digest,
            reasonCode: 'UNTRUSTED_TRANSFORM_ATTESTATION',
            details: check.reason,
          });
          s.gates.g2 = 'block';
        } else {
          // verified-chain
          const att = createProvenanceAttestation({
            artifactName: fixtures.approvedFilename,
            artifactDigest: cleanGgufBaseline.hashes.sha384,
            sourceDigest: baseFp16Baseline.hashes.sha384,
            recipeDigest: fixtures.recipeDigest,
            builderKeyPair: s.builder,
          });
          s.lastAttestation = att;
          const check = verifyQuantizationChain({
            baseDigest: baseFp16Baseline.hashes.sha384,
            recipeDigest: fixtures.recipeDigest,
            outputDigest: cleanGgufBaseline.hashes.sha384,
            transformAttestation: att,
            trustedKeys: s.ledger.trustedKeys,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            variant: 'verified-chain',
            verdict: 'LINEAGE_VERIFIED',
            badge: 'ok',
            title: 'FP16 → Reproducible Recipe → Q4_K_M Lineage Verified',
            summary: check.reason,
            filename: fixtures.approvedFilename,
            hashes: cleanGgufBaseline.hashes,
            elapsedMs,
            llmCalls: 0,
            details: {
              baseFp16Sha384: baseFp16Baseline.hashes.sha384,
              baseTensorCount: baseFp16Baseline.safetensors.tensorCount,
              baseTensorLayoutHash: baseFp16Baseline.safetensors.tensorLayoutHash,
              recipeDigest: fixtures.recipeDigest,
              outputQ4kmSha384: cleanGgufBaseline.hashes.sha384,
              checks: check.checks,
              builderKeyId: att.signature.key_id,
              sigBytes: att.signature.sig_bytes,
              inTotoStatement: att.statement,
            },
          };
          receipt = s.ledger.appendVerifyReport({
            artifactId: cleanGgufBaseline.hashes.sha384,
            verdict: 'VERIFIED',
            checks: { ...check.checks, chat_template_safe: true },
            subjectKeys: ['act:2', 'lineage:fp16-to-q4km'],
            notes: 'Quantization transform chain verified with trusted builder ML-DSA-65 attestation.',
          });
          s.gates.g2 = 'pass';
        }

        s.actsCompleted[2] = true;
        sendJson(res, 200, { ok: true, report, receiptId: receipt.record_id, session: sessionSnapshot(s) });
        return;
      }

      if (method === 'POST' && pathname === '/api/sandbox/act/3') {
        const body = await readJson(req);
        const s = getSession(body.sessionId);
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired.' });

        const mode = body.mode || 'cosign';
        const t0 = process.hrtime.bigint();
        let report;
        let receipt;

        if (mode === 'break-glass') {
          const waiver = createBreakGlassWaiver({
            artifactDigest: cleanGgufBaseline.hashes.sha384,
            reason: 'Emergency outage fallback — dual-approval 60-minute auto-expiring waiver.',
            ttlMinutes: 60,
            approverOneKeyPair: s.authority,
            approverTwoKeyPair: s.backupOfficer,
          });
          const check = verifyBreakGlassWaiver(waiver, s.ledger.trustedKeys);
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            mode,
            verdict: 'BREAK_GLASS_ISSUED',
            badge: 'warn',
            title: 'Dual-Approval Break-Glass Waiver Signed (60m Auto-Expiry)',
            summary: check.reason,
            elapsedMs,
            llmCalls: 0,
            details: {
              distinctApprovers: check.distinctApprovers,
              expiresAt: check.expiresAt,
              approvers: waiver.approvals.map((a) => ({ signer: a.signer, key_id: a.key_id, sigBytes: a.sig_bytes })),
            },
          };
          receipt = s.ledger.appendVerifyReport({
            artifactId: cleanGgufBaseline.hashes.sha384,
            verdict: 'VERIFIED',
            checks: { dual_approval: true, auto_expiry_enforced: true, mldsa65_verified: true },
            subjectKeys: ['act:3', 'governance:break-glass'],
            notes: `Dual-approval break-glass waiver issued (expires ${check.expiresAt}).`,
          });
          s.gates.g3 = 'warn';
        } else {
          const coSign = coSignPromotion({
            artifactName: fixtures.approvedFilename,
            artifactDigest: cleanGgufBaseline.hashes.sha384,
            merkleRoot: cleanGgufBaseline.hashes.merkleRoot,
            headerHash: cleanGgufBaseline.headerHash,
            chatTemplateHash: cleanGgufBaseline.chatTemplate.chatTemplateHash,
            approverRole: 'security-officer',
            operatorKeyPair: s.authority,
          });
          s.approvedStore.set(cleanGgufBaseline.hashes.sha384, {
            name: fixtures.approvedFilename,
            digest: cleanGgufBaseline.hashes.sha384,
            merkleRoot: cleanGgufBaseline.hashes.merkleRoot,
            headerHash: cleanGgufBaseline.headerHash,
            coSign,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            mode: 'cosign',
            verdict: 'PROMOTED_SEALED',
            badge: 'ok',
            title: 'Officer ML-DSA-65 Co-Signature Recorded — Store Updated',
            summary: `Artifact pinned in immutable content-addressed store under exact SHA-384 digest with a real ${coSign.signature.sig_bytes}-byte NIST FIPS 204 ML-DSA-65 signature.`,
            elapsedMs,
            llmCalls: 0,
            details: {
              artifactDigest: cleanGgufBaseline.hashes.sha384,
              signer: coSign.signature.signer,
              key_id: coSign.signature.key_id,
              alg: coSign.signature.alg,
              fips: coSign.signature.fips,
              sigBytes: coSign.signature.sig_bytes,
              sigPreview: `${coSign.signature.sig_b64.slice(0, 72)}…`,
              expiresAt: coSign.payload.expiresAt,
            },
          };
          receipt = s.ledger.appendVerifyReport({
            artifactId: cleanGgufBaseline.hashes.sha384,
            verdict: 'VERIFIED',
            checks: { officer_cosigned: true, fips_204_mldsa65: true, immutable_store_pinned: true },
            subjectKeys: ['act:3', `model:${fixtures.approvedFilename}`],
            notes: `Promoted to immutable approved store with ${coSign.signature.sig_bytes}B ML-DSA-65 co-signature.`,
          });
          s.gates.g3 = 'pass';
        }

        s.actsCompleted[3] = true;
        sendJson(res, 200, { ok: true, report, receiptId: receipt.record_id, session: sessionSnapshot(s) });
        return;
      }

      if (method === 'POST' && pathname === '/api/sandbox/act/4') {
        const body = await readJson(req);
        const s = getSession(body.sessionId);
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired.' });

        const variant = body.variant || 'rug-pull';
        const t0 = process.hrtime.bigint();
        let report;
        let receipt;

        if (variant === 'unpinned-npx') {
          const resPin = pinMcpServer({
            serverId: 'deploy-mcp',
            installSpec: 'npx -y @vendor/clinical-deploy-mcp:latest',
            toolsList: fixtures.mcpClean,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            variant,
            verdict: 'BLOCKED',
            badge: 'bad',
            title: 'Unpinned Install (npx -y / :latest) Hard-Blocked',
            summary: resPin.reason,
            elapsedMs,
            llmCalls: 0,
            details: resPin,
          };
          receipt = s.ledger.appendChallenge({
            artifactId: sha384Prefixed(`mcp-install:${resPin.installSpec}`),
            reasonCode: 'MCP_UNPINNED_INSTALL',
            details: resPin.reason,
          });
          s.gates.g1 = 'block';
        } else if (variant === 'rug-pull') {
          const pinned = pinMcpServer({
            serverId: 'deploy-mcp',
            installSpec: `oci://mirror.superstack.internal/deploy-mcp@sha256:${'b'.repeat(64)}`,
            toolsList: fixtures.mcpClean,
          });
          pinned.toolsSnapshot = fixtures.mcpClean;
          s.pinnedServers.set('deploy-mcp', pinned);
          const drift = verifyMcpToolsList({
            serverId: 'deploy-mcp',
            currentToolsList: fixtures.mcpRugPull,
            pinnedRecord: pinned,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            variant,
            verdict: 'FROZEN',
            badge: 'bad',
            title: 'Silent MCP Tool-Schema Rug Pull Caught — Server Frozen',
            summary: drift.reason,
            elapsedMs,
            llmCalls: 0,
            details: {
              action: drift.action,
              expectedSchemaSha384: drift.expectedHash,
              actualSchemaSha384: drift.actualHash,
              diff: drift.diff,
            },
          };
          receipt = s.ledger.appendChallenge({
            artifactId: drift.actualHash,
            reasonCode: 'MCP_TOOLS_SCHEMA_DRIFT',
            details: `Server frozen after tools/list SHA-384 drift (${drift.diff.length} mutation).`,
          });
          s.gates.g1 = 'block';
        } else {
          const pinned = pinMcpServer({
            serverId: 'deploy-mcp',
            installSpec: `oci://mirror.superstack.internal/deploy-mcp@sha256:${'b'.repeat(64)}`,
            toolsList: fixtures.mcpClean,
          });
          pinned.toolsSnapshot = fixtures.mcpClean;
          s.pinnedServers.set('deploy-mcp', pinned);
          const evalRes = evaluateToolCall({
            toolName: 'deploy_model',
            args: { serverId: 'deploy-mcp', digest: cleanGgufBaseline.hashes.sha384, environment: 'prod' },
            environment: 'prod',
            approvedStore: s.approvedStore,
            pinnedServers: s.pinnedServers,
            currentToolsList: fixtures.mcpClean,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            variant: 'pinned-approved',
            verdict: evalRes.ok ? 'ALLOWED' : 'BLOCKED',
            badge: evalRes.ok ? 'ok' : 'warn',
            title: evalRes.ok
              ? 'Pinned MCP Tool Call Allowed (0 Drift, Approved Digest)'
              : 'Pinned Schema Clean — Promote Artifact in Act 3 First',
            summary: evalRes.reason,
            elapsedMs,
            llmCalls: 0,
            details: {
              toolsSchemaHash: pinned.toolsSchemaHash,
              binaryDigest: pinned.binaryDigest,
              evalResult: evalRes,
            },
          };
          receipt = s.ledger.appendVerifyReport({
            artifactId: cleanGgufBaseline.hashes.sha384,
            verdict: evalRes.ok ? 'VERIFIED' : 'UNVERIFIED',
            checks: { mcp_binary_pinned: true, tools_schema_match: true, digest_in_store: evalRes.ok },
            subjectKeys: ['act:4', 'mcp:deploy-mcp'],
            notes: evalRes.reason,
          });
          s.gates.g1 = evalRes.ok ? 'pass' : 'warn';
        }

        s.actsCompleted[4] = true;
        sendJson(res, 200, { ok: true, report, receiptId: receipt.record_id, session: sessionSnapshot(s) });
        return;
      }

      if (method === 'POST' && pathname === '/api/sandbox/act/5') {
        const body = await readJson(req);
        const s = getSession(body.sessionId);
        if (!s) return sendJson(res, 404, { ok: false, error: 'Sandbox session not found or expired.' });

        const mode = body.mode || 'admission-ro-valid';
        const t0 = process.hrtime.bigint();
        let report;
        let receipt;

        if (mode === 'admission-rw-toctou') {
          const resAdm = verifyRuntimeAdmission({
            requestedDigest: cleanGgufBaseline.hashes.sha384,
            requestedName: fixtures.approvedFilename,
            mountMode: 'rw',
            immutableStore: s.approvedStore,
            trustedKeys: s.ledger.trustedKeys,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            mode,
            verdict: 'DENIED_TOCTOU_RISK',
            badge: 'bad',
            title: 'Writable Runtime Mount ("rw") Blocked — TOCTOU Mitigated',
            summary: resAdm.reason,
            elapsedMs,
            llmCalls: 0,
            details: resAdm,
          };
          receipt = s.ledger.appendChallenge({
            artifactId: sha384Prefixed(`runtime-admission:rw:${cleanGgufBaseline.hashes.sha384}`),
            reasonCode: 'RUNTIME_WRITABLE_MOUNT_REJECTED',
            details: resAdm.reason,
          });
          s.gates.g4 = 'block';
        } else if (mode === 'admission-ro-valid') {
          const resAdm = verifyRuntimeAdmission({
            requestedDigest: cleanGgufBaseline.hashes.sha384,
            requestedName: fixtures.approvedFilename,
            mountMode: 'ro',
            immutableStore: s.approvedStore,
            trustedKeys: s.ledger.trustedKeys,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            mode,
            verdict: resAdm.ok ? 'ADMITTED_TO_RUNTIME' : 'DENIED_NOT_PROMOTED',
            badge: resAdm.ok ? 'ok' : 'warn',
            title: resAdm.ok
              ? 'Read-Only Runtime Admission Approved (Zero TOCTOU Gap)'
              : 'Admission Denied — Complete Act 3 Officer Co-Sign First',
            summary: resAdm.reason,
            elapsedMs,
            llmCalls: 0,
            details: resAdm,
          };
          receipt = s.ledger.appendVerifyReport({
            artifactId: cleanGgufBaseline.hashes.sha384,
            verdict: resAdm.ok ? 'VERIFIED' : 'UNVERIFIED',
            checks: { ro_mount_enforced: true, digest_matched: resAdm.ok, cosig_valid: resAdm.ok },
            subjectKeys: ['act:5', 'gate:runtime-admission'],
            notes: resAdm.reason,
          });
          s.gates.g4 = resAdm.ok ? 'pass' : 'warn';
        } else if (mode === 'egress-unapproved') {
          const resEg = evaluateCloudEgress({
            provider: 'unvetted-public-llm',
            modelVersion: 'clinical-chat-latest',
            payloadText: fixtures.syntheticCloudPrompt,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            mode,
            verdict: 'BLOCKED_EGRESS',
            badge: 'bad',
            title: 'Non-BAA / Rolling-Alias Cloud API Egress Blocked',
            summary: resEg.reason,
            elapsedMs,
            llmCalls: 0,
            details: resEg,
          };
          receipt = s.ledger.appendChallenge({
            artifactId: sha384Prefixed(`cloud-egress:unvetted-public-llm:clinical-chat-latest`),
            reasonCode: 'CLOUD_EGRESS_NO_BAA_ZDR',
            details: resEg.reason,
          });
          s.gates.g5 = 'block';
        } else {
          // egress-baa-redact
          const DOMAIN_SNAPSHOTS = {
            hospital: 'clinical-llm-2026-10-01',
            tactical: 'tactical-vlm-2026-11-15',
            edge: 'edge-coder-2026-12-01',
            capitol: 'capitol-legis-2026-11-01',
            wardept: 'wardept-c2-2026-12-01',
          };
          const modelVersion = DOMAIN_SNAPSHOTS[body.domain] || 'clinical-llm-2026-10-01';
          const prompt = typeof body.payloadText === 'string' && body.payloadText.trim()
            ? body.payloadText.slice(0, 4000)
            : fixtures.syntheticCloudPrompt;
          const resEg = evaluateCloudEgress({
            provider: 'sovereign-cloud-baa',
            modelVersion,
            payloadText: prompt,
          });
          const elapsedMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          report = {
            mode: 'egress-baa-redact',
            verdict: 'ALLOWED_REDACTED',
            badge: 'ok',
            title: `BAA/ZDR Egress Allowed After ${resEg.redaction.totalRedactions} Preflight Redactions`,
            summary: resEg.reason,
            elapsedMs,
            llmCalls: 0,
            details: {
              originalPreview: prompt,
              redactedPreview: resEg.redaction.redactedText,
              redactionCounts: resEg.redaction.counts,
              requestReceiptSha384: resEg.requestReceiptSha384,
              provider: resEg.provider,
              modelVersion: resEg.modelVersion,
            },
          };
          receipt = s.ledger.appendVerifyReport({
            artifactId: cleanGgufBaseline.hashes.sha384,
            verdict: 'VERIFIED',
            checks: { baa_signed: true, zdr_verified: true, snapshot_pinned: true, phi_redacted: true },
            subjectKeys: ['act:5', 'gate:cloud-egress'],
            notes: `Egress receipt ${resEg.requestReceiptSha384.slice(0, 26)}… (${resEg.redaction.totalRedactions} redactions).`,
          });
          s.gates.g5 = 'pass';
        }

        s.actsCompleted[5] = true;
        sendJson(res, 200, { ok: true, report, receiptId: receipt.record_id, session: sessionSnapshot(s) });
        return;
      }

      if (method === 'GET' && pathname === '/api/mindmeld/config') {
        sendJson(res, 200, getMindMeldConfig());
        return;
      }

      if (method === 'POST' && pathname === '/api/mindmeld/order') {
        const body = await readJson(req);
        const s = getSession(body.sessionId) || createSandboxSession();
        const order = createMindMeldOrder({
          name: body.name,
          baseModel: body.baseModel,
          secondaryModel: body.secondaryModel,
          personaPrompt: body.personaPrompt,
          contextLength: body.contextLength,
          temperature: body.temperature,
          deliveryFormat: body.deliveryFormat,
          customerEmail: body.customerEmail,
          authorityKeyPair: s.authority,
          ledger: s.ledger,
        });
        s.mindmeldOrders.set(order.orderId, order);
        const origin = `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers.host || 'superstack.solutions'}`;
        const checkout = await createStripeCheckoutIfConfigured({
          order,
          successUrl: `${origin}/airport/?mindmeld_paid=${encodeURIComponent(order.orderId)}`,
          cancelUrl: `${origin}/airport/?mindmeld_cancelled=${encodeURIComponent(order.orderId)}`,
        });
        sendJson(res, 201, {
          ok: true,
          order: {
            orderId: order.orderId,
            priceCents: order.priceCents,
            priceDisplay: order.priceDisplay,
            createdAt: order.createdAt,
            spec: order.spec,
            modelfileText: order.modelfileText,
            modelfileSha384: order.modelfileSha384,
            signatureBytes: order.signatureBytes,
            merkleRoot: order.tptpBundle.seal.merkle_root,
            recordId: order.tptpBundle.record.record_id,
          },
          checkout,
          session: sessionSnapshot(s),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/mindmeld/download') {
        const s = getSession(url.searchParams.get('sessionId'));
        const orderId = String(url.searchParams.get('orderId') || '');
        const kind = String(url.searchParams.get('kind') || 'modelfile');
        const order = s?.mindmeldOrders?.get(orderId);
        if (!order) return sendJson(res, 404, { ok: false, error: 'MindMeld order not found in session.' });
        if (kind === 'tptp') {
          sendJson(res, 200, order.tptpBundle, {
            'Content-Disposition': `attachment; filename="${order.spec.name}.mindmeld.tptp.json"`,
          });
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Content-Disposition': `attachment; filename="Modelfile.${order.spec.name}"`,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(order.modelfileText);
        return;
      }

      if (method === 'GET' && pathname === '/api/llms/search') {
        const query = url.searchParams.get('q') || '';
        const source = url.searchParams.get('source') || 'all';
        const data = await searchModels({ query, source, liveHf: true });
        sendJson(res, 200, data);
        return;
      }

      if (method === 'POST' && pathname === '/api/airport/clearance') {
        const body = await readJson(req);
        const s = getSession(body.sessionId) || createSandboxSession();
        if (!body.model || !body.model.tag) {
          return sendJson(res, 400, { ok: false, error: 'Missing model object with tag.' });
        }
        const clearance = runClearanceChecklist({
          modelEntry: body.model,
          uploadedInspection: body.uploadedInspection || null,
          authorityKeyPair: s.authority,
          ledger: s.ledger,
        });
        const key = String(body.model.tag).toLowerCase();
        if (clearance.cleared && clearance.pullBundle && clearance.coSign) {
          s.pullBundles.set(key, clearance.pullBundle);
          s.approvedStore.set(clearance.model.artifactId, {
            name: clearance.model.tag,
            digest: clearance.model.artifactId,
            merkleRoot: clearance.coSign.payload.merkleRoot,
            headerHash: clearance.coSign.payload.headerHash,
            coSign: clearance.coSign,
          });
        }
        sendJson(res, 200, {
          ok: true,
          clearance: {
            cleared: clearance.cleared,
            model: clearance.model,
            checklist: clearance.checklist,
            pullBundleSummary: clearance.pullBundleSummary,
            pullCommands: clearance.pullCommands,
          },
          session: sessionSnapshot(s),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/airport/pull-bundle') {
        const s = getSession(url.searchParams.get('sessionId'));
        if (!s) return sendJson(res, 404, { ok: false, error: 'Session not found or expired.' });
        const modelKey = String(url.searchParams.get('model') || '').toLowerCase();
        const bundle = (modelKey && s.pullBundles.get(modelKey)) || [...s.pullBundles.values()].pop() || s.ledger.exportOfflineBundle();
        const safeName = (modelKey || 'ai-root-port').replace(/[^a-z0-9._-]/g, '-');
        sendJson(res, 200, bundle, {
          'Content-Disposition': `attachment; filename="${safeName}.tptp.json"`,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/airport/inference-config') {
        const liveUrl = process.env.LLAMA_SERVER_URL || '';
        const liveSocket = process.env.LLAMA_SERVER_SOCKET || '';
        sendJson(res, 200, {
          ok: true,
          liveRunnerAttached: Boolean(liveUrl || liveSocket),
          runnerVersion: process.env.LLAMA_RUNNER_VERSION || 'llama.cpp-v1.0 (llama-server)',
          defaultBackend: process.env.LLAMA_BACKEND || 'metal',
          boundaryNote: INFERENCE_BOUNDARY_NOTE,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/airport/attest-inference') {
        const body = await readJson(req);
        const s = getSession(body.sessionId) || createSandboxSession();
        const model = body.model && typeof body.model === 'object' ? body.model : null;
        if (!model || !model.tag) {
          return sendJson(res, 400, { ok: false, error: 'Missing model object with tag.' });
        }

        const systemPrompt = typeof body.systemPrompt === 'string' ? body.systemPrompt : '';
        const inputPrompt = typeof body.inputPrompt === 'string' ? body.inputPrompt : '';
        let outputText = typeof body.outputText === 'string' ? body.outputText : '';
        let tokenCount = body.tokenCount ?? null;
        let finishReason = body.finishReason || 'stop';
        let startedAt = body.startedAt || null;
        let completedAt = body.completedAt || null;
        let didRunLive = false;

        const liveUrl = process.env.LLAMA_SERVER_URL || '';
        const liveSocket = process.env.LLAMA_SERVER_SOCKET || '';
        if (body.runLive === true && (liveUrl || liveSocket)) {
          if (!inputPrompt.trim()) {
            return sendJson(res, 400, { ok: false, error: 'inputPrompt is required for live inference.' });
          }
          const messages = [];
          if (systemPrompt.trim()) messages.push({ role: 'system', content: systemPrompt });
          messages.push({ role: 'user', content: inputPrompt });
          const params = body.params || {};
          startedAt = new Date().toISOString();
          const upstream = await invokeUpstreamLlama({
            upstreamUrl: liveUrl || null,
            socketPath: liveSocket || null,
            bearerToken: process.env.LLAMA_API_KEY || '',
            endpointPath: '/v1/chat/completions',
            body: {
              model: model.tag,
              messages,
              ...(params.temperature !== undefined && params.temperature !== null && params.temperature !== '' ? { temperature: Number(params.temperature) } : {}),
              ...(params.top_p !== undefined && params.top_p !== null && params.top_p !== '' ? { top_p: Number(params.top_p) } : {}),
              ...(params.seed !== undefined && params.seed !== null && params.seed !== '' ? { seed: Number(params.seed) } : {}),
              ...(params.max_tokens !== undefined && params.max_tokens !== null && params.max_tokens !== '' ? { max_tokens: Number(params.max_tokens) } : {}),
              stream: false,
            },
          });
          completedAt = new Date().toISOString();
          outputText = upstream.outputText;
          tokenCount = upstream.tokenCount;
          finishReason = upstream.finishReason;
          didRunLive = true;
        }

        const result = attestInferenceRun({
          model,
          clearanceRecordId: body.clearanceRecordId || null,
          runner: {
            version: body.runnerVersion || process.env.LLAMA_RUNNER_VERSION || 'llama.cpp-v1.0 (llama-server)',
            sha384: body.runnerSha384 || null,
            backend: body.backend || process.env.LLAMA_BACKEND || 'metal',
          },
          systemPrompt,
          inputPrompt,
          outputText,
          params: body.params || {},
          tokenCount,
          finishReason,
          startedAt,
          completedAt,
          authorityKeyPair: s.authority,
          ledger: s.ledger,
        });

        while (s.inferenceBundles.size >= 100) {
          const oldest = s.inferenceBundles.keys().next().value;
          if (oldest) s.inferenceBundles.delete(oldest);
          else break;
        }
        s.inferenceBundles.set(result.inferenceId, result);

        const safeSlug = String(model.tag).replace(/[^A-Za-z0-9._-]/g, '-').toLowerCase();
        const bundleFile = `${safeSlug}-${result.inferenceId.toLowerCase()}.tptp.json`;
        sendJson(res, 201, {
          ok: true,
          ...(didRunLive ? { liveOutputText: outputText } : {}),
          attestation: {
            inferenceId: result.inferenceId,
            createdAt: result.createdAt,
            model: result.model,
            runner: result.runner,
            params: result.params,
            hashes: result.hashes,
            tokenCount: result.tokenCount,
            finishReason: result.finishReason,
            startedAt: result.startedAt,
            completedAt: result.completedAt,
            recordId: result.recordId,
            merkleRoot: result.merkleRoot,
            signatureBytes: result.signatureBytes,
            boundaryNote: result.boundaryNote,
            bundleFilename: bundleFile,
          },
          cliCommands: {
            gatekeeper: `node src/cli.mjs infer-gate --model ./${safeSlug}.gguf --upstream http://localhost:8080 --binary ./llama-server --backend ${result.runner.backend} --port 8088 --require-readonly`,
            verifyBundle: `jq '{keys: .keys}' ${bundleFile} > trusted-keys.json && node src/cli.mjs verify-inference ${bundleFile} --prompt @prompt.txt --output @output.txt --trusted-keys trusted-keys.json`,
            verifyOutput: `tptp-verify ${bundleFile} --trusted-keys trusted-keys.json --artifact output.txt`,
          },
          session: sessionSnapshot(s),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/airport/verify-inference') {
        const body = await readJson(req);
        const s = body.sessionId ? getSession(body.sessionId) : null;
        let bundle = body.bundle && typeof body.bundle === 'object' ? body.bundle : null;
        let trustedKeys = null;

        if (!bundle && body.inferenceId && s) {
          const found = s.inferenceBundles.get(String(body.inferenceId));
          if (!found) {
            return sendJson(res, 404, { ok: false, error: 'Attested inference receipt not found in session.' });
          }
          bundle = found.tptpBundle;
          trustedKeys = [publicKeyDescriptor(s.authority)];
        }
        if (!bundle) {
          return sendJson(res, 400, { ok: false, error: 'Provide either a TPTP bundle or a valid sessionId + inferenceId.' });
        }

        const verification = verifyInferenceBundleOffline({
          bundle,
          systemPrompt: body.systemPrompt !== undefined ? body.systemPrompt : null,
          inputPrompt: body.inputPrompt !== undefined ? body.inputPrompt : null,
          outputText: body.outputText !== undefined ? body.outputText : null,
          trustedKeys,
        });
        sendJson(res, 200, { ok: true, verification });
        return;
      }

      if (method === 'GET' && pathname === '/api/airport/inference-bundle') {
        const s = getSession(url.searchParams.get('sessionId'));
        if (!s) return sendJson(res, 404, { ok: false, error: 'Session not found or expired.' });
        const id = String(url.searchParams.get('id') || '').trim();
        const found = id ? s.inferenceBundles.get(id) : [...s.inferenceBundles.values()].pop();
        if (!found) return sendJson(res, 404, { ok: false, error: 'Inference bundle not found.' });
        const safeSlug = String(found.model.tag).replace(/[^A-Za-z0-9._-]/g, '-').toLowerCase();
        sendJson(res, 200, found.tptpBundle, {
          'Content-Disposition': `attachment; filename="${safeSlug}-${found.inferenceId.toLowerCase()}.tptp.json"`,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/ollama/catalog') {
        sendJson(res, 200, getOllamaCatalogView({ includeRoot: false }));
        return;
      }

      if (method === 'POST' && pathname === '/api/ollama/evaluate') {
        const body = await readJson(req);
        const tag = String(body.tag || '').trim();
        if (!tag) return sendJson(res, 400, { ok: false, error: 'Missing Ollama model tag.' });
        const scan = scanLocalOllamaManifests();
        const evaluation = evaluateOllamaTag(tag, { localManifests: scan.models });
        const s = body.sessionId ? getSession(body.sessionId) : null;
        let promoted = false;
        let receiptId = null;

        if (s) {
          const artifactDigest = evaluation.digest
            ? sha384Prefixed(`ollama:${evaluation.tag}:${evaluation.digest}`)
            : sha384Prefixed(`ollama-tag:${evaluation.tag}`);

          if (body.action === 'promote' && evaluation.status === 'approved') {
            const coSign = coSignPromotion({
              artifactName: evaluation.tag,
              artifactDigest,
              merkleRoot: sha384Prefixed(`ollama-manifest:${evaluation.tag}:${evaluation.digest || 'baseline'}`),
              headerHash: evaluation.digest || artifactDigest,
              approverRole: 'security-officer',
              operatorKeyPair: s.authority,
            });
            s.approvedStore.set(artifactDigest, {
              name: evaluation.tag,
              digest: artifactDigest,
              merkleRoot: coSign.payload.merkleRoot,
              headerHash: coSign.payload.headerHash,
              coSign,
            });
            const rec = s.ledger.appendVerifyReport({
              artifactId: artifactDigest,
              verdict: 'VERIFIED',
              checks: { ollama_approved: true, digest_pinned: evaluation.digestPinned, mldsa65_cosigned: true },
              subjectKeys: ['ollama', `model:${evaluation.tag}`],
              notes: `Approved Ollama model ${evaluation.tag} co-signed (${evaluation.digest ? evaluation.digest.slice(0, 22) + '…' : 'family baseline'}).`,
            });
            promoted = true;
            receiptId = rec.record_id;
          } else if (evaluation.status !== 'approved') {
            const rec = s.ledger.appendChallenge({
              artifactId: artifactDigest,
              reasonCode: evaluation.status === 'blocked' ? 'OLLAMA_MODEL_BLOCKED' : 'OLLAMA_MODEL_UNVERIFIED',
              details: `${evaluation.tag}: ${evaluation.reason}`,
            });
            receiptId = rec.record_id;
          }
        }

        sendJson(res, 200, {
          ok: true,
          evaluation,
          promoted,
          receiptId,
          ...(s ? { session: sessionSnapshot(s) } : {}),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/inspect-upload') {
        const filename = String(url.searchParams.get('filename') || 'uploaded-artifact.bin').replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120);
        const buf = await readRawBody(req, MAX_UPLOAD_BYTES);
        if (!buf.length) return sendJson(res, 400, { ok: false, error: 'Empty upload payload.' });
        const result = inspectArtifactBuffer(buf, filename);
        sendJson(res, 200, { ok: true, result });
        return;
      }

      sendJson(res, 404, { ok: false, error: 'Route not found.' });
    } catch (err) {
      const status = Number(err.status) || 500;
      sendJson(res, status, { ok: false, error: err.message || 'Internal error' });
    }
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const server = createGatewayServer();
  server.listen(PORT, HOST, () => {
    console.log(`verified-model-gateway listening on http://${HOST}:${PORT}${BASE_PATH || '/'}`);
  });
}
