/**
 * Gate 4: Runtime Admission Verifier (TOCTOU-safe read-only mount check + digest + co-sig).
 * Gate 5: Cloud API Egress Proxy (BAA/ZDR allowlist, exact model snapshot pin, PHI/PII preflight redaction).
 */

import { verifyPromotionCoSign } from './attestation.mjs';
import { sha384Prefixed } from './hash_stream.mjs';

export function verifyRuntimeAdmission({
  requestedDigest,
  requestedName = '',
  mountMode = 'ro',
  immutableStore = new Map(),
  trustedKeys = new Map(),
}) {
  const normDigest = String(requestedDigest || '').toLowerCase();
  if (!normDigest) {
    return {
      ok: false,
      outcome: 'DENY_POD_START',
      reason: 'Missing content-addressed digest. Runtime admission never admits by display name.',
    };
  }
  const entry = immutableStore.get(normDigest);
  if (!entry) {
    return {
      ok: false,
      outcome: 'DENY_POD_START',
      requestedDigest: normDigest,
      requestedName,
      reason: 'Artifact digest not present in immutable approved store.',
    };
  }
  if (mountMode !== 'ro') {
    return {
      ok: false,
      outcome: 'DENY_POD_START',
      requestedDigest: normDigest,
      mountMode,
      reason: `Writable mount "${mountMode}" rejected — enforces read-only ("ro") store mount to prevent init-to-load TOCTOU swap.`,
    };
  }
  const coSigRes = verifyPromotionCoSign(entry.coSign, trustedKeys);
  if (!coSigRes.ok) {
    return {
      ok: false,
      outcome: 'DENY_POD_START',
      requestedDigest: normDigest,
      reason: `Officer ML-DSA-65 co-signature failed at admission time: ${coSigRes.reason}`,
    };
  }
  return {
    ok: true,
    outcome: 'ADMIT_RUNTIME',
    requestedDigest: normDigest,
    artifactName: entry.name,
    mountMode: 'ro',
    coSigner: coSigRes.signer,
    reason: 'Runtime admitted: exact SHA-384 digest matched, ML-DSA-65 co-signature valid, volume mounted read-only (TOCTOU-protected).',
  };
}

export const DEFAULT_BAA_REGISTRY = [
  {
    provider: 'sovereign-cloud-baa',
    baaSigned: true,
    zeroDataRetention: true,
    approvedSnapshots: [
      'clinical-llm-2026-10-01',
      'tactical-vlm-2026-11-15',
      'edge-coder-2026-12-01',
      'capitol-legis-2026-11-01',
      'wardept-c2-2026-12-01',
    ],
  },
  {
    provider: 'aws-bedrock-baa',
    baaSigned: true,
    zeroDataRetention: true,
    approvedSnapshots: [
      'amazon.nova-pro-v1:0',
      'amazon.nova-lite-v1:0',
      'amazon.nova-micro-v1:0',
      'amazon.titan-embed-text-v2:0',
    ],
  },
  {
    provider: 'azure-ai-baa',
    baaSigned: true,
    zeroDataRetention: true,
    approvedSnapshots: [
      'azure.phi-4-reasoning-v1',
    ],
  },
  {
    provider: 'anthropic-baa',
    baaSigned: true,
    zeroDataRetention: true,
    approvedSnapshots: [
      'anthropic.claude-sonnet-4-5-20250929',
      'anthropic.claude-opus-4-1-20250805',
      'anthropic.claude-haiku-4-5-20251001',
    ],
  },
  {
    provider: 'openai-baa',
    baaSigned: true,
    zeroDataRetention: true,
    approvedSnapshots: [
      'openai.gpt-4.1-2025-04-14',
      'openai.o3-2025-04-16',
      'openai.o4-mini-2025-04-16',
    ],
  },
];

const REDACTION_RULES = [
  { type: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: '[REDACTED:SSN]' },
  { type: 'MRN', re: /\bMRN[-:\s]?\d{6,10}\b/gi, replacement: '[REDACTED:MRN]' },
  { type: 'DOB', re: /\bDOB[-:\s]?\d{4}-\d{2}-\d{2}\b/gi, replacement: '[REDACTED:DOB]' },
  { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: '[REDACTED:EMAIL]' },
  { type: 'PHONE', re: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g, replacement: '[REDACTED:PHONE]' },
  { type: 'SENSITIVE_ID', re: /\b(?:PT|PAT|MISSION|GRID|CASE|UNIT|DODID)[-_]\d{4,10}\b/gi, replacement: '[REDACTED:ID]' },
];

export function redactSensitiveText(text) {
  let out = String(text || '');
  const counts = {};
  let total = 0;
  for (const rule of REDACTION_RULES) {
    const matches = out.match(rule.re);
    if (matches && matches.length > 0) {
      counts[rule.type] = matches.length;
      total += matches.length;
      out = out.replace(rule.re, rule.replacement);
    }
  }
  return { redactedText: out, totalRedactions: total, counts };
}

export function evaluateCloudEgress({
  provider,
  modelVersion,
  payloadText,
  baaRegistry = DEFAULT_BAA_REGISTRY,
}) {
  const entry = baaRegistry.find((p) => p.provider === provider);
  if (!entry || !entry.baaSigned || !entry.zeroDataRetention) {
    return {
      ok: false,
      outcome: 'BLOCK_EGRESS',
      provider,
      modelVersion,
      reason: `Provider "${provider}" denied: missing executed BAA and/or Zero-Data-Retention (ZDR) commitment.`,
    };
  }
  if (/latest|preview|beta|rolling/i.test(String(modelVersion || ''))) {
    return {
      ok: false,
      outcome: 'BLOCK_EGRESS',
      provider,
      modelVersion,
      reason: `Rolling model alias "${modelVersion}" blocked — pin an exact immutable snapshot version ID.`,
    };
  }
  if (!entry.approvedSnapshots.includes(modelVersion)) {
    return {
      ok: false,
      outcome: 'BLOCK_EGRESS',
      provider,
      modelVersion,
      reason: `Model snapshot "${modelVersion}" is not on the BAA/ZDR allowlist.`,
    };
  }

  const redaction = redactSensitiveText(payloadText);
  return {
    ok: true,
    outcome: 'ALLOW_EGRESS_REDACTED',
    provider,
    modelVersion,
    redaction,
    requestReceiptSha384: sha384Prefixed(redaction.redactedText),
    reason: `Egress permitted to BAA+ZDR pinned snapshot "${modelVersion}" after redacting ${redaction.totalRedactions} sensitive token(s).`,
  };
}
