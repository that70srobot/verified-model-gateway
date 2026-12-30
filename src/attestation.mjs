/**
 * Provenance attestations (in-toto v1), quantization transform lineage chains,
 * officer ML-DSA-65 promotion co-signatures, and dual-approval break-glass waivers.
 */

import { signEnvelope, verifyEnvelope } from './signing.mjs';

const ATTESTATION_DOMAIN = 'vmg/1.0|IN_TOTO_ATTESTATION|ML-DSA-65';
const COSIGN_DOMAIN = 'vmg/1.0|PROMOTION_COSIGN|ML-DSA-65';
const WAIVER_DOMAIN = 'vmg/1.0|BREAK_GLASS_WAIVER|ML-DSA-65';

/**
 * Creates a signed in-toto v1 Statement for a build or quantization transform.
 */
export function createProvenanceAttestation({
  artifactName,
  artifactDigest,
  predicateType = 'https://slsa.dev/provenance/v1',
  sourceDigest = null,
  recipeDigest = null,
  recipeId = 'reproducible-quant-q4km-v1',
  slsaLevel = 3,
  builderKeyPair,
}) {
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: artifactName, digest: { sha384: artifactDigest.replace(/^sha384:/, '') } }],
    predicateType,
    predicate: {
      buildDefinition: {
        buildType: 'https://superstack.solutions/model-transform/v1',
        externalParameters: {
          recipeId,
          ...(sourceDigest ? { sourceDigest } : {}),
          ...(recipeDigest ? { recipeDigest } : {}),
        },
      },
      runDetails: {
        builder: { id: builderKeyPair.signer },
        metadata: {
          slsaLevel,
          finishedOn: new Date().toISOString(),
        },
      },
    },
  };
  const signature = signEnvelope(ATTESTATION_DOMAIN, statement, builderKeyPair);
  return { statement, signature };
}

/**
 * Verifies a full cryptographic quantization/fine-tune transform chain:
 *   baseDigest -> recipeDigest -> outputDigest
 * Fails closed on any missing link, digest mismatch, or untrusted signer.
 */
export function verifyQuantizationChain({
  baseDigest,
  recipeDigest,
  outputDigest,
  transformAttestation,
  trustedKeys,
}) {
  const checks = {
    signature_valid: false,
    base_digest_matched: false,
    recipe_digest_matched: false,
    output_digest_matched: false,
  };
  if (!transformAttestation?.statement || !transformAttestation?.signature) {
    return { ok: false, checks, reason: 'Missing transform attestation envelope.' };
  }
  const sigRes = verifyEnvelope(ATTESTATION_DOMAIN, transformAttestation.statement, transformAttestation.signature, trustedKeys);
  if (!sigRes.ok) {
    return { ok: false, checks, reason: `Attestation signature invalid: ${sigRes.error}` };
  }
  checks.signature_valid = true;

  const params = transformAttestation.statement.predicate?.buildDefinition?.externalParameters || {};
  const subj = transformAttestation.statement.subject?.[0]?.digest?.sha384;
  const normalizedOut = String(outputDigest || '').replace(/^sha384:/, '');

  checks.base_digest_matched = Boolean(baseDigest && params.sourceDigest === baseDigest);
  checks.recipe_digest_matched = Boolean(recipeDigest && params.recipeDigest === recipeDigest);
  checks.output_digest_matched = Boolean(normalizedOut && subj === normalizedOut);

  if (!checks.base_digest_matched) {
    return { ok: false, checks, reason: 'Broken lineage: sourceDigest does not match approved base FP16 model.' };
  }
  if (!checks.recipe_digest_matched) {
    return { ok: false, checks, reason: 'Broken lineage: recipeDigest missing or does not match reproducible build recipe.' };
  }
  if (!checks.output_digest_matched) {
    return { ok: false, checks, reason: 'Broken lineage: output artifact digest does not match signed transform statement.' };
  }
  return {
    ok: true,
    checks,
    signer: sigRes.signer,
    key_id: sigRes.key_id,
    reason: 'Quantization lineage chain verified end-to-end (base FP16 → reproducible recipe → Q4_K_M output).',
  };
}

/**
 * Officer/HSM ML-DSA-65 co-signature promoting an artifact into the immutable store.
 */
export function coSignPromotion({
  artifactName,
  artifactDigest,
  merkleRoot,
  headerHash,
  chatTemplateHash = null,
  approverRole = 'security-officer',
  ttlHours = 24 * 90,
  operatorKeyPair,
}) {
  const issuedAt = new Date();
  const expiresAt = new Date(issuedAt.getTime() + ttlHours * 3600 * 1000);
  const payload = {
    action: 'PROMOTE_TO_APPROVED_STORE',
    artifactName,
    artifactDigest,
    merkleRoot,
    headerHash,
    chatTemplateHash,
    approverRole,
    issuedAt: issuedAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
  };
  const signature = signEnvelope(COSIGN_DOMAIN, payload, operatorKeyPair);
  return { payload, signature };
}

export function verifyPromotionCoSign(coSign, trustedKeys, { now = new Date() } = {}) {
  if (!coSign?.payload || !coSign?.signature) {
    return { ok: false, reason: 'Missing officer promotion co-signature.' };
  }
  const sigRes = verifyEnvelope(COSIGN_DOMAIN, coSign.payload, coSign.signature, trustedKeys);
  if (!sigRes.ok) return { ok: false, reason: sigRes.error };
  if (Date.parse(coSign.payload.expiresAt) <= now.getTime()) {
    return { ok: false, reason: 'Promotion co-signature has expired and requires re-review.' };
  }
  return { ok: true, signer: sigRes.signer, key_id: sigRes.key_id, expiresAt: coSign.payload.expiresAt };
}

/**
 * Time-limited dual-approval break-glass waiver requiring two DISTINCT signers.
 */
export function createBreakGlassWaiver({
  artifactDigest,
  reason,
  ttlMinutes = 60,
  approverOneKeyPair,
  approverTwoKeyPair,
}) {
  const issuedAt = new Date();
  const expiresAt = new Date(issuedAt.getTime() + ttlMinutes * 60 * 1000);
  const payload = {
    action: 'BREAK_GLASS_WAIVER',
    artifactDigest,
    reason,
    issuedAt: issuedAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
    ttlMinutes,
  };
  const sig1 = signEnvelope(WAIVER_DOMAIN, payload, approverOneKeyPair);
  const sig2 = signEnvelope(WAIVER_DOMAIN, payload, approverTwoKeyPair);
  return { payload, approvals: [sig1, sig2] };
}

export function verifyBreakGlassWaiver(waiver, trustedKeys, { now = new Date() } = {}) {
  if (!waiver?.payload || !Array.isArray(waiver.approvals) || waiver.approvals.length < 2) {
    return { ok: false, reason: 'Break-glass waiver requires 2 distinct ML-DSA-65 approvals.' };
  }
  if (Date.parse(waiver.payload.expiresAt) <= now.getTime()) {
    return { ok: false, reason: 'Break-glass waiver expired automatically.' };
  }
  const verifiedSigners = new Set();
  for (const app of waiver.approvals) {
    const res = verifyEnvelope(WAIVER_DOMAIN, waiver.payload, app, trustedKeys);
    if (!res.ok) return { ok: false, reason: `Waiver approval failed: ${res.error}` };
    verifiedSigners.add(res.key_id);
  }
  if (verifiedSigners.size < 2) {
    return { ok: false, reason: 'Dual-approval failed: both signatures came from the same key_id.' };
  }
  return {
    ok: true,
    distinctApprovers: verifiedSigners.size,
    expiresAt: waiver.payload.expiresAt,
    reason: `Dual-approval break-glass waiver active (${waiver.payload.ttlMinutes}m TTL).`,
  };
}
