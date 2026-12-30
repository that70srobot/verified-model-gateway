/**
 * Custom Order MindMeld Creator ($9.99)
 * - Validates base & optional secondary models against deterministic policy (0 LLM calls)
 * - Scans custom persona/system prompt for prompt-injection & exfiltration patterns
 * - Generates a reproducible Ollama Modelfile + real NIST FIPS 204 ML-DSA-65 TPTP v1.0.2 Order Seal
 * - Zero-dependency Stripe Checkout helper (reads STRIPE_SECRET_KEY if configured; never logs secrets)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import { coSignPromotion } from './attestation.mjs';
import { sha384Prefixed } from './hash_stream.mjs';
import { scanChatTemplate } from './inspect_artifact.mjs';
import {
  AMAZON_AI_CATALOG,
  ANTHROPIC_AI_CATALOG,
  APPROVED_OLLAMA_CATALOG,
  HERMES_AI_CATALOG,
  META_AI_CATALOG,
  MICROSOFT_AI_CATALOG,
  NVIDIA_AI_CATALOG,
  OPENAI_AI_CATALOG,
  evaluateOllamaTag,
} from './ollama_catalog.mjs';
import { ReceiptLedger, buildTptpMerkleTree } from './receipts.mjs';
import { TPTP_PROTO, publicKeyDescriptor, signTptpRecord } from './signing.mjs';

export const MINDMELD_PRICE_CENTS = 999;
export const MINDMELD_PRICE_DISPLAY = '$9.99';
const NAME_RE = /^[a-z0-9][a-z0-9._-]{1,47}$/;
const LOCAL_WEIGHT_FORMATS = new Set(['gguf', 'safetensors']);

/** A MindMeld Modelfile needs local chat weights (no managed APIs, embedders, ASR, or forecasters). */
export function isMindMeldCompatible(entry) {
  const format = entry?.format || 'gguf';
  const caps = entry?.capabilities || [];
  return LOCAL_WEIGHT_FORMATS.has(format) && caps.includes('chat');
}

function parseEnvFile(filePath) {
  const out = {};
  if (!filePath || !fs.existsSync(filePath)) return out;
  try {
    for (const line of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith('#')) continue;
      const eq = t.indexOf('=');
      if (eq <= 0) continue;
      const k = t.slice(0, eq).trim();
      let v = t.slice(eq + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
      out[k] = v;
    }
  } catch {
    // Ignore unreadable file
  }
  return out;
}

function loadStripeSecret() {
  const envFile = process.env.MINDMELD_STRIPE_ENV || '/var/data/courier/.stripe.env';
  const fileEnv = parseEnvFile(envFile);
  const secretKey = String(process.env.STRIPE_SECRET_KEY || fileEnv.STRIPE_SECRET_KEY || '').trim();
  const valid = /^sk_(test|live)_[A-Za-z0-9]+$/.test(secretKey) && !secretKey.includes('REPLACE_');
  const mode = secretKey.startsWith('sk_live_') ? 'live' : 'sandbox';
  return { configured: valid, secretKey: valid ? secretKey : '', mode };
}

export function getMindMeldConfig() {
  const stripe = loadStripeSecret();
  const seen = new Set();
  const approvedBases = [];
  for (const m of [...APPROVED_OLLAMA_CATALOG, ...META_AI_CATALOG, ...MICROSOFT_AI_CATALOG, ...AMAZON_AI_CATALOG, ...ANTHROPIC_AI_CATALOG, ...NVIDIA_AI_CATALOG, ...HERMES_AI_CATALOG, ...OPENAI_AI_CATALOG]) {
    if (m.status !== 'approved') continue;
    if (!isMindMeldCompatible(m)) continue;
    if (seen.has(m.tag.toLowerCase())) continue;
    seen.add(m.tag.toLowerCase());
    approvedBases.push({
      tag: m.tag,
      vendor: m.vendor,
      format: m.format || 'gguf',
      size: m.size,
      digest: m.digest || null,
    });
  }
  approvedBases.sort((a, b) => a.vendor.localeCompare(b.vendor) || a.tag.localeCompare(b.tag));
  return {
    ok: true,
    paymentEnabled: stripe.configured,
    priceCents: MINDMELD_PRICE_CENTS,
    priceDisplay: MINDMELD_PRICE_DISPLAY,
    stripeConfigured: stripe.configured,
    stripeMode: stripe.mode,
    approvedBases,
  };
}

export function createMindMeldOrder({
  name,
  baseModel,
  secondaryModel = '',
  personaPrompt = '',
  contextLength = 32768,
  temperature = 0.3,
  deliveryFormat = 'ollama-modelfile',
  customerEmail = '',
  authorityKeyPair,
  ledger,
}) {
  const cleanName = String(name || '').trim().toLowerCase();
  if (!NAME_RE.test(cleanName)) {
    throw Object.assign(
      new Error('MindMeld name must be 2–48 lowercase characters (a-z, 0-9, ., _, -).'),
      { status: 400 },
    );
  }

  const baseEval = evaluateOllamaTag(baseModel);
  if (baseEval.status !== 'approved') {
    throw Object.assign(
      new Error(`Base model "${baseModel}" rejected (${baseEval.status}): ${baseEval.reason}`),
      { status: 403 },
    );
  }
  if (!isMindMeldCompatible(baseEval)) {
    throw Object.assign(
      new Error(`Base model "${baseEval.tag}" cannot be packaged as a local Modelfile (managed API, embedding, speech, or forecasting model).`),
      { status: 400 },
    );
  }

  let secondaryEval = null;
  const secTrim = String(secondaryModel || '').trim();
  if (secTrim) {
    secondaryEval = evaluateOllamaTag(secTrim);
    if (secondaryEval.status !== 'approved') {
      throw Object.assign(
        new Error(`Secondary model "${secTrim}" rejected (${secondaryEval.status}): ${secondaryEval.reason}`),
        { status: 403 },
      );
    }
    if (!isMindMeldCompatible(secondaryEval)) {
      throw Object.assign(
        new Error(`Secondary model "${secondaryEval.tag}" is not a local chat model and cannot be fused into a Modelfile.`),
        { status: 400 },
      );
    }
  }

  const prompt = String(personaPrompt || '').trim()
    || `You are ${cleanName}, a verified local AI specialist built through AI Root Port. Be concise, accurate, and cite uncertainty clearly.`;
  if (prompt.length > 4000) {
    throw Object.assign(new Error('Persona prompt must be 4,000 characters or fewer.'), { status: 400 });
  }
  const promptScan = scanChatTemplate(prompt);
  if (!promptScan.safe) {
    throw Object.assign(
      new Error(`Persona prompt blocked for safety: ${promptScan.findings.map((f) => f.label).join('; ')}.`),
      { status: 400 },
    );
  }

  const numCtx = [8192, 16384, 32768, 65536, 131072].includes(Number(contextLength)) ? Number(contextLength) : 32768;
  const tempNum = Number(temperature);
  const safeTemp = Number.isFinite(tempNum) ? Math.max(0, Math.min(1.5, Number(tempNum.toFixed(2)))) : 0.3;
  const cleanFormat = deliveryFormat === 'gguf-bundle' ? 'gguf-bundle' : 'ollama-modelfile';
  const cleanEmail = String(customerEmail || '').trim().slice(0, 120);
  const orderId = `MM-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const createdAt = new Date().toISOString();

  const modelfileLines = [
    `# AI Root Port — Custom Order MindMeld (${orderId})`,
    `# Price: ${MINDMELD_PRICE_DISPLAY} USD | Order Format: ${cleanFormat}`,
    `# Created: ${createdAt}`,
    `# Primary Base: ${baseEval.tag}${baseEval.digest ? ` (${baseEval.digest})` : ''}`,
    ...(secondaryEval ? [`# Secondary Specialist: ${secondaryEval.tag}${secondaryEval.digest ? ` (${secondaryEval.digest})` : ''}`] : []),
    `FROM ${baseEval.tag}`,
    `PARAMETER num_ctx ${numCtx}`,
    `PARAMETER temperature ${safeTemp}`,
    `SYSTEM """`,
    prompt.replace(/"""/g, '\\"\\"\\"'),
    `"""`,
    '',
  ];
  const modelfileText = modelfileLines.join('\n');
  const modelfileSha384 = sha384Prefixed(modelfileText);

  const coSign = coSignPromotion({
    artifactName: `mindmeld:${cleanName}`,
    artifactDigest: modelfileSha384,
    merkleRoot: sha384Prefixed(`mindmeld-order:${orderId}:${modelfileSha384}`),
    headerHash: promptScan.chatTemplateHash || modelfileSha384,
    chatTemplateHash: promptScan.chatTemplateHash,
    approverRole: 'ai-root-port-mindmeld',
    operatorKeyPair: authorityKeyPair,
  });

  const orderLedger = new ReceiptLedger({ authorityKeyPair, epoch: 1 });
  const announceRec = orderLedger.appendAnnounce({
    artifactId: modelfileSha384,
    originKind: 'mindmeld-custom-order',
    originUri: `urn:superstack:mindmeld:${orderId}`,
    subjectKeys: [`mindmeld:${cleanName}`, `base:${baseEval.tag}`],
    meta: { orderId, priceCents: MINDMELD_PRICE_CENTS, deliveryFormat: cleanFormat, numCtx, temperature: safeTemp },
  });
  const verifyRec = orderLedger.appendVerifyReport({
    artifactId: modelfileSha384,
    verdict: 'VERIFIED',
    checks: {
      base_policy_approved: true,
      secondary_policy_approved: true,
      persona_prompt_safe: true,
      mldsa65_cosigned: true,
    },
    subjectKeys: [`mindmeld:${cleanName}`, `base:${baseEval.tag}`],
    notes: `Custom MindMeld ${orderId} (${cleanName}) sealed for ${MINDMELD_PRICE_DISPLAY}.`,
  });

  ledger.appendVerifyReport({
    artifactId: modelfileSha384,
    verdict: 'VERIFIED',
    checks: { mindmeld_order_sealed: true, persona_prompt_safe: true, mldsa65_cosigned: true },
    subjectKeys: [`mindmeld:${cleanName}`, `order:${orderId}`],
    notes: `MindMeld order ${orderId} (${MINDMELD_PRICE_DISPLAY}) sealed on base ${baseEval.tag}.`,
  });

  const tree = buildTptpMerkleTree([announceRec.record_id, verifyRec.record_id]);
  const seal = signTptpRecord({
    proto: TPTP_PROTO,
    type: 'SEAL',
    seq: 3,
    epoch: 1,
    issued_at: createdAt,
    custody_prev: verifyRec.record_id,
    merkle_root: tree.root,
    leaf_count: tree.leafCount,
    seq_from: 1,
    seq_to: 2,
    anchor: {
      kind: 'ai_root_port_mindmeld_order',
      ref: `urn:superstack:mindmeld:${orderId}`,
    },
  }, authorityKeyPair);

  const tptpBundle = {
    protocol: TPTP_PROTO,
    exported_at: createdAt,
    keys: [publicKeyDescriptor(authorityKeyPair)],
    record: verifyRec,
    announce: announceRec,
    verify_reports: [],
    challenges: [],
    seal,
    merkle_proof: tree.getProof(verifyRec.record_id),
    mindmeld_order: {
      order_id: orderId,
      name: cleanName,
      price_cents: MINDMELD_PRICE_CENTS,
      price_display: MINDMELD_PRICE_DISPLAY,
      base_model: baseEval.tag,
      secondary_model: secondaryEval?.tag || null,
      context_length: numCtx,
      temperature: safeTemp,
      delivery_format: cleanFormat,
      modelfile_sha384: modelfileSha384,
    },
  };

  return {
    ok: true,
    orderId,
    priceCents: MINDMELD_PRICE_CENTS,
    priceDisplay: MINDMELD_PRICE_DISPLAY,
    createdAt,
    spec: {
      name: cleanName,
      baseModel: baseEval.tag,
      secondaryModel: secondaryEval?.tag || null,
      contextLength: numCtx,
      temperature: safeTemp,
      deliveryFormat: cleanFormat,
      customerEmail: cleanEmail || null,
    },
    modelfileText,
    modelfileSha384,
    signatureBytes: coSign.signature.sig_bytes,
    coSign,
    tptpBundle,
  };
}

export async function createStripeCheckoutIfConfigured({ order, successUrl, cancelUrl }) {
  const stripe = loadStripeSecret();
  if (!stripe.configured) {
    return {
      stripeConfigured: false,
      mode: 'direct-seal',
      checkoutUrl: null,
      stripeSessionId: null,
      note: 'Preview mode — online payment is not enabled yet, so this order was sealed free of charge. You were not billed.',
    };
  }

  try {
    const params = new URLSearchParams({
      mode: 'payment',
      success_url: successUrl,
      cancel_url: cancelUrl,
      'line_items[0][price_data][currency]': 'usd',
      'line_items[0][price_data][unit_amount]': String(MINDMELD_PRICE_CENTS),
      'line_items[0][price_data][product_data][name]': `Custom MindMeld: ${order.spec.name}`,
      'line_items[0][price_data][product_data][description]': `Verified ${order.spec.baseModel} MindMeld + ML-DSA-65 TPTP v1.0.2 Order Seal (${order.orderId})`,
      'line_items[0][quantity]': '1',
      'metadata[order_id]': order.orderId,
      'metadata[mindmeld_name]': order.spec.name,
      'metadata[modelfile_sha384]': order.modelfileSha384,
    });
    if (order.spec.customerEmail) params.set('customer_email', order.spec.customerEmail);

    const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${stripe.secretKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });
    const data = await res.json();
    if (!res.ok || !data.url) {
      return {
        stripeConfigured: true,
        mode: stripe.mode,
        checkoutUrl: null,
        stripeSessionId: null,
        note: `Stripe session unavailable (${data.error?.message || res.status}); order sealed locally.`,
      };
    }
    return {
      stripeConfigured: true,
      mode: stripe.mode,
      checkoutUrl: data.url,
      stripeSessionId: data.id,
      note: `Stripe Checkout (${stripe.mode}) ready for ${MINDMELD_PRICE_DISPLAY}.`,
    };
  } catch {
    return {
      stripeConfigured: true,
      mode: stripe.mode,
      checkoutUrl: null,
      stripeSessionId: null,
      note: 'Stripe API unreachable; order sealed locally.',
    };
  }
}
