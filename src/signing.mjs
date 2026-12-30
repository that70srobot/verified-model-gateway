/**
 * Real NIST FIPS 204 ML-DSA-65 signing & RFC 8785 JCS canonicalization,
 * 100% wire-compatible with TPTP v1.0.2 (tptp-protocol).
 *
 * Uses a pluggable Signer interface so an HSM/KMS-backed ML-DSA-65 signer can
 * replace the local in-memory keypair without changing policy or receipt code.
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha384Prefixed } from './hash_stream.mjs';

export const TPTP_PROTO = 'tptp/1.0';
export const TPTP_ALG = 'ML-DSA-65';
export const TPTP_FIPS = 'FIPS-204';
export const ML_DSA_65_PUB_BYTES = 1952;
export const ML_DSA_65_SEC_BYTES = 4032;
export const ML_DSA_65_SIG_BYTES = 3309;
export const GENESIS_HASH = `sha384:${'0'.repeat(96)}`;

const PREFIXED96_RE = /^sha384:([a-f0-9]{96})$/;
const STRICT_B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const MAX_JCS_DEPTH = 64;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

export function isSha384Prefixed(val) {
  return typeof val === 'string' && PREFIXED96_RE.test(val);
}

export function zeroize(buf) {
  if (buf && (Buffer.isBuffer(buf) || buf instanceof Uint8Array)) {
    buf.fill(0);
  }
}

export function canonicalizeJcs(value, depth = 0) {
  if (depth > MAX_JCS_DEPTH) throw new RangeError(`Max JCS depth (${MAX_JCS_DEPTH}) exceeded`);
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError(`Non-finite number in JCS: ${value}`);
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') {
    if (LONE_SURROGATE_RE.test(value)) throw new TypeError('Unpaired UTF-16 surrogate in JCS');
    return JSON.stringify(value);
  }
  if (t === 'bigint') throw new TypeError('BigInt not allowed in JCS');
  if (Array.isArray(value)) {
    return `[${value.map((el) => (el === undefined || typeof el === 'function' || typeof el === 'symbol' ? 'null' : canonicalizeJcs(el, depth + 1))).join(',')}]`;
  }
  if (t === 'object') {
    if (typeof value.toJSON === 'function') return canonicalizeJcs(value.toJSON(), depth + 1);
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined && typeof value[k] !== 'function' && typeof value[k] !== 'symbol')
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k], depth + 1)}`).join(',')}}`;
  }
  throw new TypeError(`Unsupported JCS type: ${t}`);
}

function decodeBase64Strict(str, expectedLen, label) {
  if (typeof str !== 'string' || str.length === 0 || str.length % 4 !== 0 || !STRICT_B64_RE.test(str)) {
    throw new Error(`Invalid canonical base64 for ${label}.`);
  }
  const expectedChars = Math.ceil(expectedLen / 3) * 4;
  if (str.length !== expectedChars) {
    throw new Error(`Invalid encoded length for ${label}.`);
  }
  const buf = Buffer.from(str, 'base64');
  if (buf.length !== expectedLen || buf.toString('base64') !== str) {
    zeroize(buf);
    throw new Error(`Non-canonical base64 or length mismatch for ${label}.`);
  }
  return buf;
}

export function stripForRecordId(record) {
  const out = Object.create(null);
  for (const [k, v] of Object.entries(record || {})) {
    if (k === 'record_id' || k === 'sig' || v === undefined) continue;
    if (k === '__proto__') throw new Error('Forbidden "__proto__" own property.');
    out[k] = v;
  }
  return out;
}

export function stripForSignature(record) {
  const out = Object.create(null);
  for (const [k, v] of Object.entries(record || {})) {
    if (k === 'sig' || v === undefined) continue;
    if (k === '__proto__') throw new Error('Forbidden "__proto__" own property.');
    out[k] = v;
  }
  return out;
}

export function buildTptpSigningBytes(recordWithIdNoSig) {
  const domain = `${TPTP_PROTO}|${recordWithIdNoSig.type}|epoch:${recordWithIdNoSig.epoch}|alg:${TPTP_ALG}\n`;
  return Buffer.from(domain + canonicalizeJcs(recordWithIdNoSig), 'utf8');
}

export function generateMlDsa65KeyPair(signerId = 'node:model-gateway') {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  let secBuf = null;
  try {
    secBuf = Buffer.from(secretKey);
    return {
      signer: String(signerId).trim(),
      alg: TPTP_ALG,
      fips: TPTP_FIPS,
      key_id: sha384Prefixed(publicKey),
      public_key_b64: Buffer.from(publicKey).toString('base64'),
      secret_key_b64: secBuf.toString('base64'),
      created_at: new Date().toISOString(),
    };
  } finally {
    zeroize(secretKey);
    zeroize(secBuf);
  }
}

export function publicKeyDescriptor(keyPair) {
  return {
    signer: keyPair.signer,
    alg: keyPair.alg || TPTP_ALG,
    fips: keyPair.fips || TPTP_FIPS,
    key_id: keyPair.key_id,
    public_key_b64: keyPair.public_key_b64,
    created_at: keyPair.created_at || '',
  };
}

export function validatePublicKeyDescriptor(desc) {
  if (!desc || typeof desc !== 'object') return { ok: false, error: 'Missing public key descriptor.' };
  if (desc.alg !== TPTP_ALG) return { ok: false, error: `Unsupported key alg "${desc.alg}".` };
  if (typeof desc.signer !== 'string' || !desc.signer.trim()) return { ok: false, error: 'Missing signer.' };
  if (!isSha384Prefixed(desc.key_id)) return { ok: false, error: 'Invalid key_id format.' };
  let pub;
  try {
    pub = decodeBase64Strict(desc.public_key_b64, ML_DSA_65_PUB_BYTES, 'public_key_b64');
  } catch (err) {
    return { ok: false, error: err.message };
  }
  if (sha384Prefixed(pub) !== desc.key_id) {
    return { ok: false, error: 'key_id does not match SHA-384 digest of public key bytes.' };
  }
  return { ok: true, publicKey: new Uint8Array(pub) };
}

export function signTptpRecord(unsignedRecord, keyPair) {
  const pubCheck = validatePublicKeyDescriptor(keyPair);
  if (!pubCheck.ok) throw new Error(pubCheck.error);
  const secBuf = decodeBase64Strict(keyPair.secret_key_b64, ML_DSA_65_SEC_BYTES, 'secret_key_b64');
  try {
    const body = stripForRecordId(unsignedRecord);
    const recordId = sha384Prefixed(canonicalizeJcs(body));
    const withId = { ...body, record_id: recordId };
    const preimage = buildTptpSigningBytes(withId);
    const sigBytes = ml_dsa65.sign(
      new Uint8Array(preimage.buffer, preimage.byteOffset, preimage.byteLength),
      new Uint8Array(secBuf.buffer, secBuf.byteOffset, secBuf.byteLength),
    );
    if (sigBytes.length !== ML_DSA_65_SIG_BYTES) {
      throw new Error(`Unexpected ML-DSA-65 signature length: ${sigBytes.length}`);
    }
    return {
      ...withId,
      sig: {
        alg: TPTP_ALG,
        signer: keyPair.signer,
        key_id: keyPair.key_id,
        value: Buffer.from(sigBytes).toString('base64'),
      },
    };
  } finally {
    zeroize(secBuf);
  }
}

export function verifyTptpRecord(record, trustedKeysMap) {
  if (!record || typeof record !== 'object') return { ok: false, error: 'Record must be an object.' };
  if (!record.sig || typeof record.sig !== 'object') return { ok: false, error: 'Missing sig envelope.' };
  if (record.sig.alg !== TPTP_ALG) return { ok: false, error: `Algorithm mismatch: expected ${TPTP_ALG}.` };
  if (!isSha384Prefixed(record.record_id)) return { ok: false, error: 'Invalid record_id.' };
  if (!isSha384Prefixed(record.sig.key_id)) return { ok: false, error: 'Invalid sig.key_id.' };

  let recomputedId;
  try {
    recomputedId = sha384Prefixed(canonicalizeJcs(stripForRecordId(record)));
  } catch (err) {
    return { ok: false, error: `Canonicalization failed: ${err.message}` };
  }
  if (recomputedId !== record.record_id) {
    return { ok: false, error: 'record_id mismatch (payload altered after creation).' };
  }

  const keyDesc = trustedKeysMap instanceof Map ? trustedKeysMap.get(record.sig.key_id) : trustedKeysMap?.[record.sig.key_id];
  if (!keyDesc) return { ok: false, error: `Untrusted signer key_id: ${record.sig.key_id}` };
  const keyCheck = validatePublicKeyDescriptor(keyDesc);
  if (!keyCheck.ok) return keyCheck;
  if (record.sig.signer !== keyDesc.signer) {
    return { ok: false, error: `Signer name mismatch (${record.sig.signer} !== ${keyDesc.signer}).` };
  }

  let sigBytes;
  try {
    sigBytes = decodeBase64Strict(record.sig.value, ML_DSA_65_SIG_BYTES, 'sig.value');
  } catch (err) {
    return { ok: false, error: err.message };
  }

  const preimage = buildTptpSigningBytes(stripForSignature(record));
  const valid = ml_dsa65.verify(
    new Uint8Array(sigBytes.buffer, sigBytes.byteOffset, sigBytes.byteLength),
    new Uint8Array(preimage.buffer, preimage.byteOffset, preimage.byteLength),
    keyCheck.publicKey,
  );
  if (!valid) return { ok: false, error: 'ML-DSA-65 signature verification FAILED.' };
  return { ok: true, key_id: record.sig.key_id, signer: record.sig.signer, sigBytes: sigBytes.length };
}

/**
 * Signs an arbitrary JSON object (e.g., in-toto attestation or officer co-signature)
 * using real FIPS 204 ML-DSA-65 with domain separation.
 */
export function signEnvelope(domain, payload, keyPair) {
  const pubCheck = validatePublicKeyDescriptor(keyPair);
  if (!pubCheck.ok) throw new Error(pubCheck.error);
  const secBuf = decodeBase64Strict(keyPair.secret_key_b64, ML_DSA_65_SEC_BYTES, 'secret_key_b64');
  try {
    const preimage = Buffer.from(`${domain}\n${canonicalizeJcs(payload)}`, 'utf8');
    const sigBytes = ml_dsa65.sign(
      new Uint8Array(preimage.buffer, preimage.byteOffset, preimage.byteLength),
      new Uint8Array(secBuf.buffer, secBuf.byteOffset, secBuf.byteLength),
    );
    return {
      domain,
      alg: TPTP_ALG,
      fips: TPTP_FIPS,
      signer: keyPair.signer,
      key_id: keyPair.key_id,
      digest: sha384Prefixed(preimage),
      sig_b64: Buffer.from(sigBytes).toString('base64'),
      sig_bytes: sigBytes.length,
    };
  } finally {
    zeroize(secBuf);
  }
}

export function verifyEnvelope(domain, payload, envelope, trustedKeysMap) {
  if (!envelope || envelope.alg !== TPTP_ALG || envelope.domain !== domain) {
    return { ok: false, error: 'Invalid signature envelope or domain mismatch.' };
  }
  const keyDesc = trustedKeysMap instanceof Map ? trustedKeysMap.get(envelope.key_id) : trustedKeysMap?.[envelope.key_id];
  if (!keyDesc) return { ok: false, error: `Untrusted signer key_id: ${envelope.key_id}` };
  const keyCheck = validatePublicKeyDescriptor(keyDesc);
  if (!keyCheck.ok) return keyCheck;
  let sigBytes;
  try {
    sigBytes = decodeBase64Strict(envelope.sig_b64, ML_DSA_65_SIG_BYTES, 'sig_b64');
  } catch (err) {
    return { ok: false, error: err.message };
  }
  const preimage = Buffer.from(`${domain}\n${canonicalizeJcs(payload)}`, 'utf8');
  const valid = ml_dsa65.verify(
    new Uint8Array(sigBytes.buffer, sigBytes.byteOffset, sigBytes.byteLength),
    new Uint8Array(preimage.buffer, preimage.byteOffset, preimage.byteLength),
    keyCheck.publicKey,
  );
  if (!valid) return { ok: false, error: 'ML-DSA-65 envelope signature verification FAILED.' };
  return { ok: true, signer: envelope.signer, key_id: envelope.key_id };
}

/**
 * Pluggable Signer abstraction (swap local keypair for HSM/KMS backend in production).
 */
export function createLocalMlDsaSigner(keyPair) {
  const desc = publicKeyDescriptor(keyPair);
  return {
    backend: 'local-memory-fips-204',
    hsmReady: true,
    descriptor: () => desc,
    signRecord: (rec) => signTptpRecord(rec, keyPair),
    signEnvelope: (domain, payload) => signEnvelope(domain, payload, keyPair),
  };
}
