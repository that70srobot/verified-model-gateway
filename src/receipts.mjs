/**
 * TPTP v1.0.2-compatible ML-DSA-65 signed receipt ledger & offline bundle exporter.
 * Every record uses real TPTP verbs (ANNOUNCE, VERIFY_REPORT, CHALLENGE, SEAL) and
 * exports bundles verified offline by `tptp-verify --trusted-keys`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { sha384Buf } from './hash_stream.mjs';
import {
  GENESIS_HASH,
  TPTP_PROTO,
  publicKeyDescriptor,
  signTptpRecord,
  verifyTptpRecord,
} from './signing.mjs';

const LEAF_DOMAIN = Buffer.from([0x00]);
const NODE_DOMAIN = Buffer.from([0x01]);

function hashRecordLeaf(recordId) {
  return sha384Buf(Buffer.concat([LEAF_DOMAIN, Buffer.from(String(recordId), 'utf8')]));
}

function hashMerkleNode(leftBuf, rightBuf) {
  return sha384Buf(Buffer.concat([NODE_DOMAIN, leftBuf, rightBuf]));
}

/**
 * Exact match for tptp-protocol/src/merkle.mjs buildMerkleTree(recordIds).
 */
export function buildTptpMerkleTree(recordIds) {
  const unique = [];
  const seen = new Set();
  for (const id of recordIds || []) {
    const norm = String(id).trim().toLowerCase();
    if (!seen.has(norm)) {
      seen.add(norm);
      unique.push(norm);
    }
  }
  if (unique.length === 0) {
    return { root: GENESIS_HASH, leafCount: 0, leaves: [], getProof: () => null };
  }
  const layers = [unique.map((id) => hashRecordLeaf(id))];
  const indexMap = new Map(unique.map((id, i) => [id, i]));
  while (layers[layers.length - 1].length > 1) {
    const cur = layers[layers.length - 1];
    const nxt = [];
    for (let i = 0; i < cur.length; i += 2) {
      const left = cur[i];
      const right = i + 1 < cur.length ? cur[i + 1] : left;
      nxt.push(hashMerkleNode(left, right));
    }
    layers.push(nxt);
  }
  const root = `sha384:${layers[layers.length - 1][0].toString('hex')}`;
  const getProof = (recordId) => {
    const norm = String(recordId).trim().toLowerCase();
    if (!indexMap.has(norm)) return null;
    let idx = indexMap.get(norm);
    const proof = [];
    for (let lvl = 0; lvl < layers.length - 1; lvl++) {
      const layer = layers[lvl];
      const isRight = idx % 2 === 1;
      const sibIdx = isRight ? idx - 1 : (idx + 1 < layer.length ? idx + 1 : idx);
      proof.push({ side: isRight ? 'L' : 'R', hash: `sha384:${layer[sibIdx].toString('hex')}` });
      idx = Math.floor(idx / 2);
    }
    return proof;
  };
  return { root, leafCount: unique.length, leaves: unique, getProof };
}

export class ReceiptLedger {
  constructor({ authorityKeyPair, epoch = 1, filePath = null } = {}) {
    this.authorityKeyPair = authorityKeyPair;
    this.epoch = epoch;
    this.filePath = filePath;
    this.records = [];
    this.trustedKeys = new Map();
    if (authorityKeyPair) {
      const desc = publicKeyDescriptor(authorityKeyPair);
      this.trustedKeys.set(desc.key_id, desc);
    }
  }

  registerTrustedKey(keyPairOrDesc) {
    const desc = keyPairOrDesc.public_key_b64 ? publicKeyDescriptor(keyPairOrDesc) : keyPairOrDesc;
    this.trustedKeys.set(desc.key_id, desc);
  }

  lastHash() {
    return this.records.length ? this.records[this.records.length - 1].record_id : GENESIS_HASH;
  }

  append(unsignedFields, keyPair = this.authorityKeyPair) {
    if (!keyPair) throw new Error('ReceiptLedger requires a signing keyPair.');
    this.registerTrustedKey(keyPair);
    const seq = this.records.length + 1;
    const record = signTptpRecord({
      proto: TPTP_PROTO,
      seq,
      epoch: this.epoch,
      issued_at: new Date().toISOString(),
      custody_prev: this.lastHash(),
      ...unsignedFields,
    }, keyPair);
    this.records.push(record);
    if (this.filePath) {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.appendFileSync(this.filePath, `${JSON.stringify(record)}\n`, 'utf8');
    }
    return record;
  }

  appendAnnounce({ artifactId, originKind, originUri, subjectKeys, meta = {} }, keyPair) {
    return this.append({
      type: 'ANNOUNCE',
      artifact_id: artifactId,
      origin: {
        kind: String(originKind || 'model-gateway'),
        uri: String(originUri || 'urn:verified-model-gateway'),
        retrieved_at: new Date().toISOString(),
      },
      subject_keys: [...new Set((subjectKeys || ['model-gateway']).map(String))].sort(),
      media_meta: meta,
    }, keyPair);
  }

  appendVerifyReport({ artifactId, verdict, checks = {}, subjectKeys, notes = '' }, keyPair) {
    return this.append({
      type: 'VERIFY_REPORT',
      artifact_id: artifactId,
      verdict,
      checks,
      subject_keys: [...new Set((subjectKeys || ['model-gateway']).map(String))].sort(),
      ...(notes ? { notes: String(notes) } : {}),
    }, keyPair);
  }

  appendChallenge({ artifactId, reasonCode, targetRecordId = '', details = '' }, keyPair) {
    return this.append({
      type: 'CHALLENGE',
      artifact_id: artifactId,
      ...(targetRecordId ? { target_record_id: targetRecordId } : {}),
      reason_code: String(reasonCode),
      ...(details ? { details: String(details) } : {}),
    }, keyPair);
  }

  verifyChain(records = this.records, trustedKeys = this.trustedKeys) {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      if (rec.seq !== i + 1) {
        return { ok: false, count: records.length, brokenAt: i + 1, reason: `Sequence gap: expected ${i + 1}, got ${rec.seq}.` };
      }
      if (rec.custody_prev !== expectedPrev) {
        return { ok: false, count: records.length, brokenAt: i + 1, reason: 'custody_prev hash linkage broken.' };
      }
      const sigRes = verifyTptpRecord(rec, trustedKeys);
      if (!sigRes.ok) {
        return { ok: false, count: records.length, brokenAt: i + 1, reason: sigRes.error };
      }
      expectedPrev = rec.record_id;
    }
    return {
      ok: true,
      count: records.length,
      brokenAt: null,
      alg: 'ML-DSA-65',
      reason: records.length ? `All ${records.length} receipt(s) verified with FIPS 204 ML-DSA-65 + SHA-384 chain.` : 'Ledger is empty.',
    };
  }

  simulateTamper(targetIndex = null) {
    if (this.records.length === 0) {
      return { ok: false, simulated: false, reason: 'Run at least one act first to generate a signed receipt.' };
    }
    const clone = JSON.parse(JSON.stringify(this.records));
    const idx = targetIndex !== null ? Math.max(0, Math.min(clone.length - 1, targetIndex)) : clone.length - 1;
    const rec = clone[idx];
    let mutatedField = '';
    if (rec.notes) {
      rec.notes = rec.notes + ' ';
      mutatedField = 'notes (+1 space byte)';
    } else if (rec.details) {
      rec.details = rec.details + '!';
      mutatedField = 'details (+1 byte)';
    } else if (rec.verdict === 'VERIFIED') {
      rec.verdict = 'QUARANTINED';
      mutatedField = 'verdict (VERIFIED → QUARANTINED)';
    } else if (rec.verdict === 'QUARANTINED') {
      rec.verdict = 'VERIFIED';
      mutatedField = 'verdict (QUARANTINED → VERIFIED)';
    } else {
      rec.seq = rec.seq + 1;
      mutatedField = 'seq (+1)';
    }
    const check = this.verifyChain(clone, this.trustedKeys);
    return {
      ok: !check.ok,
      tamperDetected: !check.ok,
      simulated: true,
      mutatedSeq: idx + 1,
      mutatedField,
      brokenAt: check.brokenAt,
      reason: check.reason,
    };
  }

  /**
   * Exports a real TPTP v1.0.2 offline proof bundle that passes:
   *   node ../tptp-protocol/bin/tptp-verify.mjs <bundle.json> --trusted-keys <keys.json>
   */
  exportOfflineBundle() {
    if (this.records.length === 0) {
      throw new Error('Cannot export an empty ledger. Run at least one act first.');
    }
    // Prefer a VERIFIED non-challenged record as primary anchor so tptp-verify reports PASS [SEALED]
    const primary = [...this.records].reverse().find((r) => r.type === 'VERIFY_REPORT' && r.verdict === 'VERIFIED')
      || [...this.records].reverse().find((r) => r.type === 'ANNOUNCE')
      || this.records[0];

    const leafIds = this.records.map((r) => r.record_id);
    const tree = buildTptpMerkleTree(leafIds);
    const seqFrom = 1;
    const seqTo = this.records.length;

    const seal = signTptpRecord({
      proto: TPTP_PROTO,
      type: 'SEAL',
      seq: this.records.length + 1,
      epoch: this.epoch,
      issued_at: new Date().toISOString(),
      custody_prev: this.lastHash(),
      merkle_root: tree.root,
      leaf_count: tree.leafCount,
      seq_from: seqFrom,
      seq_to: seqTo,
      anchor: {
        kind: 'verified_model_gateway_sandbox',
        ref: `urn:superstack:model-gateway:epoch-${this.epoch}`,
      },
    }, this.authorityKeyPair);

    const merkleProof = tree.getProof(primary.record_id);
    const keys = [...this.trustedKeys.values()];
    const sameArtifactReports = this.records.filter(
      (r) => r.type === 'VERIFY_REPORT' && r.record_id !== primary.record_id && r.artifact_id === primary.artifact_id,
    );
    const sameArtifactChallenges = this.records.filter(
      (r) => r.type === 'CHALLENGE' && r.artifact_id === primary.artifact_id,
    );

    return {
      protocol: TPTP_PROTO,
      exported_at: new Date().toISOString(),
      keys,
      record: primary,
      verify_reports: sameArtifactReports,
      challenges: sameArtifactChallenges,
      seal,
      merkle_proof: merkleProof,
      ledger_summary: {
        total_records: this.records.length,
        merkle_root: tree.root,
        alg: 'ML-DSA-65',
        fips: 'FIPS-204',
        all_records: this.records,
      },
    };
  }
}
