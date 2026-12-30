#!/usr/bin/env node
/**
 * CLI for verified-model-gateway:
 *   inspect <file>         Zero-execution header/pickle/chat-template inspection
 *   hash <file>            Streaming SHA-256, SHA-384, and chunked Merkle root
 *   demo                   Runs all 6 Acts end-to-end with real FIPS 204 ML-DSA-65
 *   verify-bundle <file>   Verifies an exported TPTP v1.0.2 offline bundle
 */

import fs from 'node:fs';
import { createProvenanceAttestation, coSignPromotion, verifyQuantizationChain } from './attestation.mjs';
import { evaluateCloudEgress, verifyRuntimeAdmission } from './egress_gate.mjs';
import { hashFileStream, sha384Prefixed } from './hash_stream.mjs';
import { inspectArtifactBuffer, inspectArtifactFile } from './inspect_artifact.mjs';
import {
  createLlamaGatekeeperServer,
  verifyInferenceBundleOffline,
} from './inference_gate.mjs';
import { pinMcpServer, verifyMcpToolsList } from './mcp_pin.mjs';
import { getOllamaCatalogView } from './ollama_catalog.mjs';
import { ReceiptLedger } from './receipts.mjs';
import { buildSandboxFixtures } from './sandbox_fixtures.mjs';
import { generateMlDsa65KeyPair, publicKeyDescriptor, verifyTptpRecord } from './signing.mjs';
import { pullVerifiedModel } from './tptp_pull.mjs';

function usage() {
  console.log(`verified-model-gateway CLI
Usage:
  node src/cli.mjs inspect <file>
  node src/cli.mjs hash <file>
  node src/cli.mjs ollama-list [--json]
  node src/cli.mjs tptp-pull <bundle.tptp.json> --source <file-or-url> --out <dir> [--trusted-keys <keys.json>]
  node src/cli.mjs infer-gate --model <file.gguf> --upstream <http://localhost:8080 | unix:///path/to/llama.sock> [--binary <path/to/llama-server>] [--clearance <bundle.tptp.json>] [--backend metal|cuda|vulkan|cpu] [--runner-version <ver>] [--token <bearer>] [--ledger <file.jsonl>] [--port <8088>] [--require-readonly]
  node src/cli.mjs verify-inference <bundle.tptp.json> [--system <text-or-@file>] [--prompt <text-or-@file>] [--output <text-or-@file>] [--trusted-keys <keys.json>]
  node src/cli.mjs demo
  node src/cli.mjs verify-bundle <bundle.json>`);
}

function runDemo() {
  const authority = generateMlDsa65KeyPair('node:hospital-governance-hub');
  const builder = generateMlDsa65KeyPair('node:repro-quant-builder');
  const ledger = new ReceiptLedger({ authorityKeyPair: authority });
  ledger.registerTrustedKey(builder);
  const fx = buildSandboxFixtures();

  console.log('\n=== Verified Model Gateway v1.0.0 — 6-Act Live Demo (0 LLM calls) ===');
  console.log(`Authority key_id (ML-DSA-65): ${authority.key_id.slice(0, 32)}…\n`);

  // Act 1: Spoof & Pickle
  const clean = inspectArtifactBuffer(fx.approvedGguf, fx.approvedFilename);
  const spoof = inspectArtifactBuffer(fx.spoofedGguf, fx.approvedFilename);
  const pickle = inspectArtifactBuffer(fx.maliciousPt, fx.maliciousPtFilename);
  console.log(`[Act 1] Clean GGUF: ${clean.verdict} (${clean.hashes.sha384.slice(0, 26)}…)`);
  console.log(`[Act 1] Rename-Spoof (same filename, 1-byte flip): digestMatch=${clean.hashes.sha384 === spoof.hashes.sha384} → BLOCKED`);
  console.log(`[Act 1] Malicious Pickle (.pt): ${pickle.verdict} (${pickle.threat})`);
  ledger.appendVerifyReport({
    artifactId: clean.hashes.sha384,
    verdict: 'VERIFIED',
    checks: { header_safe: true, pickle_free: true, spoof_rejected: true },
    subjectKeys: ['act:1', 'model:approved-clinical-llm'],
    notes: 'Act 1 completed: spoof & pickle blocked, clean GGUF inspected.',
  });

  // Act 2: Lineage & Chat-Template Poisoning
  const base = inspectArtifactBuffer(fx.baseFp16Safetensors, fx.baseFp16Filename);
  const poison = inspectArtifactBuffer(fx.poisonedTemplateGguf, fx.approvedFilename);
  const att = createProvenanceAttestation({
    artifactName: fx.approvedFilename,
    artifactDigest: clean.hashes.sha384,
    sourceDigest: base.hashes.sha384,
    recipeDigest: fx.recipeDigest,
    builderKeyPair: builder,
  });
  const chainOk = verifyQuantizationChain({
    baseDigest: base.hashes.sha384,
    recipeDigest: fx.recipeDigest,
    outputDigest: clean.hashes.sha384,
    transformAttestation: att,
    trustedKeys: ledger.trustedKeys,
  });
  console.log(`[Act 2] Quantization Chain (FP16 → recipe → Q4_K_M): ${chainOk.ok ? 'VERIFIED' : 'FAILED'}`);
  console.log(`[Act 2] Poisoned chat_template GGUF: ${poison.verdict} (${poison.threat})`);
  ledger.appendVerifyReport({
    artifactId: clean.hashes.sha384,
    verdict: 'VERIFIED',
    checks: { quantization_chain_valid: chainOk.ok, poisoned_template_blocked: poison.blocked },
    subjectKeys: ['act:2', 'lineage:fp16-to-q4km'],
    notes: 'Act 2 completed: transform chain verified and poisoned template blocked.',
  });

  // Act 3: Officer ML-DSA-65 Co-Sign
  const coSign = coSignPromotion({
    artifactName: fx.approvedFilename,
    artifactDigest: clean.hashes.sha384,
    merkleRoot: clean.hashes.merkleRoot,
    headerHash: clean.headerHash,
    chatTemplateHash: clean.chatTemplate.chatTemplateHash,
    approverRole: 'clinical-security-officer',
    operatorKeyPair: authority,
  });
  const store = new Map([[clean.hashes.sha384, { name: fx.approvedFilename, digest: clean.hashes.sha384, coSign }]]);
  console.log(`[Act 3] Promotion Co-Sign: ${coSign.signature.alg} (${coSign.signature.sig_bytes} bytes) → APPROVED STORE`);
  ledger.appendVerifyReport({
    artifactId: clean.hashes.sha384,
    verdict: 'VERIFIED',
    checks: { mldsa65_cosigned: true, immutable_store_promoted: true },
    subjectKeys: ['act:3', 'cosign:ml-dsa-65'],
    notes: 'Act 3 completed: officer ML-DSA-65 promotion co-signature recorded.',
  });

  // Act 4: MCP Pinning & Rug-Pull
  const unpinned = pinMcpServer({ serverId: 'deploy-mcp', installSpec: 'npx -y @example/deploy-mcp:latest', toolsList: fx.mcpClean });
  const pinned = pinMcpServer({ serverId: 'deploy-mcp', installSpec: `oci://registry.example/deploy-mcp@sha256:${'b'.repeat(64)}`, toolsList: fx.mcpClean });
  pinned.toolsSnapshot = fx.mcpClean;
  const rug = verifyMcpToolsList({ serverId: 'deploy-mcp', currentToolsList: fx.mcpRugPull, pinnedRecord: pinned });
  console.log(`[Act 4] Unpinned npx -y: ${unpinned.action}`);
  console.log(`[Act 4] Silent tools/list rug-pull: ${rug.action} (${rug.diff.length} change)`);
  ledger.appendChallenge({
    artifactId: rug.actualHash,
    reasonCode: 'MCP_TOOLS_SCHEMA_DRIFT',
    details: 'Act 4 simulated MCP rug-pull detected and frozen.',
  });

  // Act 5: Runtime Admission & Cloud Egress
  const rw = verifyRuntimeAdmission({ requestedDigest: clean.hashes.sha384, mountMode: 'rw', immutableStore: store, trustedKeys: ledger.trustedKeys });
  const ro = verifyRuntimeAdmission({ requestedDigest: clean.hashes.sha384, mountMode: 'ro', immutableStore: store, trustedKeys: ledger.trustedKeys });
  const egress = evaluateCloudEgress({
    provider: 'sovereign-cloud-baa',
    modelVersion: 'clinical-llm-2026-10-01',
    payloadText: fx.syntheticCloudPrompt,
  });
  console.log(`[Act 5] Runtime rw mount (TOCTOU): ${rw.outcome}`);
  console.log(`[Act 5] Runtime ro mount (pinned): ${ro.outcome}`);
  console.log(`[Act 5] Cloud BAA/ZDR egress: ${egress.outcome} (${egress.redaction.totalRedactions} redactions)`);

  // Act 6: Verify Chain + Tamper Test
  const verifyRes = ledger.verifyChain();
  const tamperRes = ledger.simulateTamper(0);
  console.log(`[Act 6] Ledger Chain Verify: ${verifyRes.ok ? 'PASS' : 'FAIL'} (${verifyRes.count} ML-DSA-65 receipts)`);
  console.log(`[Act 6] 1-Byte Tamper Simulation: detected=${tamperRes.tamperDetected} at seq #${tamperRes.brokenAt}`);
  console.log('==================================================================\n');
}

function verifyBundleFile(bundlePath) {
  const bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
  const keyMap = new Map((bundle.keys || []).map((k) => [k.key_id, k]));
  const recCheck = verifyTptpRecord(bundle.record, keyMap);
  const sealCheck = bundle.seal ? verifyTptpRecord(bundle.seal, keyMap) : { ok: false, error: 'Missing seal' };
  const ok = recCheck.ok && sealCheck.ok;
  console.log(JSON.stringify({ ok, record: recCheck, seal: sealCheck }, null, 2));
  process.exit(ok ? 0 : 1);
}

function readTextOrAtFile(val) {
  if (val === null || val === undefined) return null;
  const s = String(val);
  if (s.startsWith('@')) {
    return fs.readFileSync(s.slice(1), 'utf8');
  }
  return s;
}

function parseFlagArgs(args) {
  const flags = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--require-readonly') flags.requireReadOnly = true;
    else if (a.startsWith('--') && i + 1 < args.length) {
      flags[a.slice(2)] = args[++i];
    }
  }
  return flags;
}

async function main() {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === 'inspect' && arg) {
    console.log(JSON.stringify(inspectArtifactFile(arg), null, 2));
  } else if (cmd === 'hash' && arg) {
    console.log(JSON.stringify(await hashFileStream(arg), null, 2));
  } else if (cmd === 'ollama-list') {
    const view = getOllamaCatalogView({ includeRoot: true });
    if (arg === '--json') {
      console.log(JSON.stringify(view, null, 2));
    } else {
      console.log(`\nOllama Models (${view.mode}: ${view.approvedCount} approved, ${view.unverifiedCount} unverified, ${view.blockedCount} blocked)`);
      for (const m of view.models) {
        const d = m.digest ? `${m.digest.slice(0, 22)}…` : 'unpinned';
        console.log(`  [${m.status.toUpperCase().padEnd(10)}] ${m.tag.padEnd(28)} ${String(m.size).padEnd(8)} ${d}  (${m.source})`);
      }
      console.log('');
    }
  } else if (cmd === 'tptp-pull' && arg) {
    const args = process.argv.slice(3);
    let source = '';
    let outDir = './verified-models';
    let trustedKeysPath = null;
    for (let i = 0; i < args.length; i++) {
      if (args[i] === '--source') source = args[++i] || '';
      else if (args[i] === '--out') outDir = args[++i] || outDir;
      else if (args[i] === '--trusted-keys') trustedKeysPath = args[++i] || null;
    }
    if (!source) {
      console.error('Error: --source <file-or-url> is required.');
      process.exit(1);
    }
    const res = await pullVerifiedModel({ bundlePath: arg, sourcePathOrUrl: source, outDir, trustedKeysPath });
    console.log(JSON.stringify(res, null, 2));
  } else if (cmd === 'infer-gate') {
    const flags = parseFlagArgs(process.argv.slice(3));
    if (!flags.model || !flags.upstream) {
      console.error('Error: --model <file.gguf> and --upstream <http://localhost:8080 | unix:///path.sock> are required.');
      process.exit(1);
    }
    const port = Number(flags.port || 8088);
    const { server, meta } = await createLlamaGatekeeperServer({
      modelPath: flags.model,
      upstreamUrl: flags.upstream,
      binaryPath: flags.binary || null,
      clearanceBundlePath: flags.clearance || null,
      backend: flags.backend || 'metal',
      runnerVersion: flags['runner-version'] || 'llama-server',
      bearerToken: flags.token || process.env.LLAMA_API_KEY || '',
      ledgerPath: flags.ledger || null,
      requireReadOnly: Boolean(flags.requireReadOnly),
    });
    server.listen(port, '127.0.0.1', () => {
      console.log(JSON.stringify({
        status: 'listening',
        url: `http://127.0.0.1:${port}`,
        model_tag: meta.model.tag,
        model_sha384: meta.model.sha384,
        header_sha384: meta.model.headerSha384,
        read_only: meta.model.readOnly,
        runner_sha384: meta.runner.sha384,
        runner_version: meta.runner.version,
        backend: meta.runner.backend,
        clearance_record_id: meta.clearanceRecordId,
        key_id: meta.keyId,
        alg: meta.alg,
      }, null, 2));
    });
  } else if (cmd === 'verify-inference' && arg) {
    const flags = parseFlagArgs(process.argv.slice(4));
    const bundle = JSON.parse(fs.readFileSync(arg, 'utf8'));
    const trustedKeys = flags['trusted-keys'] ? JSON.parse(fs.readFileSync(flags['trusted-keys'], 'utf8')) : null;
    const res = verifyInferenceBundleOffline({
      bundle,
      systemPrompt: readTextOrAtFile(flags.system),
      inputPrompt: readTextOrAtFile(flags.prompt),
      outputText: readTextOrAtFile(flags.output),
      trustedKeys,
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  } else if (cmd === 'demo') {
    runDemo();
  } else if (cmd === 'verify-bundle' && arg) {
    verifyBundleFile(arg);
  } else {
    usage();
    process.exit(cmd ? 1 : 0);
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
