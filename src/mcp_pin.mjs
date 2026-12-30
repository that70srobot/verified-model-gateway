/**
 * Gate 1: MCP Proxy & Tool-Schema Pinning.
 * - Rejects unpinned installs (npx -y, :latest, floating git/semver refs)
 * - Pins canonical SHA-384 hash of tools/list to stop MCP rug-pull tool poisoning
 * - Evaluates tool calls deterministically (0 LLM calls) by content digest, never display name
 */

import { resolveOciDigest, sha384Prefixed } from './hash_stream.mjs';
import { canonicalizeJcs } from './signing.mjs';

const UNPINNED_INSTALL_RE = /\b(npx\s+-y|pip\s+install(?!.*--require-hashes)|:latest\b|@main\b|@master\b)/i;

export function hashToolsList(toolsList) {
  const normalized = (Array.isArray(toolsList) ? toolsList : [])
    .slice()
    .sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
  return sha384Prefixed(canonicalizeJcs(normalized));
}

export function pinMcpServer({ serverId, installSpec, toolsList }) {
  const spec = String(installSpec || '').trim();
  if (UNPINNED_INSTALL_RE.test(spec)) {
    return {
      ok: false,
      action: 'BLOCK_INSTALL',
      serverId,
      installSpec: spec,
      reason: 'Unpinned install spec blocked (npx -y, :latest, floating branch, or pip without --require-hashes). Pin an immutable @sha256: or @sha384: digest.',
    };
  }
  const digestCheck = resolveOciDigest(spec);
  if (!digestCheck.ok) {
    return {
      ok: false,
      action: 'BLOCK_INSTALL',
      serverId,
      installSpec: spec,
      reason: digestCheck.reason,
    };
  }
  const toolsSchemaHash = hashToolsList(toolsList);
  return {
    ok: true,
    action: 'PINNED',
    serverId,
    installSpec: spec,
    binaryDigest: digestCheck.digest,
    toolsSchemaHash,
    toolCount: Array.isArray(toolsList) ? toolsList.length : 0,
    pinnedAt: new Date().toISOString(),
    reason: 'MCP server binary digest and tools/list schema pinned.',
  };
}

export function verifyMcpToolsList({ serverId, currentToolsList, pinnedRecord }) {
  if (!pinnedRecord || !pinnedRecord.toolsSchemaHash) {
    return {
      ok: false,
      action: 'FREEZE_SERVER',
      serverId,
      reason: 'No pinned tools/list baseline exists for this MCP server.',
      diff: [],
    };
  }
  const actualHash = hashToolsList(currentToolsList);
  if (actualHash === pinnedRecord.toolsSchemaHash) {
    return {
      ok: true,
      action: 'ALLOW',
      serverId,
      expectedHash: pinnedRecord.toolsSchemaHash,
      actualHash,
      diff: [],
      reason: 'tools/list matches pinned SHA-384 schema hash (zero drift).',
    };
  }

  const prevMap = new Map((pinnedRecord.toolsSnapshot || []).map((t) => [t.name, t]));
  const curMap = new Map((currentToolsList || []).map((t) => [t.name, t]));
  const diff = [];

  for (const [name, cur] of curMap.entries()) {
    const prev = prevMap.get(name);
    if (!prev) {
      diff.push({ tool: name, change: 'ADDED', after: cur.description || '' });
    } else if (canonicalizeJcs(prev) !== canonicalizeJcs(cur)) {
      diff.push({
        tool: name,
        change: 'MUTATED',
        before: prev.description || '',
        after: cur.description || '',
        schemaChanged: canonicalizeJcs(prev.inputSchema || {}) !== canonicalizeJcs(cur.inputSchema || {}),
      });
    }
  }
  for (const name of prevMap.keys()) {
    if (!curMap.has(name)) diff.push({ tool: name, change: 'REMOVED' });
  }

  return {
    ok: false,
    action: 'FREEZE_SERVER',
    serverId,
    expectedHash: pinnedRecord.toolsSchemaHash,
    actualHash,
    diff,
    reason: `MCP rug-pull detected: tools/list SHA-384 drifted (${diff.length} change(s)). Server frozen pending re-approval.`,
  };
}

export function evaluateToolCall({
  toolName,
  args = {},
  environment = 'prod',
  approvedStore = new Map(),
  pinnedServers = new Map(),
  currentToolsList = null,
}) {
  const env = String(environment || 'prod').toLowerCase();
  const serverId = args.serverId || 'deploy-mcp';
  const pinned = pinnedServers.get(serverId);

  if (pinned && currentToolsList) {
    const drift = verifyMcpToolsList({ serverId, currentToolsList, pinnedRecord: pinned });
    if (!drift.ok) {
      return {
        ok: false,
        outcome: 'BLOCK',
        action: 'FREEZE_SERVER',
        llmCalls: 0,
        toolName,
        environment: env,
        drift,
        reason: drift.reason,
        alternatives: [],
      };
    }
  }

  const requestedDigest = String(args.digest || '').toLowerCase();
  if (!requestedDigest || !/^(sha384:[a-f0-9]{96}|sha256:[a-f0-9]{64})$/.test(requestedDigest)) {
    const outcome = env === 'prod' ? 'BLOCK' : 'QUARANTINE';
    return {
      ok: false,
      outcome,
      llmCalls: 0,
      toolName,
      environment: env,
      reason: 'Tool call refused: model references must specify an exact content-addressed digest (names are display metadata only).',
      alternatives: [...approvedStore.values()].map((e) => ({ name: e.name, digest: e.digest })),
    };
  }

  if (!approvedStore.has(requestedDigest)) {
    const outcome = env === 'prod' ? 'BLOCK' : 'QUARANTINE';
    return {
      ok: false,
      outcome,
      llmCalls: 0,
      toolName,
      environment: env,
      requestedDigest,
      reason: `Digest ${requestedDigest.slice(0, 26)}… is not in the signed approved store (${env} posture: ${outcome}).`,
      alternatives: [...approvedStore.values()].map((e) => ({ name: e.name, digest: e.digest })),
    };
  }

  return {
    ok: true,
    outcome: 'ALLOW',
    llmCalls: 0,
    toolName,
    environment: env,
    requestedDigest,
    approvedEntry: approvedStore.get(requestedDigest),
    reason: 'Pinned MCP schema intact and target model digest verified in approved store.',
  };
}
