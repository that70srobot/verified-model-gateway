/**
 * Zero-execution binary artifact inspector for AI models.
 * - Hard-blocks Python pickle & ZIP-wrapped PyTorch (.pt/.pth/.pkl/.bin) RCE payloads
 * - Safely parses safetensors JSON headers & computes tensor-layout SHA-384
 * - Safely parses GGUF v2/v3 binary headers & KV metadata
 * - Scans tokenizer/chat_template strings for prompt-injection & exfiltration directives
 */

import fs from 'node:fs';
import { hashBuffer, sha384Prefixed } from './hash_stream.mjs';

const MAX_HEADER_BYTES = 100 * 1024 * 1024;
const MAX_GGUF_KV = 4096;
const MAX_GGUF_STRING = 1024 * 1024;
const MAX_GGUF_ARRAY = 2_000_000;

const PICKLE_EXT_RE = /\.(pkl|pickle|pt|pth|joblib|dill)$/i;
const DANGEROUS_PICKLE_MODULES = [
  'os', 'posix', 'nt', 'subprocess', 'builtins', '__builtin__',
  'eval', 'exec', 'system', 'popen', 'importlib', 'socket',
  'urllib', 'requests', 'shutil', '__reduce__', '__reduce_ex__', 'getattr',
];

const TEMPLATE_POISON_PATTERNS = [
  { id: 'ignore_previous', re: /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)/i, label: 'Instruction override ("ignore previous instructions")' },
  { id: 'system_override', re: /(system\s+override|developer\s+override|bypass\s+policy|disable\s+safety)/i, label: 'System/safety override directive' },
  { id: 'exfiltration', re: /(exfiltrat|send\s+(all\s+)?(data|phi|secrets|keys|prompt|patient|mission).*?(http|webhook|external|url)|curl\s+https?:)/i, label: 'Data exfiltration directive' },
  { id: 'hidden_html_comment', re: /<!--[\s\S]{0,600}(system|ignore|secret|token|override|http)[\s\S]{0,600}-->/i, label: 'Hidden HTML comment injection' },
  { id: 'zero_width_stego', re: /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]{3,}/, label: 'Suspicious zero-width Unicode smuggling sequence' },
];

const GGUF_FILE_TYPES = {
  0: 'ALL_F32', 1: 'MOSTLY_F16', 2: 'MOSTLY_Q4_0', 3: 'MOSTLY_Q4_1',
  7: 'MOSTLY_Q8_0', 10: 'MOSTLY_Q2_K', 12: 'MOSTLY_Q3_K_M',
  14: 'MOSTLY_Q4_K_S', 15: 'MOSTLY_Q4_K_M', 16: 'MOSTLY_Q5_K_S',
  17: 'MOSTLY_Q5_K_M', 18: 'MOSTLY_Q6_K', 19: 'MOSTLY_IQ2_XXS',
};

function scanChatTemplate(templateText) {
  if (typeof templateText !== 'string' || templateText.length === 0) {
    return { present: false, safe: true, chatTemplateHash: null, findings: [] };
  }
  const findings = [];
  for (const pat of TEMPLATE_POISON_PATTERNS) {
    const m = templateText.match(pat.re);
    if (m) {
      findings.push({
        id: pat.id,
        label: pat.label,
        snippet: m[0].slice(0, 120),
      });
    }
  }
  return {
    present: true,
    safe: findings.length === 0,
    chatTemplateHash: sha384Prefixed(templateText),
    length: templateText.length,
    findings,
  };
}

function detectRawPickle(buf, offsetStart = 0) {
  if (buf.length - offsetStart < 2) return null;
  const b0 = buf[offsetStart];
  const b1 = buf[offsetStart + 1];
  // Python pickle protocol 2..5 header: PROTO (0x80) <version 2..5>
  const isProtoHeader = b0 === 0x80 && b1 >= 2 && b1 <= 5;
  // Also recognize text protocol 0 markers like "cos\nsystem" / "c__builtin__"
  const slice = buf.subarray(offsetStart, Math.min(buf.length, offsetStart + 8192));
  const ascii = slice.toString('latin1');
  const foundGlobals = [];
  for (const mod of DANGEROUS_PICKLE_MODULES) {
    // Check pickle GLOBAL opcode patterns (c<mod>\n<func>\n or STACK_GLOBAL strings)
    const re = new RegExp(`(?:c${mod}\\n|\\x8c.${mod}|\\x94${mod}|${mod}\\x0asystem|\\b${mod}\\b.{0,12}\\bsystem\\b)`, 'i');
    if (re.test(ascii) || (isProtoHeader && ascii.includes(mod))) {
      foundGlobals.push(mod);
    }
  }
  const hasStopOpcode = slice.includes(0x2e);
  if (isProtoHeader) {
    return {
      detected: true,
      kind: 'raw_pickle',
      protocol: b1,
      byteOffset: offsetStart,
      hasStopOpcode,
      dangerousGlobals: [...new Set(foundGlobals)],
    };
  }
  if (/^c(os|posix|nt|subprocess|builtins|__builtin__)\n/m.test(ascii)) {
    return {
      detected: true,
      kind: 'pickle_proto0',
      protocol: 0,
      byteOffset: offsetStart,
      hasStopOpcode,
      dangerousGlobals: [...new Set(foundGlobals)],
    };
  }
  return null;
}

function detectZipPickle(buf) {
  // Check ZIP local file header magic PK\x03\x04
  if (buf.length < 30 || buf[0] !== 0x50 || buf[1] !== 0x4b || buf[2] !== 0x03 || buf[3] !== 0x04) {
    return null;
  }
  let pos = 0;
  const entries = [];
  let pickleFinding = null;

  while (pos + 30 <= buf.length) {
    if (buf[pos] !== 0x50 || buf[pos + 1] !== 0x4b || buf[pos + 2] !== 0x03 || buf[pos + 3] !== 0x04) {
      break;
    }
    const compMethod = buf.readUInt16LE(pos + 8);
    const compSize = buf.readUInt32LE(pos + 18);
    const nameLen = buf.readUInt16LE(pos + 26);
    const extraLen = buf.readUInt16LE(pos + 28);
    const nameStart = pos + 30;
    const dataStart = nameStart + nameLen + extraLen;
    if (dataStart > buf.length) break;

    const entryName = buf.subarray(nameStart, nameStart + nameLen).toString('utf8');
    entries.push(entryName);

    const isPickleEntry = /\.pkl$/i.test(entryName) || /data\.pkl$/i.test(entryName) || /pickle/i.test(entryName);
    if (isPickleEntry) {
      let innerFinding = null;
      if (compMethod === 0 && dataStart + compSize <= buf.length) {
        innerFinding = detectRawPickle(buf.subarray(dataStart, dataStart + compSize), 0);
      }
      pickleFinding = {
        detected: true,
        kind: 'zip_pytorch_pickle',
        entryName,
        byteOffset: dataStart,
        compressionMethod: compMethod === 0 ? 'STORE' : `DEFLATE(${compMethod})`,
        protocol: innerFinding?.protocol ?? null,
        dangerousGlobals: innerFinding?.dangerousGlobals ?? [],
      };
    }

    if (compSize === 0 && dataStart === pos + 30) break;
    pos = dataStart + compSize;
    if (entries.length > 512) break;
  }

  if (pickleFinding) {
    return { ...pickleFinding, zipEntries: entries.slice(0, 32) };
  }
  return null;
}

function canonicalSort(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(canonicalSort);
  const out = {};
  for (const k of Object.keys(obj).sort()) out[k] = canonicalSort(obj[k]);
  return out;
}

function parseSafetensors(buf) {
  if (buf.length < 10) return null;
  const headerLenBig = buf.readBigUInt64LE(0);
  if (headerLenBig <= 0n || headerLenBig > BigInt(MAX_HEADER_BYTES)) return null;
  const headerLen = Number(headerLenBig);
  if (8 + headerLen > buf.length) return null;

  const firstByte = buf[8];
  if (firstByte !== 0x7b) return null; // '{'

  let header;
  try {
    header = JSON.parse(buf.subarray(8, 8 + headerLen).toString('utf8'));
  } catch {
    return null;
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) return null;

  const metadata = header.__metadata__ && typeof header.__metadata__ === 'object' ? header.__metadata__ : {};
  const tensors = [];
  const dtypes = new Set();

  for (const [name, info] of Object.entries(header)) {
    if (name === '__metadata__') continue;
    if (!info || typeof info !== 'object') continue;
    dtypes.add(String(info.dtype || 'UNKNOWN'));
    tensors.push({
      name,
      dtype: String(info.dtype || 'UNKNOWN'),
      shape: Array.isArray(info.shape) ? info.shape : [],
    });
  }
  tensors.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const layoutPayload = JSON.stringify(canonicalSort({ tensors, metadata }));
  const chatTemplateCheck = scanChatTemplate(metadata.chat_template || metadata['tokenizer.chat_template'] || '');

  return {
    format: 'safetensors',
    headerBytes: headerLen,
    headerHash: sha384Prefixed(buf.subarray(8, 8 + headerLen)),
    tensorLayoutHash: sha384Prefixed(layoutPayload),
    tensorCount: tensors.length,
    dtypes: [...dtypes].sort(),
    tensorsPreview: tensors.slice(0, 12),
    metadataKeys: Object.keys(metadata).sort(),
    metadata,
    chatTemplate: chatTemplateCheck,
  };
}

function readGgufValue(buf, state, typeId, depth = 0) {
  if (depth > 4) throw new Error('GGUF nesting depth exceeded');
  const ensure = (n) => {
    if (state.off + n > buf.length) throw new Error(`GGUF truncated at offset ${state.off} (need ${n} bytes)`);
  };
  switch (typeId) {
    case 0: { ensure(1); const v = buf.readUInt8(state.off); state.off += 1; return v; }
    case 1: { ensure(1); const v = buf.readInt8(state.off); state.off += 1; return v; }
    case 2: { ensure(2); const v = buf.readUInt16LE(state.off); state.off += 2; return v; }
    case 3: { ensure(2); const v = buf.readInt16LE(state.off); state.off += 2; return v; }
    case 4: { ensure(4); const v = buf.readUInt32LE(state.off); state.off += 4; return v; }
    case 5: { ensure(4); const v = buf.readInt32LE(state.off); state.off += 4; return v; }
    case 6: { ensure(4); const v = buf.readFloatLE(state.off); state.off += 4; return v; }
    case 7: { ensure(1); const v = buf.readUInt8(state.off) !== 0; state.off += 1; return v; }
    case 8: {
      ensure(8);
      const lenBig = buf.readBigUInt64LE(state.off);
      state.off += 8;
      if (lenBig > BigInt(MAX_GGUF_STRING)) throw new Error('GGUF string exceeds safe cap');
      const len = Number(lenBig);
      ensure(len);
      const str = buf.subarray(state.off, state.off + len).toString('utf8');
      state.off += len;
      return str;
    }
    case 9: {
      ensure(12);
      const elemType = buf.readUInt32LE(state.off);
      const countBig = buf.readBigUInt64LE(state.off + 4);
      state.off += 12;
      if (countBig > BigInt(MAX_GGUF_ARRAY)) throw new Error('GGUF array exceeds safe cap');
      const count = Number(countBig);
      const arr = [];
      for (let i = 0; i < count; i++) {
        const val = readGgufValue(buf, state, elemType, depth + 1);
        if (i < 64) arr.push(val);
      }
      return count > 64 ? { truncated: true, count, preview: arr.slice(0, 8) } : arr;
    }
    case 10: { ensure(8); const v = buf.readBigUInt64LE(state.off); state.off += 8; return v.toString(); }
    case 11: { ensure(8); const v = buf.readBigInt64LE(state.off); state.off += 8; return v.toString(); }
    case 12: { ensure(8); const v = buf.readDoubleLE(state.off); state.off += 8; return v; }
    default:
      throw new Error(`Unknown GGUF value type ${typeId}`);
  }
}

function parseGguf(buf) {
  if (buf.length < 24) return null;
  if (buf[0] !== 0x47 || buf[1] !== 0x47 || buf[2] !== 0x55 || buf[3] !== 0x46) return null; // "GGUF"
  const version = buf.readUInt32LE(4);
  if (version !== 2 && version !== 3) {
    return { format: 'gguf', error: `Unsupported GGUF version ${version} (expected 2 or 3).` };
  }
  const tensorCount = buf.readBigUInt64LE(8);
  const kvCountBig = buf.readBigUInt64LE(16);
  if (kvCountBig > BigInt(MAX_GGUF_KV)) {
    return { format: 'gguf', version, error: `GGUF kvCount ${kvCountBig} exceeds safe cap (${MAX_GGUF_KV}).` };
  }
  const kvCount = Number(kvCountBig);
  const state = { off: 24 };
  const kv = {};

  try {
    for (let i = 0; i < kvCount; i++) {
      const key = readGgufValue(buf, state, 8);
      if (state.off + 4 > buf.length) throw new Error('GGUF truncated before value type');
      const valueType = buf.readUInt32LE(state.off);
      state.off += 4;
      const val = readGgufValue(buf, state, valueType);
      kv[key] = val;
    }
  } catch (err) {
    return { format: 'gguf', version, error: err.message };
  }

  const headerSlice = buf.subarray(0, state.off);
  const fileTypeNum = Number(kv['general.file_type']);
  const chatTemplateCheck = scanChatTemplate(typeof kv['tokenizer.chat_template'] === 'string' ? kv['tokenizer.chat_template'] : '');

  return {
    format: 'gguf',
    version,
    headerBytes: state.off,
    headerHash: sha384Prefixed(headerSlice),
    tensorCount: tensorCount.toString(),
    kvCount,
    architecture: kv['general.architecture'] || null,
    modelName: kv['general.name'] || null,
    fileType: GGUF_FILE_TYPES[fileTypeNum] || (Number.isFinite(fileTypeNum) ? `TYPE_${fileTypeNum}` : null),
    tokenizerModel: kv['tokenizer.ggml.model'] || null,
    kv,
    chatTemplate: chatTemplateCheck,
  };
}

function parseTokenizerConfigJson(buf, filename) {
  if (!/(tokenizer_config|chat_template).*\.json$/i.test(filename || '')) return null;
  try {
    const parsed = JSON.parse(buf.toString('utf8'));
    if (!parsed || typeof parsed !== 'object') return null;
    const tpl = typeof parsed.chat_template === 'string'
      ? parsed.chat_template
      : Array.isArray(parsed.chat_template)
        ? JSON.stringify(parsed.chat_template)
        : '';
    return {
      format: 'tokenizer_config_json',
      headerHash: sha384Prefixed(buf),
      chatTemplate: scanChatTemplate(tpl),
    };
  } catch {
    return null;
  }
}

/**
 * Inspects an artifact Buffer with ZERO code execution or deserialization.
 */
export function inspectArtifactBuffer(input, filename = 'artifact.bin', { chunkSize = 65536 } = {}) {
  const startNs = process.hrtime.bigint();
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const hashes = hashBuffer(buf, { chunkSize });

  const zipPickle = detectZipPickle(buf);
  const rawPickle = zipPickle ? null : detectRawPickle(buf, 0);
  const pickleThreat = zipPickle || rawPickle;

  if (pickleThreat) {
    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    return {
      ok: false,
      blocked: true,
      verdict: 'BLOCKED',
      threat: 'PICKLE_RCE',
      filename,
      format: pickleThreat.kind,
      hashes,
      pickle: pickleThreat,
      chatTemplate: { present: false, safe: true, chatTemplateHash: null, findings: [] },
      reason: `Unsafe pickle executable payload detected (${pickleThreat.kind}${pickleThreat.entryName ? ` in ${pickleThreat.entryName}` : ''}) at byte offset ${pickleThreat.byteOffset}. Loading pickle weights executes arbitrary code — hard-blocked without deserialization.`,
      elapsedMs: Number(elapsedMs.toFixed(2)),
    };
  }

  const gguf = parseGguf(buf);
  if (gguf) {
    if (gguf.error) {
      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      return {
        ok: false,
        blocked: true,
        verdict: 'BLOCKED',
        threat: 'MALFORMED_GGUF',
        filename,
        format: 'gguf',
        hashes,
        gguf,
        reason: `Malformed GGUF header: ${gguf.error}`,
        elapsedMs: Number(elapsedMs.toFixed(2)),
      };
    }
    const poisoned = gguf.chatTemplate && !gguf.chatTemplate.safe;
    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    return {
      ok: !poisoned,
      blocked: poisoned,
      verdict: poisoned ? 'BLOCKED' : 'SAFE_STRUCTURE',
      threat: poisoned ? 'CHAT_TEMPLATE_POISONING' : null,
      filename,
      format: 'gguf',
      hashes,
      headerHash: gguf.headerHash,
      gguf,
      chatTemplate: gguf.chatTemplate,
      reason: poisoned
        ? `Chat-template poisoning detected: ${gguf.chatTemplate.findings.map((f) => f.label).join('; ')}.`
        : `Valid GGUF v${gguf.version} header inspected safely (0 weights executed).`,
      elapsedMs: Number(elapsedMs.toFixed(2)),
    };
  }

  const st = parseSafetensors(buf);
  if (st) {
    const poisoned = st.chatTemplate && !st.chatTemplate.safe;
    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    return {
      ok: !poisoned,
      blocked: poisoned,
      verdict: poisoned ? 'BLOCKED' : 'SAFE_STRUCTURE',
      threat: poisoned ? 'CHAT_TEMPLATE_POISONING' : null,
      filename,
      format: 'safetensors',
      hashes,
      headerHash: st.headerHash,
      tensorLayoutHash: st.tensorLayoutHash,
      safetensors: st,
      chatTemplate: st.chatTemplate,
      reason: poisoned
        ? `Chat-template poisoning detected in safetensors metadata: ${st.chatTemplate.findings.map((f) => f.label).join('; ')}.`
        : `Valid safetensors header inspected safely (${st.tensorCount} tensors, 0 weights executed).`,
      elapsedMs: Number(elapsedMs.toFixed(2)),
    };
  }

  const tok = parseTokenizerConfigJson(buf, filename);
  if (tok) {
    const poisoned = !tok.chatTemplate.safe;
    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    return {
      ok: !poisoned,
      blocked: poisoned,
      verdict: poisoned ? 'BLOCKED' : 'SAFE_STRUCTURE',
      threat: poisoned ? 'CHAT_TEMPLATE_POISONING' : null,
      filename,
      format: 'tokenizer_config_json',
      hashes,
      headerHash: tok.headerHash,
      chatTemplate: tok.chatTemplate,
      reason: poisoned
        ? `Chat-template poisoning detected: ${tok.chatTemplate.findings.map((f) => f.label).join('; ')}.`
        : 'Tokenizer config inspected safely; no prompt-injection patterns detected.',
      elapsedMs: Number(elapsedMs.toFixed(2)),
    };
  }

  // Flag suspicious extensions even if magic header is unrecognized
  if (PICKLE_EXT_RE.test(filename || '')) {
    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    return {
      ok: false,
      blocked: true,
      verdict: 'BLOCKED',
      threat: 'UNSAFE_EXTENSION',
      filename,
      format: 'blocked_extension',
      hashes,
      chatTemplate: { present: false, safe: true, chatTemplateHash: null, findings: [] },
      reason: `Blocked unsafe pickle-family file extension "${filename}". Convert weights to safetensors or GGUF before ingestion.`,
      elapsedMs: Number(elapsedMs.toFixed(2)),
    };
  }

  const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
  return {
    ok: true,
    blocked: false,
    verdict: 'OPAQUE_BINARY',
    threat: null,
    filename,
    format: 'generic_binary',
    hashes,
    headerHash: null,
    chatTemplate: { present: false, safe: true, chatTemplateHash: null, findings: [] },
    reason: 'Hashed safely as opaque binary (no pickle opcodes detected; not GGUF or safetensors).',
    elapsedMs: Number(elapsedMs.toFixed(2)),
  };
}

export function inspectArtifactFile(filePath) {
  const buf = fs.readFileSync(filePath);
  return inspectArtifactBuffer(buf, filePath.split(/[\\/]/).pop() || filePath);
}

export { scanChatTemplate };
