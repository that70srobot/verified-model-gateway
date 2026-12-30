# ✈️ AI Root Port — `verified-model-gateway` (`v1.0.4`)

**Customs & Cryptographic Root-of-Trust Gate for Local, Edge, and Air-Gapped AI**

- **Live Guided Sandbox:** [https://superstack.solutions/airport](https://superstack.solutions/airport) *(alias: [https://superstack.solutions/model-gateway](https://superstack.solutions/model-gateway))*
- **5 Built-In Scenario Presets:** Hospital Group (HIPAA) · Tactical Edge (DDIL) · Edge AI Fleet (Workers) · Capitol Hill (Congress) · Dept. of War (WarDept)
- **Companion Evidence Protocol:** [TPTP v1.0.2](https://truthpipeline.com/tptp) (NIST FIPS 204 `ML-DSA-65` + `SHA-384`)
- **Companion Transport Protocol:** [Q Weave v0.3.3](https://superstack.solutions/qweave) (Hybrid PQ WireGuard PSK Ratchet)

Every decision in this gateway is **deterministic (`0 LLM calls`)**, and every cryptographic operation is **real** — real streaming `SHA-256`/`SHA-384` + domain-separated chunked Merkle hashing, real zero-execution `GGUF v3` & `safetensors` binary header parsers, real pickle RCE opcode detection, real `chat_template` poisoning detection, real MCP `tools/list` schema pinning, and **real NIST FIPS 204 `ML-DSA-65` signatures (`3,309` bytes)** wire-compatible with `tptp-protocol v1.0.2`.

---

## Core Truth: What Is "Trustless" vs. "Trust-Minimized"

Model **names** are never trustworthy. Anyone (or a compromised MCP server) can rename `unknown.gguf` to `approved-clinical-llm.gguf` or re-tag a container `:latest`.

- **Trustless (pure math, zero vendor trust):** Content-addressed hashing (`SHA-256` / `SHA-384` + chunked Merkle root) proves byte-for-byte identity against an approved digest. Flipping a single byte breaks the hash immediately.
- **Trust-minimized provenance:** Signed `in-toto` v1 attestations (`baseDigest → recipeDigest → outputDigest`) pinned to trusted keys, officer `ML-DSA-65` co-signatures into an immutable content-addressed store, and zero-execution structural header fingerprinting.

---

## 5-Gate Architecture

```mermaid
flowchart TD
    A["AI Agents, CI & Developers"] --> G1["Gate 1: MCP Proxy & tools/list Schema Pinning"]
    A --> G5["Gate 5: BAA / ZDR Cloud API Egress + PHI Redaction"]
    G1 -->|"Digest-Pinned Model Pull"| G2["Gate 2: Zero-Exec Header Inspect + Pickle Blocker + Lineage"]
    G2 -->|"Safe Structure + Valid Chain"| G3["Gate 3: Quarantine & Officer ML-DSA-65 Co-Sign"]
    G3 -->|"Promote @sha384"| G4["Gate 4: Immutable Store + Read-Only Runtime Admission (TOCTOU-Safe)"]
    G1 --> L["TPTP v1.0.2 Signed Receipt Ledger (FIPS 204 ML-DSA-65 + SHA-384)"]
    G2 --> L
    G3 --> L
    G4 --> L
    G5 --> L
    L --> QW["Q Weave v0.3.3 PQ Transport (Hub ↔ Air-Gapped Satellites)"]
```

---

## Threat Model Matrix

| Gate | Threat Blocked | Enforcement Mechanism |
|---|---|---|
| **Gate 1: MCP Proxy** | Unpinned `npx -y`, `:latest`, silent `tools/list` rug-pull poisoning | Requires `@sha256:`/`@sha384:` pins; computes canonical `SHA-384` hash over `tools/list` and freezes server immediately on any drift |
| **Gate 2: Ingest & Header** | Rename-spoofs, malicious `.pt`/`.pkl` RCE, `chat_template` prompt injection, broken quantization lineage | Streaming `SHA-256`/`SHA-384` + chunked Merkle; hard-blocks raw/ZIP pickle opcodes with zero deserialization; parses `GGUF v2/v3` & `safetensors` safely; checks `baseDigest → recipeDigest → outputDigest` |
| **Gate 3: Governance** | Unvetted updates, single-person bypass | Real FIPS 204 `ML-DSA-65` officer co-signature (`3,309` bytes) + time-limited dual-approval break-glass waivers requiring 2 distinct keys |
| **Gate 4: Runtime Admission** | Post-check bait-and-switch (TOCTOU) | Re-verifies exact `@sha384:` digest and `ML-DSA-65` co-signature AND enforces `mountMode === "ro"` |
| **Gate 5: Cloud Egress** | Unobservable remote weights & PHI/PII leakage | Enforces BAA/FedRAMP + Zero-Data-Retention allowlist, pins domain-matched immutable snapshot IDs (`clinical-llm-2026-10-01`, `tactical-vlm-2026-11-15`, `edge-coder-2026-12-01`, `capitol-legis-2026-11-01`, `wardept-c2-2026-12-01`; rejects `:latest`), deterministically redacts SSN/MRN/DOB/Email/Phone/`PT`/`PAT`/`MISSION`/`GRID`/`CASE`/`UNIT`/`DODID` preflight |
| **Audit Ledger** | Tampered compliance logs / air-gap verification | Exact **TPTP v1.0.2** wire format (`ANNOUNCE`, `VERIFY_REPORT`, `CHALLENGE`, `SEAL`) verified offline with `tptp-verify --trusted-keys` |

---

## 60-Second Quickstart (Node.js `>= 22.13.0`, single runtime dep `@noble/post-quantum@0.8.1`)

```bash
npm install
npm run check      # Syntax check all modules & inline HTML scripts
npm test           # Full 8-suite security & attack-simulation test + TPTP cross-verify
npm run demo       # Run all 6 Acts in your terminal (0 LLM calls)
npm start          # Launch local guided sandbox console
```

Inspect or hash any real local model file without executing weights:

```bash
node src/cli.mjs inspect ./model.gguf
node src/cli.mjs hash ./model.safetensors
node src/cli.mjs ollama-list
```

### Offline Verification (Air-Gapped Hospitals / DDIL Sites)

Export `model-gateway-proof.tptp.json` from Act 6 in the live sandbox, extract its `keys`, and verify with zero network access using `tptp-protocol`:

```bash
jq '{keys: .keys}' model-gateway-proof.tptp.json > trusted-keys.json
tptp-verify model-gateway-proof.tptp.json --trusted-keys trusted-keys.json
# PASS [SEALED] — VERIFY_REPORT sha384:... (ML-DSA-65)
```

---

## Security & Scope Notes

- **Zero placeholder crypto:** All signatures are genuine NIST FIPS 204 `ML-DSA-65` via `@noble/post-quantum@0.8.1`. The signer abstraction (`createLocalMlDsaSigner`) is structured for HSM/KMS backend replacement in production.
- **Ephemeral sandbox keys:** The live web sandbox generates isolated in-memory `ML-DSA-65` keypairs per session; no private keys are stored on disk or committed to Git.
- **Single-host zero-IP hygiene:** No numerical IP addresses or raw server ports are embedded in public UI, docs, or API payloads.
- **License:** Apache-2.0
