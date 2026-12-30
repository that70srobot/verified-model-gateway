# ✈️ AI Root Port — `verified-model-gateway` (`v1.3.0`)

**LLM Search, Pre-Flight Checkoff List & TPTP `v1.0.2` Verified Model Pull**

- **Live App:** [https://superstack.solutions/airport](https://superstack.solutions/airport) *(alias: [https://superstack.solutions/model-gateway](https://superstack.solutions/model-gateway))*
- **Companion Evidence Protocol:** [TPTP v1.0.2](https://truthpipeline.com/tptp) (NIST FIPS 204 `ML-DSA-65` + `SHA-384`)
- **Companion Transport Protocol:** [Q Weave v0.3.3](https://superstack.solutions/qweave) (Hybrid PQ WireGuard PSK Ratchet)

Every decision is **deterministic (`0 LLM calls`)** and backed by **real NIST FIPS 204 `ML-DSA-65` signatures (`3,309` bytes)** via `@noble/post-quantum@0.8.1`.

---

## What AI Root Port Does

1. **🔎 Search for LLM:** Search approved & restricted Ollama models (plus live local `OLLAMA_MODELS` manifests), **OpenAI** (LFS-pinned `gpt-oss-20b`/`120b`, `whisper-large-v3` + BAA/ZDR snapshots), **Anthropic** (Claude BAA/ZDR snapshots), **NVIDIA** (LFS-pinned Nemotron GGUF & `safetensors`), **Nous Research Hermes** (LFS-pinned Hermes 3/4 GGUF & `safetensors`), **Meta AI** (LFS-pinned Llama 3.1/3.2 GGUF, Llama 3.3 70B, Llama 4 Scout), **Microsoft AI** (LFS-pinned Phi-4 / Phi-4-mini + Azure AI Foundry BAA/ZDR), **Amazon AI** (AWS Bedrock Nova/Titan + Hugging Face LFS-pinned `amazon/chronos-2` & `amazon/chronos-bolt-base`), and live Hugging Face Hub repos (`GGUF` / `safetensors` detection).
2. **✅ Pre-Flight Checkoff List (5 Real Gates):**
   - Vendor & Provenance Policy (`0 LLM calls`)
   - Zero-Exec Binary & Format Safety (hard-blocks `.pt`/`.pkl` pickle RCE & poisoned `chat_template`; accepts optional real local file drop)
   - Content-Addressed Digest Pin (`SHA-256` / `SHA-384`)
   - Real **NIST FIPS 204 `ML-DSA-65`** Customs Stamp (`3,309`-byte signature)
   - Merkle-sealed **TPTP `v1.0.2`** Pull Seal (`ANNOUNCE` + `VERIFY_REPORT` + `SEAL`)
3. **⚡ TPTP Model Pull (`tptp-pull`):** Verifies the signed TPTP bundle offline against trusted keys, re-checks zero-exec pickle/header safety and exact `SHA-384`/`SHA-256` digest match, writes the file atomically, and locks it read-only (`0444`).
4. **🔏 Verifiable Local Inference Gatekeeper (Option A — `infer-gate`):** Node 22 ESM proxy in front of a loopback (`localhost`) or Unix-domain-socket `llama-server` that hashes the model (`.gguf`, optional read-only `0444`) and runner binary on startup, proxies `/v1/chat/completions` and `/completion` synchronously, and seals privacy-preserving **TPTP `v1.0.2` Attested Inference Leaves** (`SHA-384` hashes only — raw prompts and outputs are never embedded in the `.tptp.json` proof).
5. **🧠 Custom Order MindMeld Creator (`$9.99`):** Compose a verified custom persona on any approved base LLM (with optional secondary specialist & prompt-injection scanning), minting a reproducible Ollama `Modelfile` + real **FIPS 204 `ML-DSA-65` TPTP `v1.0.2`** Order Seal (Stripe Checkout-ready when payment credentials are configured).

---

## Quickstart (Node.js `>= 22.13.0`)

```bash
npm install
npm run check      # Syntax check all modules & inline HTML script
npm test           # Full 13-suite security, TPTP pull, inference gatekeeper & offline cross-verify tests
npm start          # Run AI Root Port locally (reads your local ~/.ollama/models too)
```

### CLI Commands

```bash
node src/cli.mjs ollama-list [--json]
node src/cli.mjs inspect ./model.gguf
node src/cli.mjs hash ./model.safetensors
node src/cli.mjs tptp-pull model.tptp.json --source ./model.gguf --out ./verified-models --trusted-keys trusted-keys.json
node src/cli.mjs infer-gate --model ./verified-models/model.gguf --upstream http://localhost:8080 --binary ./llama-server --backend metal --port 8088 --require-readonly
node src/cli.mjs verify-inference inference.tptp.json --prompt @prompt.txt --output @output.txt --trusted-keys trusted-keys.json
```

### Offline Verification with TPTP `v1.0.2`

```bash
jq '{keys: .keys}' model.tptp.json > trusted-keys.json
tptp-verify model.tptp.json --trusted-keys trusted-keys.json
# PASS [SEALED] — VERIFY_REPORT sha384:... (ML-DSA-65)

# Verify an attested inference leaf AND the exact output text:
jq '{keys: .keys}' inference.tptp.json > trusted-keys.json
tptp-verify inference.tptp.json --trusted-keys trusted-keys.json --artifact output.txt
# PASS [SEALED] — VERIFY_REPORT sha384:... (ML-DSA-65)
```

> **Honest Boundary Note:** TPTP inference leaves are **attested execution receipts** — they prove non-tampering and chain-of-custody of model, runner, prompt hashes, sampling params, and output under FIPS 204 `ML-DSA-65`. Security stops at the host `root`/TEE boundary and does not guarantee bit-for-bit cross-GPU floating-point reproduction (ZKML).

---

## License & Security Hygiene
- **Apache-2.0**
- **Zero placeholder crypto:** genuine FIPS 204 `ML-DSA-65` + RFC 8785 JCS + `SHA-384` Merkle seals
- **Zero IP exposure:** no numerical public IP addresses or raw server ports in public UI, docs, or API payloads
