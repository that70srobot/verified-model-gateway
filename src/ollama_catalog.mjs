/**
 * Approved Ollama LLM catalog & read-only local manifest scanner.
 * - Deterministic (0 LLM calls) matching by exact tag or family prefix
 * - Reads real OCI/Ollama manifests from OLLAMA_MODELS or ~/.ollama/models/manifests
 * - Never executes weights and never leaks host filesystem paths over HTTP
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const APPROVED_OLLAMA_CATALOG = Object.freeze([
  {
    tag: 'gemma4:12b',
    vendor: 'Google',
    family: 'gemma',
    size: '7.7 GB',
    capabilities: ['chat', 'vision'],
    license: 'gemma-terms',
    status: 'approved',
    digest: null,
    reason: 'Approved baseline family for local chat and edge tasks.',
  },
  {
    tag: 'gemma4:26b',
    vendor: 'Google',
    family: 'gemma',
    size: '16.9 GB',
    capabilities: ['chat', 'code'],
    license: 'gemma-terms',
    status: 'approved',
    digest: 'sha256:dfd98d2734212d0c128e128e5d88edac764aaa4f4af2f4c196941f2354aab8da',
    reason: 'Approved and digest-pinned from verified local Ollama manifest.',
  },
  {
    tag: 'gemma4:31b',
    vendor: 'Google',
    family: 'gemma',
    size: '19.9 GB',
    capabilities: ['chat', 'code'],
    license: 'gemma-terms',
    status: 'approved',
    digest: 'sha256:280af6832eca23cb322c4dcc65edfea98a21b8f8ab07dc7553bd6f7e6e7a3313',
    reason: 'Approved and digest-pinned from verified local Ollama manifest.',
  },
  {
    tag: 'mistral-small3.2:latest',
    vendor: 'Mistral AI',
    family: 'mistral',
    size: '15.2 GB',
    capabilities: ['chat', 'code'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:41a5b0c36a28a3a0480ce2e4007d3a21e3298be70e2b9a103960581412997dca',
    reason: 'Approved and digest-pinned from verified local Ollama manifest.',
  },
  {
    tag: 'granite4:small-h',
    vendor: 'IBM',
    family: 'granite',
    size: '19.5 GB',
    capabilities: ['chat', 'code'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:23c6019f2e6fa56eb8872ecf8d9d1e4b2ebf3c087fb5275257ea07602d2a38b6',
    reason: 'Approved and digest-pinned from verified local Ollama manifest.',
  },
  {
    tag: 'granite4:latest',
    vendor: 'IBM',
    family: 'granite',
    size: '2.1 GB',
    capabilities: ['chat', 'code'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:5c7ac4aead1bcf4c8da9534ed72cc632d005aeed6547f1e8662ccdfae688364e',
    reason: 'Approved lightweight Apache-2.0 model; digest-pinned from local Ollama manifest.',
  },
  {
    tag: 'command-r:35b',
    vendor: 'Cohere',
    family: 'command-r',
    size: '18.7 GB',
    capabilities: ['chat', 'rag'],
    license: 'cc-by-nc',
    status: 'approved',
    digest: 'sha256:8e0609b8f0fe36530ac9966544e6cf780cfcda006fbe739eeab278aef89b3df7',
    reason: 'Approved and digest-pinned from verified local Ollama manifest.',
  },
  {
    tag: 'llama3.3:70b',
    vendor: 'Meta',
    family: 'llama',
    size: '42.5 GB',
    capabilities: ['chat', 'code'],
    license: 'llama-community',
    status: 'approved',
    digest: null,
    reason: 'Approved baseline family (pin local blob digest before production admission).',
  },
  {
    tag: 'nemotron-cascade-2:latest',
    vendor: 'NVIDIA',
    family: 'nemotron',
    size: '18 GB',
    capabilities: ['chat', 'reasoning'],
    license: 'nvidia-open-model',
    status: 'approved',
    digest: null,
    reason: 'Approved baseline family (pin local blob digest before production admission).',
  },
  {
    tag: 'embeddinggemma:latest',
    vendor: 'Google',
    family: 'embeddinggemma',
    size: '1.3 GB',
    capabilities: ['embedding'],
    license: 'gemma-terms',
    status: 'approved',
    digest: null,
    reason: 'Approved baseline embedding model.',
  },
  {
    tag: 'qwen2.5-coder:32b',
    vendor: 'Alibaba (Qwen)',
    family: 'qwen',
    size: '19.8 GB',
    capabilities: ['chat', 'code'],
    license: 'apache-2.0',
    status: 'blocked',
    digest: null,
    reason: 'Blocked under operator provenance policy (restricted vendor family).',
  },
  {
    tag: 'deepseek-r1:14b',
    vendor: 'DeepSeek',
    family: 'deepseek',
    size: '9.0 GB',
    capabilities: ['chat', 'reasoning'],
    license: 'mit',
    status: 'blocked',
    digest: null,
    reason: 'Blocked under operator provenance policy (restricted vendor family).',
  },
]);

export const AMAZON_AI_CATALOG = Object.freeze([
  {
    tag: 'amazon/chronos-2',
    vendor: 'Amazon (AWS)',
    family: 'amazon-ai',
    source: 'amazon-hf',
    format: 'safetensors',
    size: '478 MB',
    capabilities: ['forecasting', 'foundation'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:ddcda3c7508bf2528087723e98a20707cc04b7f370ae275a9fd88078ddba4f42',
    originUri: 'https://huggingface.co/amazon/chronos-2/resolve/main/model.safetensors',
    reason: 'Approved Amazon AI open-weight safetensors model; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'amazon/chronos-bolt-base',
    vendor: 'Amazon (AWS)',
    family: 'amazon-ai',
    source: 'amazon-hf',
    format: 'safetensors',
    size: '821 MB',
    capabilities: ['forecasting'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:31f875483a3215bc6880a0837ea608a13ce55f88ad90538c3cdd0b29aeb60b36',
    originUri: 'https://huggingface.co/amazon/chronos-bolt-base/resolve/main/model.safetensors',
    reason: 'Approved Amazon AI open-weight safetensors model; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'amazon.nova-pro-v1:0',
    vendor: 'Amazon (AWS)',
    family: 'amazon-ai',
    source: 'amazon-bedrock',
    format: 'bedrock-api',
    size: 'Managed API',
    capabilities: ['chat', 'code', 'vision'],
    license: 'aws-bedrock-baa',
    status: 'approved',
    digest: null,
    originUri: 'bedrock://us-east-1/amazon.nova-pro-v1:0',
    reason: 'Approved AWS Bedrock Nova Pro immutable snapshot (BAA / Zero-Data-Retention endpoint).',
  },
  {
    tag: 'amazon.nova-lite-v1:0',
    vendor: 'Amazon (AWS)',
    family: 'amazon-ai',
    source: 'amazon-bedrock',
    format: 'bedrock-api',
    size: 'Managed API',
    capabilities: ['chat', 'vision'],
    license: 'aws-bedrock-baa',
    status: 'approved',
    digest: null,
    originUri: 'bedrock://us-east-1/amazon.nova-lite-v1:0',
    reason: 'Approved AWS Bedrock Nova Lite immutable snapshot (BAA / Zero-Data-Retention endpoint).',
  },
  {
    tag: 'amazon.nova-micro-v1:0',
    vendor: 'Amazon (AWS)',
    family: 'amazon-ai',
    source: 'amazon-bedrock',
    format: 'bedrock-api',
    size: 'Managed API',
    capabilities: ['chat'],
    license: 'aws-bedrock-baa',
    status: 'approved',
    digest: null,
    originUri: 'bedrock://us-east-1/amazon.nova-micro-v1:0',
    reason: 'Approved AWS Bedrock Nova Micro immutable snapshot (BAA / Zero-Data-Retention endpoint).',
  },
  {
    tag: 'amazon.titan-embed-text-v2:0',
    vendor: 'Amazon (AWS)',
    family: 'amazon-ai',
    source: 'amazon-bedrock',
    format: 'bedrock-api',
    size: 'Managed API',
    capabilities: ['embedding'],
    license: 'aws-bedrock-baa',
    status: 'approved',
    digest: null,
    originUri: 'bedrock://us-east-1/amazon.titan-embed-text-v2:0',
    reason: 'Approved AWS Bedrock Titan Embeddings v2 immutable snapshot (BAA / Zero-Data-Retention endpoint).',
  },
]);

export const META_AI_CATALOG = Object.freeze([
  {
    tag: 'meta/llama-3.1-8b-instruct',
    vendor: 'Meta',
    family: 'llama',
    source: 'meta-hf',
    format: 'gguf',
    size: '4.9 GB',
    capabilities: ['chat', 'code'],
    license: 'llama-3.1-community',
    status: 'approved',
    digest: 'sha256:b3bdbf23b47d7e6bb791c99b206deb169cd5a96362a9e3399028df2faacdc506',
    originUri: 'https://huggingface.co/unsloth/Llama-3.1-8B-Instruct-GGUF/resolve/main/Llama-3.1-8B-Instruct-Q4_K_M.gguf',
    reason: 'Approved Meta Llama 3.1 8B Q4_K_M GGUF; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'meta/llama-3.2-3b-instruct',
    vendor: 'Meta',
    family: 'llama',
    source: 'meta-hf',
    format: 'gguf',
    size: '2.0 GB',
    capabilities: ['chat', 'edge'],
    license: 'llama-3.2-community',
    status: 'approved',
    digest: 'sha256:6c99cc00ae910f6a532a80022cb4bc1939094527a089c29294b841c0bd87f74d',
    originUri: 'https://huggingface.co/unsloth/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf',
    reason: 'Approved Meta Llama 3.2 3B Q4_K_M GGUF; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'llama3.3:70b',
    vendor: 'Meta',
    family: 'llama',
    source: 'meta-ollama',
    format: 'gguf',
    size: '42.5 GB',
    capabilities: ['chat', 'code'],
    license: 'llama-3.3-community',
    status: 'approved',
    digest: null,
    originUri: 'ollama://registry.ollama.ai/library/llama3.3:70b',
    reason: 'Approved Meta Llama 3.3 70B baseline family (pin local blob digest before production admission).',
  },
  {
    tag: 'meta/llama-4-scout-17b',
    vendor: 'Meta',
    family: 'llama',
    source: 'meta-hf',
    format: 'safetensors',
    size: '17B MoE',
    capabilities: ['chat', 'vision', 'code'],
    license: 'llama-4-community',
    status: 'approved',
    digest: null,
    originUri: 'https://huggingface.co/meta-llama/Llama-4-Scout-17B-16E-Instruct',
    reason: 'Approved Meta Llama 4 Scout MoE baseline family (pin safetensors shard digest before production admission).',
  },
]);

export const MICROSOFT_AI_CATALOG = Object.freeze([
  {
    tag: 'microsoft/phi-4-mini-instruct-gguf',
    vendor: 'Microsoft',
    family: 'microsoft-ai',
    source: 'microsoft-hf',
    format: 'gguf',
    size: '2.5 GB',
    capabilities: ['chat', 'code', 'reasoning'],
    license: 'mit',
    status: 'approved',
    digest: 'sha256:01999f17c39cc3074afae5e9c539bc82d45f2dd7faa3917c66cbef76fce8c0c2',
    originUri: 'https://huggingface.co/bartowski/microsoft_Phi-4-mini-instruct-GGUF/resolve/main/microsoft_Phi-4-mini-instruct-Q4_K_M.gguf',
    reason: 'Approved Microsoft Phi-4-mini Q4_K_M GGUF (MIT); real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'microsoft/Phi-4-mini-instruct',
    vendor: 'Microsoft',
    family: 'microsoft-ai',
    source: 'microsoft-hf',
    format: 'safetensors',
    size: '7.7 GB',
    capabilities: ['chat', 'code'],
    license: 'mit',
    status: 'approved',
    digest: 'sha256:bc703090b63eda16f639fa4de7ac54635c23105ab1da2f6ec4d3403151d38ee6',
    originUri: 'https://huggingface.co/microsoft/Phi-4-mini-instruct/resolve/main/model-00001-of-00002.safetensors',
    reason: 'Approved Microsoft Phi-4-mini safetensors (MIT); real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'microsoft/phi-4',
    vendor: 'Microsoft',
    family: 'microsoft-ai',
    source: 'microsoft-hf',
    format: 'safetensors',
    size: '14B',
    capabilities: ['chat', 'code', 'reasoning'],
    license: 'mit',
    status: 'approved',
    digest: 'sha256:cafbe72210c39b19270cbfce27996afc4383c8a487087bcb91a6290d5ceb8f18',
    originUri: 'https://huggingface.co/microsoft/phi-4/resolve/main/model-00001-of-00006.safetensors',
    reason: 'Approved Microsoft Phi-4 14B safetensors (MIT); real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'azure.phi-4-reasoning-v1',
    vendor: 'Microsoft',
    family: 'microsoft-ai',
    source: 'microsoft-azure',
    format: 'azure-api',
    size: 'Managed API',
    capabilities: ['chat', 'reasoning'],
    license: 'azure-ai-baa',
    status: 'approved',
    digest: null,
    originUri: 'azure://foundry/azure.phi-4-reasoning-v1',
    reason: 'Approved Azure AI Foundry Phi-4 Reasoning snapshot (BAA / Zero-Data-Retention endpoint).',
  },
]);

export const ANTHROPIC_AI_CATALOG = Object.freeze([
  {
    tag: 'anthropic.claude-sonnet-4-5-20250929',
    vendor: 'Anthropic',
    family: 'anthropic',
    source: 'anthropic-api',
    format: 'anthropic-api',
    size: 'Managed API',
    capabilities: ['chat', 'code', 'reasoning'],
    license: 'anthropic-baa-zdr',
    status: 'approved',
    digest: null,
    originUri: 'https://api.anthropic.com/v1/messages#claude-sonnet-4-5-20250929',
    reason: 'Approved Anthropic Claude Sonnet 4.5 immutable snapshot (BAA / Zero-Data-Retention API).',
  },
  {
    tag: 'anthropic.claude-opus-4-1-20250805',
    vendor: 'Anthropic',
    family: 'anthropic',
    source: 'anthropic-api',
    format: 'anthropic-api',
    size: 'Managed API',
    capabilities: ['chat', 'code', 'reasoning'],
    license: 'anthropic-baa-zdr',
    status: 'approved',
    digest: null,
    originUri: 'https://api.anthropic.com/v1/messages#claude-opus-4-1-20250805',
    reason: 'Approved Anthropic Claude Opus 4.1 immutable snapshot (BAA / Zero-Data-Retention API).',
  },
  {
    tag: 'anthropic.claude-haiku-4-5-20251001',
    vendor: 'Anthropic',
    family: 'anthropic',
    source: 'anthropic-api',
    format: 'anthropic-api',
    size: 'Managed API',
    capabilities: ['chat', 'fast'],
    license: 'anthropic-baa-zdr',
    status: 'approved',
    digest: null,
    originUri: 'https://api.anthropic.com/v1/messages#claude-haiku-4-5-20251001',
    reason: 'Approved Anthropic Claude Haiku 4.5 immutable snapshot (BAA / Zero-Data-Retention API).',
  },
]);

export const NVIDIA_AI_CATALOG = Object.freeze([
  {
    tag: 'nvidia/llama-3.1-nemotron-nano-8b-gguf',
    vendor: 'NVIDIA',
    family: 'nemotron',
    source: 'nvidia-hf',
    format: 'gguf',
    size: '4.9 GB',
    capabilities: ['chat', 'reasoning'],
    license: 'nvidia-open-model',
    status: 'approved',
    digest: 'sha256:e83b93bfca1782019f42866fba4b08d215dd9ffc6a90c08e87d98c4c75faaed1',
    originUri: 'https://huggingface.co/bartowski/nvidia_Llama-3.1-Nemotron-Nano-8B-v1-GGUF/resolve/main/nvidia_Llama-3.1-Nemotron-Nano-8B-v1-Q4_K_M.gguf',
    reason: 'Approved NVIDIA Nemotron Nano 8B Q4_K_M GGUF; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'nvidia/Llama-3.1-Nemotron-Nano-8B-v1',
    vendor: 'NVIDIA',
    family: 'nemotron',
    source: 'nvidia-hf',
    format: 'safetensors',
    size: '8B',
    capabilities: ['chat', 'reasoning'],
    license: 'nvidia-open-model',
    status: 'approved',
    digest: 'sha256:f768d819cd1433b87a47fe01c7643550a8798a5aa43a245863be7220b43d9f58',
    originUri: 'https://huggingface.co/nvidia/Llama-3.1-Nemotron-Nano-8B-v1/resolve/main/model-00001-of-00004.safetensors',
    reason: 'Approved NVIDIA Nemotron Nano 8B safetensors; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'nvidia/NVIDIA-Nemotron-Nano-9B-v2',
    vendor: 'NVIDIA',
    family: 'nemotron',
    source: 'nvidia-hf',
    format: 'safetensors',
    size: '9B',
    capabilities: ['chat', 'code', 'reasoning'],
    license: 'nvidia-open-model',
    status: 'approved',
    digest: 'sha256:fca4d01f61c81b279e8adfac2f947fe9518b9ed0b5a41a72199aa68b61666a23',
    originUri: 'https://huggingface.co/nvidia/NVIDIA-Nemotron-Nano-9B-v2/resolve/main/model-00001-of-00004.safetensors',
    reason: 'Approved NVIDIA Nemotron Nano 9B v2 safetensors; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'nemotron-cascade-2:latest',
    vendor: 'NVIDIA',
    family: 'nemotron',
    source: 'nvidia-ollama',
    format: 'gguf',
    size: '18 GB',
    capabilities: ['chat', 'reasoning'],
    license: 'nvidia-open-model',
    status: 'approved',
    digest: null,
    originUri: 'ollama://registry.ollama.ai/library/nemotron-cascade-2:latest',
    reason: 'Approved NVIDIA Nemotron Cascade 2 baseline family (pin local blob digest before production admission).',
  },
]);

export const HERMES_AI_CATALOG = Object.freeze([
  {
    tag: 'nousresearch/hermes-3-llama-3.1-8b-gguf',
    vendor: 'Nous Research',
    family: 'hermes',
    source: 'hermes-hf',
    format: 'gguf',
    size: '4.9 GB',
    capabilities: ['chat', 'code', 'function-calling'],
    license: 'llama-3.1-community',
    status: 'approved',
    digest: 'sha256:d4403ce5a6e930f4c2509456388c20d633a15ff08dd52ef3b142ff1810ec3553',
    originUri: 'https://huggingface.co/NousResearch/Hermes-3-Llama-3.1-8B-GGUF/resolve/main/Hermes-3-Llama-3.1-8B.Q4_K_M.gguf',
    reason: 'Approved Nous Research Hermes 3 Llama 3.1 8B Q4_K_M GGUF; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'NousResearch/Hermes-3-Llama-3.1-8B',
    vendor: 'Nous Research',
    family: 'hermes',
    source: 'hermes-hf',
    format: 'safetensors',
    size: '8B',
    capabilities: ['chat', 'code', 'function-calling'],
    license: 'llama-3.1-community',
    status: 'approved',
    digest: 'sha256:43eeed1bc0e0898d4525170720ab01a08f68c57df348f7af61adff9ffb6a96ff',
    originUri: 'https://huggingface.co/NousResearch/Hermes-3-Llama-3.1-8B/resolve/main/model-00001-of-00004.safetensors',
    reason: 'Approved Nous Research Hermes 3 Llama 3.1 8B safetensors; real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'NousResearch/Hermes-4-14B',
    vendor: 'Nous Research',
    family: 'hermes',
    source: 'hermes-hf',
    format: 'safetensors',
    size: '14B',
    capabilities: ['chat', 'reasoning', 'code'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:cf7a195adb918e2a33ed6affca15ec5ebf846b6be3594e45baf4874af753cc6e',
    originUri: 'https://huggingface.co/NousResearch/Hermes-4-14B/resolve/main/model-00001-of-00006.safetensors',
    reason: 'Approved Nous Research Hermes 4 14B safetensors (Apache-2.0); real Hugging Face LFS sha256 digest pinned.',
  },
  {
    tag: 'NousResearch/Hermes-4-70B',
    vendor: 'Nous Research',
    family: 'hermes',
    source: 'hermes-hf',
    format: 'safetensors',
    size: '70B',
    capabilities: ['chat', 'reasoning', 'code'],
    license: 'llama-3.1-community',
    status: 'approved',
    digest: 'sha256:8c48e4fc4f329e408d199cec16fe1c4b0668fec7cba1ebc8445a3f8dd584973b',
    originUri: 'https://huggingface.co/NousResearch/Hermes-4-70B/resolve/main/model-00001-of-00030.safetensors',
    reason: 'Approved Nous Research Hermes 4 70B safetensors; real Hugging Face LFS sha256 digest pinned.',
  },
]);

export const OPENAI_AI_CATALOG = Object.freeze([
  {
    tag: 'openai/gpt-oss-20b',
    vendor: 'OpenAI',
    family: 'openai',
    source: 'openai-hf',
    format: 'safetensors',
    size: '20B',
    capabilities: ['chat', 'reasoning', 'code'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:16d0f997dcfc4462089d536bffe51b4bcea2f872f5c430be09ef8ed392312427',
    originUri: 'https://huggingface.co/openai/gpt-oss-20b/resolve/main/model-00000-of-00002.safetensors',
    reason: 'Approved OpenAI gpt-oss-20b open-weight safetensors (Apache-2.0); real HF LFS sha256 digest pinned.',
  },
  {
    tag: 'openai/gpt-oss-120b',
    vendor: 'OpenAI',
    family: 'openai',
    source: 'openai-hf',
    format: 'safetensors',
    size: '120B',
    capabilities: ['chat', 'reasoning', 'code'],
    license: 'apache-2.0',
    status: 'approved',
    digest: 'sha256:695218884684c611fe08a74751ee443f971e9bd9bc062edba822da3fe45969b7',
    originUri: 'https://huggingface.co/openai/gpt-oss-120b/resolve/main/model-00000-of-00014.safetensors',
    reason: 'Approved OpenAI gpt-oss-120b open-weight safetensors (Apache-2.0); real HF LFS sha256 digest pinned.',
  },
  {
    tag: 'openai/whisper-large-v3',
    vendor: 'OpenAI',
    family: 'openai',
    source: 'openai-hf',
    format: 'safetensors',
    size: '1.5B ASR',
    capabilities: ['audio', 'transcription'],
    license: 'mit',
    status: 'approved',
    digest: 'sha256:08e0005225b3dbaf55dd13ac62926cc7e02c1025d66fa375e6fb305ff79cd4f9',
    originUri: 'https://huggingface.co/openai/whisper-large-v3/resolve/main/model.fp32-00001-of-00002.safetensors',
    reason: 'Approved OpenAI Whisper Large v3 safetensors (MIT); real HF LFS sha256 digest pinned.',
  },
  {
    tag: 'openai.gpt-4.1-2025-04-14',
    vendor: 'OpenAI',
    family: 'openai',
    source: 'openai-api',
    format: 'openai-api',
    size: 'Managed API',
    capabilities: ['chat', 'code', 'vision'],
    license: 'openai-baa-zdr',
    status: 'approved',
    digest: null,
    originUri: 'https://api.openai.com/v1/responses#gpt-4.1-2025-04-14',
    reason: 'Approved OpenAI GPT-4.1 immutable snapshot (BAA / Zero-Data-Retention API).',
  },
  {
    tag: 'openai.o3-2025-04-16',
    vendor: 'OpenAI',
    family: 'openai',
    source: 'openai-api',
    format: 'openai-api',
    size: 'Managed API',
    capabilities: ['chat', 'reasoning', 'code'],
    license: 'openai-baa-zdr',
    status: 'approved',
    digest: null,
    originUri: 'https://api.openai.com/v1/responses#o3-2025-04-16',
    reason: 'Approved OpenAI o3 immutable snapshot (BAA / Zero-Data-Retention API).',
  },
  {
    tag: 'openai.o4-mini-2025-04-16',
    vendor: 'OpenAI',
    family: 'openai',
    source: 'openai-api',
    format: 'openai-api',
    size: 'Managed API',
    capabilities: ['chat', 'reasoning', 'fast'],
    license: 'openai-baa-zdr',
    status: 'approved',
    digest: null,
    originUri: 'https://api.openai.com/v1/responses#o4-mini-2025-04-16',
    reason: 'Approved OpenAI o4-mini immutable snapshot (BAA / Zero-Data-Retention API).',
  },
]);

const FAMILY_RULES = [
  { prefix: ['gemma', 'google/gemma'], status: 'approved', vendor: 'Google', family: 'gemma', reason: 'Matches approved Google Gemma baseline family.' },
  { prefix: ['embeddinggemma'], status: 'approved', vendor: 'Google', family: 'embeddinggemma', reason: 'Matches approved EmbeddingGemma baseline family.' },
  { prefix: ['llama', 'meta-llama/', 'meta/llama'], status: 'approved', vendor: 'Meta', family: 'llama', reason: 'Matches approved Meta Llama baseline family.' },
  { prefix: ['mistral', 'mistralai/', 'mixtral'], status: 'approved', vendor: 'Mistral AI', family: 'mistral', reason: 'Matches approved Mistral AI baseline family.' },
  { prefix: ['granite', 'ibm/granite'], status: 'approved', vendor: 'IBM', family: 'granite', reason: 'Matches approved IBM Granite baseline family.' },
  { prefix: ['nemotron', 'nvidia/', 'nvidia_'], status: 'approved', vendor: 'NVIDIA', family: 'nemotron', reason: 'Matches approved NVIDIA Nemotron baseline family.' },
  { prefix: ['anthropic', 'claude'], status: 'approved', vendor: 'Anthropic', family: 'anthropic', reason: 'Matches approved Anthropic Claude BAA/ZDR baseline family.' },
  { prefix: ['hermes', 'nous-hermes', 'nousresearch/'], status: 'approved', vendor: 'Nous Research', family: 'hermes', reason: 'Matches approved Nous Research Hermes open-weight family.' },
  { prefix: ['openai', 'gpt-oss', 'gpt-4o', 'gpt-4', 'gpt-5', 'o3', 'o4-', 'whisper'], status: 'approved', vendor: 'OpenAI', family: 'openai', reason: 'Matches approved OpenAI open-weight / BAA-ZDR baseline family.' },
  { prefix: ['command-r', 'cohere/command'], status: 'approved', vendor: 'Cohere', family: 'command-r', reason: 'Matches approved Cohere Command-R baseline family.' },
  { prefix: ['amazon/', 'amazon.nova', 'amazon.titan', 'chronos', 'nova-', 'titan-'], status: 'approved', vendor: 'Amazon (AWS)', family: 'amazon-ai', reason: 'Matches approved Amazon AI / AWS Bedrock baseline family.' },
  { prefix: ['phi', 'microsoft/', 'azure.', 'orca'], status: 'approved', vendor: 'Microsoft', family: 'microsoft-ai', reason: 'Matches approved Microsoft Phi / Azure AI baseline family.' },
  { prefix: ['qwen', 'qwq', 'alibaba/'], status: 'blocked', vendor: 'Alibaba (Qwen)', family: 'qwen', reason: 'Blocked under operator provenance policy (restricted vendor family).' },
  { prefix: ['deepseek'], status: 'blocked', vendor: 'DeepSeek', family: 'deepseek', reason: 'Blocked under operator provenance policy (restricted vendor family).' },
];

function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '—';
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)} GB`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)} MB`;
  return `${Math.round(n / 1e3)} KB`;
}

function normalizeTag(raw) {
  return String(raw || '').trim().toLowerCase();
}

/**
 * Family prefix must end at a token boundary so "phi" matches "phi4" / "phi-4"
 * but never "phishing-detector"; prefixes ending in a separator match as-is.
 */
function familyPrefixMatch(str, prefix) {
  if (!str.startsWith(prefix)) return false;
  if (str.length === prefix.length) return true;
  if (/[\/\-._:]$/.test(prefix)) return true;
  return !/[a-z]/.test(str[prefix.length]);
}

function alternativesFor(catalog) {
  return catalog
    .filter((e) => e.status === 'approved')
    .slice(0, 4)
    .map((e) => ({ tag: e.tag, vendor: e.vendor, size: e.size, digest: e.digest }));
}

export function evaluateOllamaTag(rawTag, { catalog = APPROVED_OLLAMA_CATALOG, localManifests = [] } = {}) {
  const tag = String(rawTag || '').trim();
  const norm = normalizeTag(tag);
  if (!norm) {
    return { ok: false, status: 'unverified', tag: '', digest: null, reason: 'Empty Ollama model tag.', alternatives: alternativesFor(catalog) };
  }

  const localMatch = localManifests.find((m) => normalizeTag(m.tag) === norm);
  const exact = catalog.find((e) => normalizeTag(e.tag) === norm)
    || AMAZON_AI_CATALOG.find((e) => normalizeTag(e.tag) === norm)
    || META_AI_CATALOG.find((e) => normalizeTag(e.tag) === norm)
    || MICROSOFT_AI_CATALOG.find((e) => normalizeTag(e.tag) === norm)
    || ANTHROPIC_AI_CATALOG.find((e) => normalizeTag(e.tag) === norm)
    || NVIDIA_AI_CATALOG.find((e) => normalizeTag(e.tag) === norm)
    || HERMES_AI_CATALOG.find((e) => normalizeTag(e.tag) === norm)
    || OPENAI_AI_CATALOG.find((e) => normalizeTag(e.tag) === norm);
  if (exact) {
    const digest = localMatch?.digest || exact.digest || null;
    const isLatestUnpinned = norm.endsWith(':latest') && !digest;
    return {
      ok: exact.status === 'approved',
      status: exact.status,
      tag: exact.tag,
      vendor: exact.vendor,
      family: exact.family,
      size: localMatch?.size || exact.size,
      license: exact.license,
      capabilities: exact.capabilities,
      digest,
      format: exact.format || 'gguf',
      originUri: exact.originUri || null,
      source: localMatch ? 'host-live' : (exact.source || 'signed-catalog'),
      digestPinned: Boolean(digest),
      warning: isLatestUnpinned ? 'Tag uses mutable :latest without a pinned digest.' : null,
      reason: exact.reason,
      alternatives: exact.status === 'approved' ? [] : alternativesFor(catalog),
    };
  }

  const baseName = norm.split(':')[0];
  const rule = FAMILY_RULES.find((r) => r.prefix.some((p) => familyPrefixMatch(baseName, p) || familyPrefixMatch(norm, p)));
  if (rule) {
    const digest = localMatch?.digest || null;
    return {
      ok: rule.status === 'approved',
      status: rule.status,
      tag,
      vendor: rule.vendor,
      family: rule.family,
      size: localMatch?.size || '—',
      capabilities: ['chat'],
      digest,
      source: localMatch ? 'host-live' : 'family-policy',
      digestPinned: Boolean(digest),
      reason: rule.reason,
      alternatives: rule.status === 'approved' ? [] : alternativesFor(catalog),
    };
  }

  return {
    ok: false,
    status: 'unverified',
    tag,
    vendor: 'Unknown / Custom',
    family: baseName || 'unknown',
    size: localMatch?.size || '—',
    capabilities: [],
    digest: localMatch?.digest || null,
    source: localMatch ? 'host-live' : 'unknown',
    digestPinned: Boolean(localMatch?.digest),
    reason: 'Unknown Ollama model — not in approved registry. Quarantine for zero-exec inspection and ML-DSA-65 co-signing before production use.',
    alternatives: alternativesFor(catalog),
  };
}

function walkFiles(dir, out = [], depth = 0) {
  if (depth > 6) return out;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkFiles(full, out, depth + 1);
    else if (ent.isFile()) out.push(full);
  }
  return out;
}

/**
 * Read-only scan of local Ollama OCI manifests (no weights read or executed).
 */
export function scanLocalOllamaManifests(modelsRoot = null) {
  const root = modelsRoot || process.env.OLLAMA_MODELS || path.join(os.homedir(), '.ollama', 'models');
  const manifestsDir = path.join(root, 'manifests');
  if (!fs.existsSync(manifestsDir)) {
    return { available: false, root, models: [] };
  }

  const files = walkFiles(manifestsDir).slice(0, 200);
  const models = [];
  for (const f of files) {
    const rel = path.relative(manifestsDir, f).split(path.sep);
    if (rel.length < 3) continue;
    // Standard layout: registry.ollama.ai/library/<model>/<tag>
    const tagPart = rel[rel.length - 1];
    const namePart = rel[rel.length - 2];
    const nsPart = rel.length >= 4 && rel[rel.length - 3] !== 'library' ? `${rel[rel.length - 3]}/` : '';
    const tag = `${nsPart}${namePart}:${tagPart}`;
    try {
      const parsed = JSON.parse(fs.readFileSync(f, 'utf8'));
      const layers = Array.isArray(parsed.layers) ? parsed.layers : [];
      const modelLayer = layers.find((l) => String(l?.mediaType || '').includes('image.model'));
      const digest = typeof modelLayer?.digest === 'string' && /^sha256:[a-f0-9]{64}$/i.test(modelLayer.digest)
        ? modelLayer.digest.toLowerCase()
        : null;
      models.push({
        tag,
        digest,
        sizeBytes: Number(modelLayer?.size) || 0,
        size: formatBytes(modelLayer?.size),
      });
    } catch {
      // Skip malformed manifest files safely
    }
  }
  return { available: true, root, models };
}

export function getOllamaCatalogView({ modelsRoot = null, includeRoot = false } = {}) {
  const scan = scanLocalOllamaManifests(modelsRoot);
  const byTag = new Map();

  for (const entry of APPROVED_OLLAMA_CATALOG) {
    const localMatch = scan.models.find((m) => normalizeTag(m.tag) === normalizeTag(entry.tag));
    byTag.set(normalizeTag(entry.tag), {
      tag: entry.tag,
      vendor: entry.vendor,
      family: entry.family,
      size: localMatch?.size || entry.size,
      capabilities: entry.capabilities,
      license: entry.license,
      status: entry.status,
      digest: localMatch?.digest || entry.digest || null,
      digestPinned: Boolean(localMatch?.digest || entry.digest),
      source: localMatch ? 'host-live' : 'signed-catalog',
      reason: entry.reason,
    });
  }

  for (const local of scan.models) {
    const k = normalizeTag(local.tag);
    if (byTag.has(k)) continue;
    const ev = evaluateOllamaTag(local.tag, { catalog: APPROVED_OLLAMA_CATALOG, localManifests: scan.models });
    byTag.set(k, {
      tag: local.tag,
      vendor: ev.vendor,
      family: ev.family,
      size: local.size,
      capabilities: ev.capabilities,
      license: 'local-manifest',
      status: ev.status,
      digest: local.digest,
      digestPinned: Boolean(local.digest),
      source: 'host-live',
      reason: ev.reason,
    });
  }

  const order = { approved: 0, unverified: 1, blocked: 2 };
  const models = [...byTag.values()].sort((a, b) => {
    const oa = order[a.status] ?? 9;
    const ob = order[b.status] ?? 9;
    if (oa !== ob) return oa - ob;
    return a.tag.localeCompare(b.tag);
  });

  const view = {
    ok: true,
    mode: scan.available ? 'host-live' : 'signed-catalog',
    hostAvailable: scan.available,
    hostDetectedCount: scan.models.length,
    totalCount: models.length,
    approvedCount: models.filter((m) => m.status === 'approved').length,
    unverifiedCount: models.filter((m) => m.status === 'unverified').length,
    blockedCount: models.filter((m) => m.status === 'blocked').length,
    pinnedCount: models.filter((m) => m.digestPinned).length,
    models,
  };
  if (includeRoot) view.root = scan.root;
  return view;
}
