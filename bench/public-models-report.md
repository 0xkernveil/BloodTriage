# Public model preflight results

Measured scanner from commit `4bbc676`, executable SHA-256 `bf92a5fb623b31e409e383969f65c2cf3255fa5bdea24b079d0e24d252af2dcc`.

Blood Triage 0.3.0 inspected 25 public model selections on 2026-12-23 UTC. The sample includes 21 Hugging Face models and 4 Ollama tags. The selection is curated. It cannot establish prevalence.

**77.68 GiB** of nominal weight files represented, **13.50 MiB** of HTTP response bodies received (**13.92 MiB** including response headers). Median elapsed time per invocation was **2.52 s**.

24 selections had no warnings or errors in scope, 1 had review signals and 0 were invalid or incomplete. A review signal is a reason to check a loader or artifact. Neither a warning nor its absence establishes model behavior.

| Model | Format | Nominal GiB | Body KiB | Time (s) | Checked / selected | Result | Signals |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| [Qwen/Qwen2.5-0.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct/blob/7ae557604adf67be50417f59c2c2f167def9a775/model.safetensors) | Safetensors | 0.920 | 77.2 | 2.13 | 5 / 5 | ok | — |
| [Qwen/Qwen2.5-Coder-1.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct/blob/2e1fd397ee46e1388853d2af2c993145b0f1098a/model.safetensors) | Safetensors | 2.875 | 77.6 | 2.07 | 5 / 5 | ok | — |
| [Qwen/Qwen3-0.6B](https://huggingface.co/Qwen/Qwen3-0.6B/blob/c1899de289a04d12100db370d81485cdf75e47ca/model.safetensors) | Safetensors | 1.400 | 88.5 | 2.02 | 5 / 5 | ok | — |
| [deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B](https://huggingface.co/deepseek-ai/DeepSeek-R1-Distill-Qwen-1.5B/blob/ad9f0ae0864d7fbcd1cd905e3c6c5b069cc8b562/model.safetensors) | Safetensors | 3.310 | 83.9 | 2.07 | 5 / 5 | ok | — |
| [TinyLlama/TinyLlama-1.1B-Chat-v1.0](https://huggingface.co/TinyLlama/TinyLlama-1.1B-Chat-v1.0/blob/fe8a4ea1ffedaf415f4da2f062534de366a451e6/model.safetensors) | Safetensors | 2.049 | 70.1 | 2.73 | 6 / 6 | ok | — |
| [HuggingFaceTB/SmolLM2-135M-Instruct](https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/blob/12fd25f77366fa6b3b4b768ec3050bf629380bac/model.safetensors) | Safetensors | 0.251 | 77.0 | 2.42 | 6 / 6 | ok | — |
| [HuggingFaceTB/SmolLM2-1.7B-Instruct](https://huggingface.co/HuggingFaceTB/SmolLM2-1.7B-Instruct/blob/31b70e2e869a7173562077fd711b654946d38674/model.safetensors) | Safetensors | 3.188 | 85.1 | 2.53 | 6 / 6 | ok | — |
| [openai-community/gpt2](https://huggingface.co/openai-community/gpt2/blob/607a30d783dfa663caf39e06633721c8d4cfcd7e/model.safetensors) | Safetensors | 0.510 | 75.0 | 3.21 | 9 / 9 | ok | — |
| [distilbert/distilbert-base-uncased](https://huggingface.co/distilbert/distilbert-base-uncased/blob/12040accade4e8a0f71eabdb258fecc2e7e948be/model.safetensors) | Safetensors | 0.250 | 73.4 | 1.81 | 4 / 4 | ok | — |
| [google-bert/bert-base-uncased](https://huggingface.co/google-bert/bert-base-uncased/blob/86b5e0934494bd15c9632b12f734a8a67f723594/model.safetensors) | Safetensors | 0.410 | 75.6 | 1.84 | 4 / 4 | ok | — |
| [FacebookAI/roberta-base](https://huggingface.co/FacebookAI/roberta-base/blob/e2da8e2f811d1448a5b465c236feacd80ffbac7b/model.safetensors) | Safetensors | 0.465 | 73.9 | 1.88 | 4 / 4 | ok | — |
| [sentence-transformers/all-MiniLM-L6-v2](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/blob/1110a243fdf4706b3f48f1d95db1a4f5529b4d41/model.safetensors) | Safetensors | 0.085 | 89.6 | 2.58 | 7 / 7 | ok | — |
| [intfloat/e5-small-v2](https://huggingface.co/intfloat/e5-small-v2/blob/ffb93f3bd4047442299a41ebb6fa998a38507c52/model.safetensors) | Safetensors | 0.124 | 132.3 | 2.47 | 6 / 6 | ok | — |
| [BAAI/bge-small-en-v1.5](https://huggingface.co/BAAI/bge-small-en-v1.5/blob/5c38ec7c405ec4b44b94cc5a9bb96e735b38267a/model.safetensors) | Safetensors | 0.124 | 158.5 | 2.47 | 6 / 6 | ok | — |
| [google/flan-t5-small](https://huggingface.co/google/flan-t5-small/blob/0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab/model.safetensors) | Safetensors | 0.287 | 81.2 | 2.60 | 6 / 6 | ok | — |
| [bigscience/bloom-560m](https://huggingface.co/bigscience/bloom-560m/blob/ac2ae5fab2ce3f9f40dc79b5ca9f637430d24971/model.safetensors) | Safetensors | 1.042 | 86.8 | 3.80 | 9 / 9 | ok | — |
| [microsoft/Phi-3-mini-4k-instruct](https://huggingface.co/microsoft/Phi-3-mini-4k-instruct/tree/f39ac1d28e925b323eae81227eaba4464caced4e) | Safetensors | 7.117 | 259.9 | 4.18 | 11 / 11 | review | `model.custom_code`, `model.python_trust` |
| [microsoft/phi-2](https://huggingface.co/microsoft/phi-2/tree/810d367871c1d460086d9f82db8696f2e0a0fcd0) | Safetensors | 5.178 | 179.4 | 4.16 | 8 / 8 | ok | — |
| [deepseek-ai/DeepSeek-R1-Distill-Llama-8B](https://huggingface.co/deepseek-ai/DeepSeek-R1-Distill-Llama-8B/tree/6a6f4aa4197940add57724a7707d069478df56b1) | Safetensors | 14.958 | 171.8 | 3.53 | 7 / 7 | ok | — |
| [mistralai/Mistral-7B-Instruct-v0.3](https://huggingface.co/mistralai/Mistral-7B-Instruct-v0.3/tree/c170c708c41dac9275d15a8fff4eca08d52bab71) | Safetensors | 27.001 | 426.5 | 5.14 | 10 / 10 | ok | — |
| [unsloth/gemma-2-2b-it](https://huggingface.co/unsloth/gemma-2-2b-it/tree/457f2e15bf550c227ce6ad86e2ec108d3e42c106) | Safetensors | 4.870 | 115.4 | 2.52 | 6 / 6 | ok | — |
| [all-minilm:latest](https://ollama.com/library/all-minilm:latest) | GGUF | 0.043 | 1024.7 | 2.24 | 2 / 2 | ok | — |
| [nomic-embed-text:latest](https://ollama.com/library/nomic-embed-text:latest) | GGUF | 0.255 | 1024.7 | 2.05 | 2 / 2 | ok | — |
| [tinyllama:1.1b](https://ollama.com/library/tinyllama:1.1b) | GGUF | 0.594 | 3072.0 | 4.02 | 4 / 4 | ok | — |
| [qwen2.5:0.5b](https://ollama.com/library/qwen2.5:0.5b) | GGUF | 0.370 | 6146.4 | 3.16 | 3 / 3 | ok | — |

## Review evidence

- microsoft/Phi-3-mini-4k-instruct · `config.json` · warning · `model.custom_code`
- microsoft/Phi-3-mini-4k-instruct · `sample_finetune.py` · warning · `model.python_trust`

## What the numbers cover

- 146 files checked, 0 failed, 0 skipped by limits, 207 outside the selected formats, variants or paths. The first 16 rows request one Safetensors file and its selected companions. The next rows use repository listings or Ollama manifests.
- 115 complete file hashes and 31 partial reads. A row marked `ok` can contain partial reads.
- Nominal sizes sum 83,403,273,453 bytes from encountered weight files with received data. They exclude unselected alternatives. Repeated content across models is counted per selection.
- Curl recorded 14,158,379 body bytes and 437,277 response-header bytes over 176 invocations, including 36 Range requests. The parser accepted 14,158,379 bytes. These counters exclude outgoing requests, TLS and network overhead.
- Sequential wall-clock scan time totaled 69.64 seconds, excluding 0.6 s pauses. Proxy routing, network conditions, cache state and provider changes affect latency.
- The CLI used the default error threshold. `model.custom_code` means a custom mapping is declared. A Python example containing `trust_remote_code=True` is a separate signal. No model code was imported or run.
- Header inspection cannot verify unseen tensor bytes, training history or behavior. Read the [JSON evidence](public-models-report.json) for commits, observed manifest digests, individual sizes, hashes, scopes and findings.

## Reproduce

Build with `make bootstrap && make`. From the repository root, run the following commands.

```sh
python3 scripts/scan_public_pack.py --check
python3 scripts/scan_public_pack.py --run --replay --output-dir build/replay
```

The first command verifies the saved report offline. The table opens review pages. Replay uses recorded Hub commits. Ollama tags can move, so compare the new manifest digests. Omit `--replay` for current revisions. One model runs at a time without credentials or retries. The script limits responses to a shared 20 MiB accounting budget and stops on unmeasured transfers. It stores no model payloads.
