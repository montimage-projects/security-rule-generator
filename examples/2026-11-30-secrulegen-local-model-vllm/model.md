# Model served on the DGX Spark

The `openai:montimage-dgx-spark` model of the run is a vLLM server on an NVIDIA DGX Spark (GB10, aarch64), behind a small router on port 8001 that forwards to vLLM on `127.0.0.1:8801`. The secrulegen container reaches it at `http://host.docker.internal:8001/v1` (`--add-host=host.docker.internal:host-gateway`, set by `scripts/live_run.sh`). vLLM serves no Ollama digest; this file records the vLLM equivalent.

| | |
|---|---|
| Served name | `montimage-dgx-spark` (`GET /v1/models`: `root` = `unsloth/Qwen3.6-35B-A3B-NVFP4`, `max_model_len` 262144) |
| Weights | Hugging Face `unsloth/Qwen3.6-35B-A3B-NVFP4`, snapshot `739af1e7aac320af1682ed1e0cce369af4c5265d` (`refs/main` in the server's HF cache) |
| Architecture | Qwen3.6 35B-A3B mixture of experts (about 3B active parameters per token), NVFP4 weights |
| Server image | `ghcr.io/miaai-lab/mia-vllm-gb10-linear-b12x@sha256:19627342e1da2607f4db50745dca30e57d7dd0ebff06062f03fd69b43a252931` |
| Context window given to secrulegen | `--context-window 131072` (`SECRULEGEN_CONTEXT_WINDOW`; the `num_ctx` equivalent: deepagents sizes summarisation and tool-result eviction from it). Half of `max_model_len`, so a prompt plus a long answer cannot overflow the server's window |
| Thinking | on (`--reasoning-parser qwen3`, `--default-chat-template-kwargs {"enable_thinking":true,"preserve_thinking":true}`) |
| Tool calls | `--tool-call-parser qwen3_coder --enable-auto-tool-choice` |
| Sampling (server defaults; secrulegen sends none) | `temperature 0.6, top_p 0.95, top_k 20, min_p 0.0` (`--override-generation-config`) |
| Other serve flags | `--kv-cache-dtype fp8 --kv-cache-memory-bytes 34359738368 --max-num-seqs 12 --max-num-batched-tokens 32768 --enable-chunked-prefill --enable-prefix-caching --async-scheduling`, MTP speculative decoding (`{"method":"mtp","num_speculative_tokens":2}`), `--attention-backend flashinfer --linear-backend flashinfer_b12x` |
| Router | a small aiohttp proxy on port 8001. Its upstream timeout is `ClientTimeout(total=None, sock_connect=15, sock_read=1800)` (read from its source on 2026-11-30): a vLLM call that sends no byte for 1,800 s is cut and answered with a 502. A non-streaming call sends nothing until it is complete |
| Shared | yes: the server takes other clients too (`--max-num-seqs 12`). During the run's 30-minute model call its log shows one running request |

Full serve command, from `docker inspect vllm-qwen`:

```text
vllm serve unsloth/Qwen3.6-35B-A3B-NVFP4 --served-model-name montimage-dgx-spark unsloth/Qwen3.6-35B-A3B-NVFP4 \
  --host 127.0.0.1 --port 8801 --tensor-parallel-size 1 --trust-remote-code --moe-backend auto \
  --gpu-memory-utilization 0.62 --kv-cache-memory-bytes 34359738368 --linear-backend flashinfer_b12x \
  --attention-backend flashinfer --max-model-len 262144 --max-num-seqs 12 --max-num-batched-tokens 32768 \
  --enable-chunked-prefill --enable-prefix-caching --async-scheduling --kv-cache-dtype fp8 \
  --speculative-config '{"method":"mtp","num_speculative_tokens":2,"moe_backend":"triton"}' \
  --reasoning-parser qwen3 --default-chat-template-kwargs '{"enable_thinking":true,"preserve_thinking":true}' \
  --tool-call-parser qwen3_coder --enable-auto-tool-choice --limit-mm-per-prompt '{"image":0}' \
  --override-generation-config '{"temperature":0.6,"top_p":0.95,"top_k":20,"min_p":0.0}'
```
