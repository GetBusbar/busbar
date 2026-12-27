<p align="center">
  <img src="assets/busbar-logo.png" alt="Busbar" width="96" height="96">
</p>

<h1 align="center">Busbar</h1>

<p align="center"><strong>The self-hosted execution boundary for AI systems, in one Rust binary.</strong><br>
Point any SDK at one URL, reach any model, MCP tool, or A2A agent, keep provider credentials at the boundary, and keep serving when an upstream does not.</p>

<p align="center">
  <a href="https://github.com/GetBusbar/busbar/releases"><img src="https://img.shields.io/github/v/release/GetBusbar/busbar?style=flat-square&logo=github&label=release&color=0A66C2" alt="Release"></a>
  <a href="https://hub.docker.com/r/getbusbar/busbar"><img src="https://img.shields.io/docker/pulls/getbusbar/busbar?style=flat-square&logo=docker&logoColor=white&label=docker%20pulls&color=2496ED" alt="Docker Pulls"></a>
  <a href="https://hub.docker.com/r/getbusbar/busbar"><img src="https://img.shields.io/docker/image-size/getbusbar/busbar?sort=semver&style=flat-square&logo=docker&logoColor=white&label=image&color=0EA5E9" alt="Image Size"></a>
  <a href="https://www.bestpractices.dev/projects/14739"><img src="https://www.bestpractices.dev/projects/14739/badge" alt="OpenSSF Best Practices"></a>
  <a href="https://getbusbar.com/security/"><img src="https://img.shields.io/badge/provenance-Cosign%20%2B%20SLSA-6366F1?style=flat-square&logo=sigstore&logoColor=white" alt="Cosign + SLSA Provenance"></a>
</p>
<p align="center">
  <a href="https://github.com/GetBusbar/busbar"><img src="https://img.shields.io/badge/Rust-single%20binary-DEA584?style=flat-square&logo=rust&logoColor=white" alt="Rust single binary"></a>
  <a href="https://github.com/GetBusbar/busbar-plane-llm"><img src="https://img.shields.io/badge/protocols-36%20LLM%20%C2%B7%20MCP%20%C2%B7%20A2A%20%C2%B7%20Decisions%20%C2%B7%20Streams-10B981?style=flat-square" alt="Protocols: 36 LLM, MCP, A2A, Decisions, Streams"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache 2.0"></a>
  <a href="https://getbusbar.com/docs/"><img src="https://img.shields.io/badge/docs-getbusbar.com-0A66C2?style=flat-square&logo=bookstack&logoColor=white" alt="Docs"></a>
  <a href="https://discord.com/invite/nnK5evXERp"><img src="https://img.shields.io/badge/Discord-community-5865F2?style=flat-square&logo=discord&logoColor=white" alt="Discord"></a>
</p>

```text
Applications and agents → Busbar → Models (36 pairs), MCP tools, A2A agents, Decisions, and Realtime streams
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/matrix-dark.svg">
  <img src="assets/readme/matrix-light.svg" alt="Six by six matrix of ingress protocol against upstream protocol. All 36 pairs served. The same-protocol diagonal is forwarded byte for byte.">
</picture>

Six model wire protocols, first class on both sides: OpenAI, OpenAI Responses, Anthropic, Gemini, Cohere, and Bedrock Converse, plus Realtime voice and media over WebRTC, WebSocket, and Twilio Media Streams. Full matrix: [protocols](https://github.com/GetBusbar/busbar-plane-llm/blob/dev/docs/protocols.md).

Same-protocol routes are byte-for-byte identical to calling the provider directly, because Busbar forwards your original bytes rather than re-serializing them. Cross-protocol, every modelled field arrives in the target's native shape.

### Five execution planes, one boundary

In **Busbar 1.6.0**, the same single-binary enforcement boundary ships **five compiled-in execution planes** alongside **modular signed plugins** (all admitted through one Ed25519-signed memory ABI):

- **Models (`llm` / `pools:`):** Six native model wire protocols on both ingress and upstream (OpenAI Chat, OpenAI Responses, Anthropic, Gemini, Cohere v2, Bedrock Converse), covering all 36 protocol pairs. Same-protocol traffic streams byte for byte; cross-protocol requests translate through a superset IR so native features survive wherever the target supports them. Weighted pools, fault-attributed circuit breaking, pre-first-byte in-flight failover, virtual keys, and hierarchical group spend budgets run on one hot path ([protocols](https://github.com/GetBusbar/busbar-plane-llm/blob/dev/docs/protocols.md)).
- **MCP tools (`mcp` / `tools:`):** Governs Model Context Protocol tool servers at the network boundary with caller grants, OAuth 2.1 and OIDC caller connections, and pinned tool schemas. Schema-drift quarantine blocks silent tool-definition changes until reviewed, per-tool approval gates and budgets bound execution before a tool runs, and verified failover pools reroute across identical deployments only when their approved schema digests match ([MCP guide](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md)).
- **A2A agents (`a2a` / `agents:`):** Fronts external Agent2Agent servers over JSON-RPC, HTTP+JSON (A2A 0.3 and 1.0), and gRPC (A2A 1.0) with agent-card verification and SPKI pinning. Busbar keeps caller push-notification webhooks and credentials off remote agents by proxying callbacks through its own SSRF-guarded push queue, tracks task ownership per caller scope, and pins accepted tasks to the member that accepted them ([A2A guide](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md)).
- **Decisions (`decisions` / `decisions:`):** Routes and meters structured decision and classification traffic (`jev`, `nanojev`, `openai-decisions`, opt-in `gemini-decisions`, and versioned `/busbar/decisions/v1/classify`) through the same provider catalog, auth bindings, rate cards, and policy hooks as model traffic. Supports JSON and multipart image payloads while billing exact micro-unit decision counts and token usage ([Decisions guide](https://github.com/GetBusbar/busbar-plane-decisions/blob/main/docs/decisions.md)).
- **Realtime and voice streams (`streaming` / `streams:`):** Runs live, bidirectional voice and realtime sessions across OpenAI Realtime (WebSocket, browser WebRTC SDP calls, ephemeral tickets, and sideband sockets), Gemini Live, and Twilio Media Streams telephony (8 kHz u-law). Bridges callers and backends across dialects with automatic sample-rate transcoding, enforces locked server-side session instructions and duration ceilings (up to 3,600 seconds), and meters every turn and audio second at the boundary ([Voice guide](https://github.com/GetBusbar/busbar-plane-streaming/blob/main/docs/voice.md)).
- **Modular signed plugins:** Seven plugin kinds (`store`, `secret`, `auth`, `hook`, `export`, `plane`, `transport`) share one Ed25519-signed `.tar.gz` artifact format, one memory ABI (`busbar_plugin`), and one fail-closed loader. Extend the binary with durable stores, secret managers, OIDC / FAPI 2.0 / DPoP auth, policy hooks, telemetry exporters, or gRPC and WebSocket transports without recompiling ([plugins](docs/plugins.md)).

Self-hosted, always. No hosted service, no signup, nothing phones home. Provider credentials stay in your config, inside your infrastructure, at the enforcement boundary.

---

## The numbers

<!-- onthebench:numbers:start -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/perf-dark.svg">
  <img src="assets/readme/perf-light.svg" alt="81 microseconds added latency p50, 71.1 microseconds of gateway CPU per request, 61,336 requests per second sustained with zero failures.">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/memory-dark.svg">
  <img src="assets/readme/memory-light.svg" alt="Resident set size flat at 7.4 MiB idle, 21.5 MiB steady state under sustained load, returning to 16.1 MiB when the load stops.">
</picture>

*Published baseline: Busbar 1.5.5, AWS m7g.4xlarge (Graviton3), 4-core pin, measured 2026-12-26 (same-protocol OpenAI cell; across all 36 cells idle stayed between 7.41 and 7.45 MiB). Updated Busbar 1.6.0 benchmark numbers will replace this baseline once the 1.6.0 release run publishes. Live benchmark series and methodology: [getbusbar.com/performance](https://getbusbar.com/performance/).*
<!-- onthebench:numbers:end -->

---

<!-- onthebench:field:start -->
## Why not LiteLLM, Kong or Bifrost

Most gateways ask you to pick between protocol breadth, raw overhead, and operational simplicity. Python gateways add hundreds of megabytes of dependencies and millisecond latency; general API gateways bolt LLM plugins onto proxies that were never designed for streaming model protocols or tool-contract governance; narrower proxies cover only a handful of wire pairs. Busbar puts all 36 native model protocol pairs, five governed execution planes, and fault-attributed failover inside one Rust binary with sub-100 µs p99 overhead.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/field-dark.svg">
  <img src="assets/readme/field-light.svg" alt="Wire protocol pairs served, idle resident memory and container image size, comparing Busbar with LiteLLM, Kong and Bifrost.">
</picture>

| | Busbar *(1.5.5 baseline)* | LiteLLM&nbsp;Py 1.115.1 | LiteLLM&nbsp;Rust 1.115.1 | Kong 3.9.5 | Bifrost 2.9.2 |
|---|---|---|---|---|---|
| Wire protocol pairs served, of 36 | **36** | 26 | 1 | 7 | 34 |
| Added latency p99, µs | **91** | 18,220 | 1,493 | 408 | 958 |
| CPU per request at c=8, µs | **71** | 17,083 | 1,550 | 225 | 902 |
| Requests/sec, zero failures | **61,336** | 63 | 2,568 | 22,208 | 4,540 |
| Time to first token p50, µs | **158** | 18,310 | 1,717 | 105,866 | 781 |
| Idle resident memory | **7.4 MiB** | 841 MiB | 95.4 MiB | 405 MiB | 167 MiB |

| | Container image | Install |
|---|---|---|
| Busbar | **5.74 MiB**, 3 layers *(1.5.x scratch image; 1.6.0 uses a glibc base for runtime plugin loading)* | one **12.39 MiB** binary *(1.5.x baseline)* |
| LiteLLM | 360.77 MiB, 21 layers | **558 MiB** across 107 packages |

Measured 2026-12-26 on an m7g.4xlarge pinned to 4 cores, published at [onthebench.ai](https://onthebench.ai) (1.6.0 release measurements will refresh the Busbar column upon publication). Image sizes are compressed registry layers for `getbusbar/busbar:latest` and `ghcr.io/berriai/litellm:main-latest`, linux/amd64.

Four things we will say against ourselves:

- **LiteLLM's provider catalogue is far larger than ours**, and if you want an in-process Python router library or out-of-the-box presets for niche providers, that is a real reason to pick it. The protocol row above counts ingress-to-upstream *wire protocol* pairs, not provider presets (any OpenAI-compatible provider is still a YAML entry in your own `providers.yaml`).
- **LiteLLM Rust has a small footprint** (`95.4 MiB` idle) and is moving quickly, though its streaming and cross-protocol surface is still narrow (`1/36` pairs).
- **Kong is a general API gateway** with a mature non-AI plugin ecosystem and an LLM plugin bolted on. That is why its streaming row reads 106 ms while Busbar reads 158 µs, and why Kong makes more sense when you specifically want one traditional REST ingress proxy.
- **Bifrost covers 34/36 protocol pairs in Go**, with a larger memory footprint (`167 MiB` idle) and ~11x higher p99 added latency (`958 µs` vs `91 µs`) on this workload.
<!-- onthebench:field:end -->

Every cell is published with its own verdict and reason at [onthebench.ai](https://onthebench.ai). The harness is open source, so you can disagree with it in public. &nbsp; [Busbar vs LiteLLM](https://getbusbar.com/vs/litellm/) &nbsp;·&nbsp; [Performance](https://getbusbar.com/performance/)

---

## Two lines

Your app already speaks one of those six protocols. Change the base URL and the key, and the model name becomes a config value instead of a code dependency.

```diff
- client = OpenAI(api_key=OPENAI_KEY)
+ client = OpenAI(api_key=BUSBAR_TOKEN, base_url="http://localhost:8080/v1")

  # "fast" is a pool you define in config: 80% Claude, 20% GPT, Bedrock on failover
  client.chat.completions.create(model="fast", messages=[{"role": "user", "content": "Hi"}])
```

That request left as OpenAI, may have been served by Anthropic, and came back as OpenAI. If Anthropic had failed before the first byte, Busbar would have moved to the next lane without your client noticing.

<details>
<summary><strong>The same swap in the other five SDKs</strong></summary>

```python
# Anthropic: the SDK appends /v1/messages, so the pool name goes in the base URL
import anthropic
client = anthropic.Anthropic(api_key="busbar-token", base_url="http://localhost:8080/fast")
client.messages.create(model="ignored", max_tokens=1024, messages=[{"role": "user", "content": "Hi"}])

# OpenAI Responses: same client as above, same base URL
client.responses.create(model="fast", input="Hi")

# Gemini
from google import genai
from google.genai import types
client = genai.Client(api_key="busbar-token",
                      http_options=types.HttpOptions(base_url="http://localhost:8080"))
client.models.generate_content(model="fast", contents="Hi")

# Cohere v2
import cohere
client = cohere.ClientV2(api_key="busbar-token", base_url="http://localhost:8080")
client.chat(model="fast", messages=[{"role": "user", "content": "Hi"}])

# Bedrock Converse: a SigV4 boto3 client, load balanced across non-Bedrock backends
import boto3
client = boto3.client("bedrock-runtime", region_name="us-east-1",
                      endpoint_url="http://localhost:8080")
client.converse(modelId="fast", messages=[{"role": "user", "content": [{"text": "Hi"}]}])
```

Every one of these was run against Busbar 1.6.0 while writing this file. Full route and auth reference: [Protocols](https://github.com/GetBusbar/busbar-plane-llm/blob/dev/docs/protocols.md).

</details>

---

## Pools, weights and failover

This is the part you cannot easily build yourself. A pool is a weighted group of lanes that share a circuit breaker; a lane that fails before the first byte is replaced mid-request, and the breaker attributes the fault so a bad key benches one lane instead of tripping a healthy one.

```yaml
providers:
  anthropic:       { api_key: { env: ANTHROPIC_KEY } }
  openai:          { api_key: { env: OPENAI_KEY } }
  bedrock:         { api_key: { env: AWS_KEYPAIR } }   # ACCESS_KEY_ID:SECRET_ACCESS_KEY

pools:
  models:
    claude:      { provider: anthropic, upstream_model: claude-sonnet-4-5, max_concurrent: 40 }
    gpt:         { provider: openai,    upstream_model: gpt-4o,            max_concurrent: 40 }
    claude-aws:  { provider: bedrock,   upstream_model: "anthropic.claude-3-5-sonnet-20241022-v2:0" }
  fast:
    members:
      - { model: claude,     weight: 8 }   # 80 percent of traffic
      - { model: gpt,        weight: 2 }   # 20 percent
      - { model: claude-aws, weight: 1 }   # same model, other cloud, picks up load when the others trip
    breaker:
      trip: { mode: consecutive, consecutive_n: 3 }
      base_cooldown_secs: 15
    failover:
      timeout_secs: 20
      max_hops: 2
```

Your client never sees the hop, because the hop happens before the first byte reaches it, even on a streaming request. Once that first byte is out, Busbar records the fault against that lane and ends the stream with an error event so the client retries cleanly. The state machine, fault classes, and recovery probe are in [Reliability](https://getbusbar.com/docs/reliability/).

---

## Run it

One binary and one YAML file. No interpreter, no database, no sidecar.

```bash
curl -fsSL https://getbusbar.com/install.sh | sh      # verified busbar binary + providers.yaml into ./

cat > config.yaml <<'EOF'
config_version: 1
listen: "127.0.0.1:8080"                              # loopback: plaintext is accepted without a TLS block
store: { module: memory }
auth:                                                 # open local trial; use chain: [keys] before exposing the port
  chain: [anonymous]
  role_bindings:
    anonymous:
      "*": { allowed_pools: ["*"] }
providers:
  anthropic: { api_key: { env: ANTHROPIC_KEY } }      # the NAME of the env var, never the key
pools:
  models:
    claude: { provider: anthropic, upstream_model: claude-sonnet-4-5 }
  fast:
    members:
      - { model: claude, weight: 1 }
EOF

export ANTHROPIC_KEY=sk-ant-...
BUSBAR_CONFIG=./config.yaml ./busbar &

curl -s localhost:8080/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"fast","messages":[{"role":"user","content":"Hello!"}]}'
```

Or the container, which ships a bootable default config, so one line is the whole thing:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ANTHROPIC_KEY -e BUSBAR_ADMIN_TOKEN_SHA256 getbusbar/busbar   # SHA-256 (hex) of your admin token
```

`busbar --validate` checks the selected config, provider catalog, plugin declarations and local artifacts, and built-in `env:` / `file:` secret references with no server, no network, and no state, so it belongs in CI. Full walkthrough: [Getting started](https://getbusbar.com/docs/getting-started/).

Runs on x86_64 and 64-bit ARM Linux, macOS (Apple silicon and x86_64), Windows (x86_64), and Docker. On ARM Linux the unsuffixed archive runs on ARMv8.0 and newer, including Raspberry Pi 4; the installer selects `-armv8.1` when the CPU reports LSE atomics. The default `linux/arm64` Docker image ships the ARMv8.1 (`+lse`) build, and a separate `:<version>-armv8.0` tag supports ARMv8.0-only hosts. The Busbar Enterprise FIPS edition is available for Linux (x86_64 and aarch64) using the validated AWS-LC FIPS 3.1.0 module (CMVP #5314).

### Persistence & plugins

A `store:` block is optional in 1.6.0: with none, stateful features (admin-minted virtual keys, group limits, priced usage, OAuth 2.1 issuer) are refused by name at boot (`BUSBAR-3120`). `store: { module: memory }` keeps state in RAM and resets on restart. For durable keys, ledgers, hash-chained audit logs, and admin config overlays, drop in a signed `kind: store` plugin (SQLite, PostgreSQL, etc.) under `plugins:`: signed plugins load at runtime on Linux, macOS, and Windows ([plugins](docs/plugins.md#plugins)).

---

## Kubernetes

One container, no sidecar, nothing to run beside it. Install with Helm ([chart source](https://github.com/GetBusbar/busbar-deploy-helm) · [Kubernetes guide](https://getbusbar.com/docs/deploy/kubernetes/)):

```bash
helm repo add busbar https://getbusbar.com/helm
helm install busbar busbar/busbar -f my-values.yaml
```

<details>
<summary><strong>Plain Deployment, Service and ConfigMap, without Helm</strong></summary>

<!-- doc-check: startup-probe -->
```yaml
apiVersion: v1
kind: ConfigMap
metadata: { name: busbar-config }
data:
  config.yaml: |
    config_version: 1
    listen: "0.0.0.0:8080"
    listen_insecure_transport: { accept: [plaintext], reason: "cluster-internal HTTP trial" }
    config: { locked: true }          # GitOps: config changes ship as a new ConfigMap
    store: { module: memory }         # ephemeral RAM; drop in a store plugin for durability
    auth:
      chain: [anonymous]
      role_bindings:
        anonymous:
          "*": { allowed_pools: [fast] }
    providers:
      anthropic: { api_key: { env: ANTHROPIC_KEY } }
      openai:    { api_key: { env: OPENAI_KEY } }
    pools:
      models:
        claude: { provider: anthropic, upstream_model: claude-sonnet-4-5, max_concurrent: 20 }
        gpt:    { provider: openai,    upstream_model: gpt-4o,            max_concurrent: 20 }
      fast:
        members:
          - { model: claude, weight: 8 }
          - { model: gpt,    weight: 2 }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: busbar }
spec:
  replicas: 2
  selector: { matchLabels: { app: busbar } }
  template:
    metadata: { labels: { app: busbar } }
    spec:
      # 29s by default: 3s live media sessions + 20s drain + 6s exit handover. Add your
      # shutdown.deregister_delay, if you set one, and a margin.
      terminationGracePeriodSeconds: 40
      containers:
        - name: busbar
          image: getbusbar/busbar@sha256:<index digest>   # signed release digest: docs/verify.md
          env:
            - { name: BUSBAR_CONFIG, value: /etc/busbar/config.yaml }
          envFrom:
            - secretRef: { name: busbar-keys }            # ANTHROPIC_KEY, OPENAI_KEY
          ports: [ { name: http, containerPort: 8080 } ]
          # No listener is bound while a replica waits on another's first start of a shared store:
          # the startup budget must cover it (docs/operations.md "First start with several
          # replicas"; raise it for the one-time 1.5.5 upgrade boot).
          startupProbe:   { httpGet: { path: /livez, port: http }, periodSeconds: 10, failureThreshold: 100 }
          readinessProbe: { httpGet: { path: /readyz, port: http } }
          livenessProbe:  { httpGet: { path: /livez, port: http } }
          resources:
            requests: { cpu: 100m, memory: 32Mi }
            limits:   { memory: 128Mi }
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: { drop: [ ALL ] }
          volumeMounts:
            - { name: config, mountPath: /etc/busbar/config.yaml, subPath: config.yaml, readOnly: true }
      volumes:
        - name: config
          configMap: { name: busbar-config }
---
apiVersion: v1
kind: Service
metadata: { name: busbar }
spec:
  selector: { app: busbar }
  ports: [ { name: http, port: 80, targetPort: http } ]
```

`config: { locked: true }` declares this deployment immutable through the admin API. This cluster-internal Service admits anonymous callers to the `fast` pool; enable TLS and virtual keys before exposing it ([Governance](https://getbusbar.com/docs/guides/governance/)).

</details>

---

## What else is in the box

Fault-attributed circuit breaking and in-flight failover, weighted pools with sticky routing and per-lane concurrency caps, native TLS and mTLS with no reverse proxy in front, virtual keys and OAuth 2.1 / OIDC / FAPI 2.0 / DPoP auth with group budgets and spend tracking, MCP tool governance, A2A agent trust, structured decisions and live voice/realtime streaming, built-in and out-of-process policy hooks, hash-chained tamper-evident audit records, a verified provider catalogue, and observability over open standards: Prometheus / OpenMetrics, OTLP, and per-request log webhooks.

The SemVer-protected contract is the runtime: the data-plane HTTP surface and supported wire-protocol contracts do not break inside a major version. `config.yaml` is an operator artifact outside that freeze; breaking config changes ship with a standalone migration tool (`busbar-migrate`) and a loud fail-closed boot rather than a silent behaviour change.

---

## Upgrading from 1.5

Your 1.5.5 config, virtual keys, and durable store data carry over to 1.6.0. Run the standalone `busbar-migrate` binary (`busbar-migrate <config.yaml>`) to upgrade and stamp your 1.5.5 configuration with encrypted backup and `--restore` rollback before starting 1.6.0; booting 1.6.0 on an unstamped 1.5.x config fails closed with `BUSBAR-9007` rather than guessing. See the [1.5.5 to 1.6.0 migration guide](docs/migration-1.6.md) for every change and verification step.

---

## Docs & contributing

Single Rust binary, MSRV 1.97 (CI toolchain 1.98.0), Apache-2.0. User docs at [getbusbar.com/docs](https://getbusbar.com/docs/); repository docs in [`docs/`](docs/): [getting started](docs/getting-started.md), [architecture](docs/architecture.md), [plugins](docs/plugins.md), [roadmap](docs/roadmap.md), [testing](docs/testing.md), [security practices](docs/security/achievements.md), and [what CI checks](docs/ci.md).

Plugin repositories build against this engine through the `engine-green` tag, which CI moves only when the engine's full `dev` pipeline is green. Contributing & governance: [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md).
