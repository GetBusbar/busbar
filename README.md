<p align="center">
  <img src="assets/busbar-logo.png" alt="Busbar" width="96" height="96">
</p>

<h1 align="center">Busbar</h1>

<p align="center"><a href="https://getbusbar.com">GetBusbar.com</a></p>

<p align="center">
  <strong>The self-hosted execution boundary for AI systems.</strong><br>
  Control where AI can go, what it may use, what authority it receives,
  what it may cost, and what evidence is retained—before it acts.
</p>

<p align="center">
<a href="https://www.bestpractices.dev/projects/14739"><img src="https://www.bestpractices.dev/projects/14739/badge" alt="OpenSSF Best Practices"></a>
<a href="https://getbusbar.com/download/"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fgetbusbar.com%2Fdownload%2Fbusbar%2Flatest.json&query=%24.version&label=release" alt="Release"></a>
<a href="https://hub.docker.com/r/getbusbar/busbar"><img src="https://img.shields.io/docker/image-size/getbusbar/busbar?sort=semver&label=image" alt="Image size"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache 2.0"></a>
<a href="https://getbusbar.com"><img src="https://img.shields.io/badge/website-getbusbar.com-0A66C2" alt="Website"></a>
<a href="https://discord.com/invite/nnK5evXERp"><img src="https://img.shields.io/badge/Discord-join%20chat-5865F2?logo=discord&logoColor=white" alt="Discord"></a>
</p>

For automated checks and the current coverage-report limits, see [what CI checks](docs/ci.md).

Busbar sits between AI applications and the destinations they can reach:

```text
Applications and agents → Busbar → Models, MCP tools, and A2A agents
```

For traffic routed through Busbar, operators can verify, govern, route,
and record model calls, tool use, and agent delegation before they reach
approved destinations.

Busbar is a self-hosted, customer-operated, single Rust binary (the Linux build links glibc and loads plugins at runtime). It keeps
provider credentials at the boundary, preserves supported native SDK
workflows, and puts policy, budgets, routing, resilience, and execution
evidence in one enforcement point.

> **Upgrading from 1.5.5?** Read [Migrating to 1.6](docs/migration-1.6.md): replace any 1.5.5 plugins with 1.6.0 builds (1.6.0 refuses 1.5.5 JSON-contract plugins at boot), run `busbar-migrate <config.yaml>` with `BUSBAR_MIGRATION_RECOVERY_KEY_FILE` set to upgrade your config in place (sealing an authenticated `<config>.1.5.5` rollback copy and stamping `config_version: 1`; roll back with `busbar-migrate --restore <config.yaml>`), then validate and start `busbar` (keep the recovery-key file for rollback and for any inline credentials lifted by migration). Store plugins convert their own data when opened by 1.6.0, and every change you might notice is listed in the guide.

> **What this README demonstrates today:** Busbar's model execution
> plane—native provider protocols, credential boundary, routing,
> budgets, resilience, and audit evidence. MCP tool governance and A2A
> agent trust use the same execution-boundary model.

All 36 ingress-to-upstream model wire-protocol pairs are served (supported operations vary by pair): [protocol matrix](https://getbusbar.com/docs/protocols/).

Six model wire protocols, first class on both sides: OpenAI, OpenAI
Responses, Anthropic, Gemini, Cohere, and Bedrock Converse.

Same-protocol passthrough routes forward the original request payload
without re-serializing it (aside from configured rewrites such as pool
model aliasing, shim-key cleanup, or hook transforms). Cross-protocol
routes translate modelled fields into the target provider's native shape.

Self-hosted, always. No hosted service, no signup, and no telemetry or
background phone-home. Provider credentials stay in your infrastructure,
at the enforcement boundary.

---

## Built for the governed hot path

An enforcement boundary only works if teams can deploy it on every
governed request path. Busbar is designed to make the decision in the
path without becoming the bottleneck.

73 µs added latency p50, 65.1 µs of gateway CPU per request and 67,837 requests per second
sustained with zero failures; resident memory 7.3 MiB idle and 22.4 MiB under sustained load.
Latest published runs: [getbusbar.com/performance](https://getbusbar.com/performance/).

*Dated 2026-08-03 Busbar 1.5.1 snapshot on AWS m7g.4xlarge (Graviton3, 4-core pin, same-protocol OpenAI cell); not yet re-measured for 1.6.0. Across all 36 cells idle stayed between 7.32 and 7.42 MiB.*

---

## A boundary, not just a proxy

Historical 2026-08-03 snapshot (same-protocol OpenAI cell on AWS m7g.4xlarge, 4-core pin; newer runs and updated gateway matrices are published at [getbusbar.com/performance](https://getbusbar.com/performance/) and [onthebench.ai](https://onthebench.ai)):

| | Busbar | LiteLLM&nbsp;Py | LiteLLM&nbsp;Rust | Kong | Portkey |
|---|---|---|---|---|---|
| Wire protocol pairs served, of 36 | **36** | 8 | 1 | 4 | 8 |
| Added latency p99, µs | **82** | 8,221 | 106 | 389 | 3,720 |
| CPU per request at c=8, µs | **65** | 6,775 | 89 | 210 | 1,486 |
| Requests/sec, zero failures | **67,837** | 170 | 48,354 | 22,418 | 855 |
| Time to first token p50, µs | **129** | 9,088 | 181 | 105,907 | 27,908 |
| Idle resident memory | **7.3 MiB** | 1,080 MiB | 253 MiB | 403 MiB | 124 MiB |

| | Container image | Install |
|---|---|---|
| Busbar | 5.74 MiB, 3 layers (1.5.1 scratch image; 1.6.0 uses a minimal distroless glibc base so dropped-in plugins can `dlopen`) | one 12.39 MiB binary (1.5.1) |
| LiteLLM | 360.77 MiB, 21 layers | **558 MiB** across 107 packages |

Snapshot measured on Busbar 1.5.1 (2026-08-03, AWS m7g.4xlarge pinned to 4 cores, same-protocol OpenAI cell; not yet re-measured for 1.6.0). Later runs on [getbusbar.com/performance](https://getbusbar.com/performance/) and [onthebench.ai](https://onthebench.ai) reflect newer releases of Busbar and other gateways. Image sizes are compressed registry layers for `getbusbar/busbar:latest` and `ghcr.io/berriai/litellm:main-latest`, linux/amd64 at that snapshot.

Busbar overlaps with AI gateways on protocol support, routing, and
resilience. Its direction is broader: it is the customer-operated
enforcement point for AI execution, beginning with model traffic and
extending to governed tool and agent access.

Three things we will say against ourselves:

- **LiteLLM's provider catalogue is far larger than ours**, and that is a real reason to pick it. The coverage row counts ingress-to-upstream *wire protocol* pairs, not providers.
- **LiteLLM Rust is early beta** with a deliberately narrow surface, and its overhead is the same class as ours. The difference there is scope, not speed.
- **Kong is a general API gateway** with an LLM plugin bolted on. That is why its streaming row reads 106 ms and ours reads 129 µs.

Every cell is published with its own verdict and reason at [onthebench.ai](https://onthebench.ai). The harness is open source, so you can disagree with it in public. &nbsp; [Busbar vs LiteLLM](https://getbusbar.com/vs/litellm/)

---

## Put the boundary in the path

Your application already speaks one of these protocols. Change the base
URL and key; Busbar becomes the point where model destinations,
credentials, routing, budgets, and execution evidence are controlled.

```diff
- client = OpenAI(api_key=OPENAI_KEY)
+ client = OpenAI(api_key=BUSBAR_TOKEN, base_url="http://localhost:8080/v1")

  # "fast" is a pool you define in config: weighted across Claude, GPT, and Bedrock
  client.chat.completions.create(model="fast", messages=[{"role": "user", "content": "Hi"}])
```

That request left as OpenAI, may have been served by Anthropic, and came back as OpenAI. If an eligible upstream failure occurs before the first byte reaches your client while healthy lanes and retry budget remain, Busbar moves to the next lane without your client noticing.

<details>
<summary><strong>The same swap in the other five protocols</strong></summary>

```python
# OpenAI Responses: same OpenAI client and base URL
from openai import OpenAI
openai_client = OpenAI(api_key="busbar-token", base_url="http://localhost:8080/v1")
openai_client.responses.create(model="fast", input="Hi")

# Anthropic: the SDK appends /v1/messages, so the pool name goes in the base URL
import anthropic
anthropic_client = anthropic.Anthropic(api_key="busbar-token", base_url="http://localhost:8080/fast")
anthropic_client.messages.create(model="ignored", max_tokens=1024, messages=[{"role": "user", "content": "Hi"}])

# Gemini
from google import genai
from google.genai import types
gemini_client = genai.Client(api_key="busbar-token",
                             http_options=types.HttpOptions(base_url="http://localhost:8080"))
gemini_client.models.generate_content(model="fast", contents="Hi")

# Cohere v2
import cohere
cohere_client = cohere.ClientV2(api_key="busbar-token", base_url="http://localhost:8080")
cohere_client.chat(model="fast", messages=[{"role": "user", "content": "Hi"}])

# Bedrock Converse: SigV4 boto3 client routed across any backend in the pool
# (with auth enabled, configure Busbar's `sigv4` auth module and mint with `issue: ["sigv4"]`,
# passing `issued[].public_id` and `issued[].secret` below; see docs/configuration.md#auth)
import boto3
bedrock_client = boto3.client(
    "bedrock-runtime",
    region_name="us-east-1",
    endpoint_url="http://localhost:8080",
    aws_access_key_id="busbar-key-id",
    aws_secret_access_key="busbar-secret",
)
bedrock_client.converse(modelId="fast", messages=[{"role": "user", "content": [{"text": "Hi"}]}])
```

Full route and auth reference: [Protocols](https://getbusbar.com/docs/protocols/) and [auth configuration](docs/configuration.md#auth).

</details>

---

## Model routing and resilience

Model routing is one execution-plane capability. A pool is a weighted
group of lanes governed by a circuit breaker; on an eligible upstream
failure before the first byte reaches the client—while healthy lanes
and retry budget remain—Busbar fails over mid-request, and tripped
lanes cool down while healthy lanes keep serving.

```yaml
providers:
  anthropic:       { api_key: { env: ANTHROPIC_KEY } }
  openai:          { api_key: { env: OPENAI_KEY } }
  bedrock:         { api_key: { env: AWS_KEYPAIR } }   # ACCESS_KEY_ID:SECRET_ACCESS_KEY

pools:
  models:
    claude:      { provider: anthropic, upstream_model: claude-sonnet-4-6 }
    gpt:         { provider: openai,    upstream_model: gpt-4o }
    claude-aws:  { provider: bedrock,   upstream_model: "us.anthropic.claude-sonnet-4-6" }
  fast:
    members:
      - { model: claude,     weight: 8 }   # weighted 8:2:1 (~73% Anthropic, ~18% OpenAI, ~9% Bedrock)
      - { model: gpt,        weight: 2 }
      - { model: claude-aws, weight: 1 }   # same model on Bedrock (us-east-1 inference profile), absorbs load when other lanes trip
    breaker:
      trip: { mode: consecutive, consecutive_n: 3 }
      base_cooldown_secs: 15
```

When failover triggers, your client never sees the hop because it happens before the first byte reaches it, even on a streaming request (caller 4xx faults are returned directly rather than retried). Once the first byte is out Busbar does not switch providers mid-stream: it records the fault and ends the stream, leaving the retry to the client. The state machine, the fault classes and the recovery probe are in [Reliability](https://getbusbar.com/docs/reliability/).

---

## Run it

One binary, one config file, and the shipped `providers.yaml` catalog. No interpreter, no database, no sidecar.

```bash
curl -fsSL https://getbusbar.com/install.sh | sh      # busbar + providers.yaml into ./

cat > config.yaml <<'EOF'
config_version: 1
listen: "127.0.0.1:8080"                              # loopback: plaintext is accepted here without a TLS block
store: { module: memory }
auth:                                              # open local trial; configure keys, signing_key, and admin auth before exposing the port
  chain: [anonymous]
  role_bindings:
    anonymous:
      "*": { allowed_pools: ["*"] }
providers:
  anthropic: { api_key: { env: ANTHROPIC_KEY } }   # the NAME of the env var, never the key
pools:
  models:
    claude: { provider: anthropic, upstream_model: claude-sonnet-4-6 }
  fast:
    members:
      - { model: claude, weight: 1 }
EOF

export ANTHROPIC_KEY=sk-ant-...
BUSBAR_CONFIG=./config.yaml ./busbar &
until curl -sf localhost:8080/readyz >/dev/null; do sleep 0.2; done

curl -s localhost:8080/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"fast","messages":[{"role":"user","content":"Hello!"}]}'
```

Or the container, which ships a bootable default config, so one line is the whole thing:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ANTHROPIC_KEY -e BUSBAR_ADMIN_TOKEN_SHA256 getbusbar/busbar   # the SHA-256 (hex) of your admin token
```

`busbar --validate` checks the selected config and provider catalog, plugin declarations and local artifacts, and built-in `env:` / `file:` secret references without starting the server or opening a Store. It makes no network calls and does not read the Store-backed admin overlay. A pass checks those operator inputs; boot separately recovers and validates the effective configuration and opens its runtime dependencies. Full walkthrough: [Getting started](https://getbusbar.com/docs/getting-started/).

Runs on x86_64 and 64-bit ARM Linux, macOS (Apple silicon and x86_64), Windows (x86_64 only), and Docker. On ARM Linux the unsuffixed archive runs on ARMv8.0 and newer, including Raspberry Pi 4. The installer selects the optional `-armv8.1` archive when the CPU reports LSE atomics and the release includes it. The Busbar Enterprise FIPS edition is available for Linux only (x86_64 and aarch64) and uses the validated AWS-LC FIPS 3.1.0 module (CMVP #5314); the macOS and Windows builds are standard, non-FIPS.

### Persistence

Features that keep records past a single request—admin-minted virtual `keys`, group limits, priced usage, and the OAuth `issuer:`—require an explicit `store:` block and are refused by name at `--validate` and boot without one. `busbar-migrate` inserts `store: { module: memory }` when upgrading a 1.5.5 config that had no store block, and `memory` is the compiled-in RAM store: keys, usage counters, ledgers, the audit trail and rate-card history all reset on restart (one WARN at boot says so). The admin-API config overlay is anchored in the configured Store, so it also resets with a memory Store; there is no independent writable overlay file. Durable keys, usage, ledgers, audit, rate-card history and admin config edits need a durable store plugin (a `kind: store` plugin, released and signed on its own) wired up with `plugins:` and `store:`, not just a mounted volume — see [store configuration](docs/configuration.md#store) and [enabling plugins](docs/plugins.md#enabling-plugins) for the configuration reference. Dropped-in plugins, durable stores included, load on Linux, macOS and Windows ([plugins](docs/plugins.md#plugins)).

---

## Kubernetes

One container, no sidecar, nothing to run beside it. The 1.5.1 process idled at 7.3 MiB (see the comparison above; not re-measured for 1.6.0), so size requests and limits from your own measurements. The example below uses a 32Mi request and a 128Mi limit.

```bash
helm repo add busbar https://getbusbar.github.io/busbar-deploy-helm
helm repo update
helm install busbar busbar/busbar -f my-values.yaml   # match chart version and config_version to your Busbar release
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
    store: { module: memory }          # this example uses ephemeral RAM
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
        claude: { provider: anthropic, upstream_model: claude-sonnet-4-6 }
        gpt:    { provider: openai,    upstream_model: gpt-4o }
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
      # Default 0s deregister_delay + 20s drain + 6s exit handover + 14s operator margin.
      terminationGracePeriodSeconds: 40
      containers:
        - name: busbar
          image: getbusbar/busbar@sha256:<index digest>   # replace with the release's verified digest: docs/verify.md
          env:
            - { name: BUSBAR_CONFIG, value: /etc/busbar/config.yaml }
          envFrom:
            - secretRef: { name: busbar-keys }     # pre-created Secret holding ANTHROPIC_KEY, OPENAI_KEY
          ports: [ { name: http, containerPort: 8080 } ]
          # No listener is bound while a replica waits on another's first start of a shared store:
          # the startup budget must cover it (docs/operations.md "First start with several
          # replicas"; raise it for a one-time 1.5.5 shared-store upgrade).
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

`config: { locked: true }` blocks admin-API config mutations (authorized operators can still call `POST /config/reload` to reload changes from disk; because the example above mounts `config.yaml` via `subPath`, ConfigMap updates apply via a pod rollout rather than in-place refresh). Runtime config mutations otherwise use the configured Store; a read-only config directory does not require a writable overlay path. Choose a durable Store if mutations must survive restart; memory Store state is ephemeral. This cluster-internal Service admits anonymous callers to the `fast` pool. Enable TLS, virtual keys (with `signing_key` and admin auth), and a durable Store before exposing it ([Governance](https://getbusbar.com/docs/guides/governance/)).

</details>

---

## What Busbar governs

Busbar is a single Rust binary with 7 uniform plugin kinds sharing one memory ABI (`busbar_plugin`). Packaged plugins ship as signed `.tar.gz` archives verified against embedded offline roots (first-party) or configured `plugins.trust.publishers` (third-party), with `busbar --list-plugins` inspecting the plugins directory. All first-party `unsafe` code is confined to the single FFI boundary crate `busbar-ffi` (every other workspace crate inherits `unsafe_code = "forbid"`, and pinned counts and escape tokens are enforced in `unsafe.yaml`). Native TLS and mTLS (with an isolated, loopback-by-default admin listener), a hash-linked audit chain with signed page stamps, and verifiable releases—Cosign-signed `SHA256SUMS`, SLSA v1 provenance, CycloneDX SBOM, and offline verification—are built in ([docs/verify.md](docs/verify.md), [getbusbar.com/security](https://getbusbar.com/security/)).

The execution boundary spans five planes (all five linked into the default distribution):

- **Models** (`pools`): 36 ingress-to-upstream wire-protocol pairs across OpenAI, OpenAI Responses, Anthropic, Gemini, Cohere, and Bedrock Converse (supported operations vary by pair), provider credentials at the boundary, virtual keys, group budgets, weighted routing, circuit breaking, and in-flight failover.
- **Tools** (`tools` / MCP): Caller grants, approved schemas, budget enforcement, and drift quarantine for MCP tools.
- **Agents** (`agents` / A2A): Verification, pinning, re-verification, egress control, and target-bound credentials for A2A agents.
- **Streams** (`streams`): Voice and realtime sessions (OpenAI Realtime, Gemini Live) over HTTP and WebRTC (and WebSocket when the WebSocket transport plugin is installed).
- **Decisions** (`decisions`): Decision models and classification/scoring services, invoked directly or via authorized hook child dispatch.

Six more plugin kinds complete the runtime: **Stores** (ephemeral `memory` compiled in; durable `sqlite`, `postgres`, `mysql`, `valkey` as drop-ins), **Transports** (`http` and `webrtc` compiled in; `ws` and `grpc` as separately installed drop-in plugins; TCP, Unix sockets, UDP, and stdio are core carriers), **Auth** (virtual `keys` in core; `admin-tokens`, `header`, `sigv4`, `oauth` compiled in; `oidc`, `github`, `ldap`, `cors`, `webhook-signature` as drop-ins), **Secrets** (`env` and `file` compiled in; HashiCorp `vault` as a drop-in), **Hooks** (`ranking` and `complexity` compiled in; `guardrails` and `webrequest` as drop-ins), and **Exports** (`prometheus`, `otlp`, `request-log-webhook`, `request-log-file` as drop-ins).

The SemVer-protected contract is the runtime: the data-plane HTTP
surface and supported wire-protocol contracts stay compatible within a
major version, and from 1.6.0 onward the plugin ABI is additive within a
major line. `config.yaml` is an operator artifact outside that freeze;
unstamped 1.5.x configs fail closed at boot and direct you to
`busbar-migrate` rather than silently changing behavior.

Single Rust binary, MSRV 1.97, Apache-2.0. Docs at
[getbusbar.com](https://getbusbar.com), contributor documentation in
[`docs/`](docs/): [getting started](docs/getting-started.md),
[architecture](docs/architecture.md), [roadmap](docs/roadmap.md), [testing](docs/testing.md),
[security practices](docs/security/achievements.md) and the
[1.5.5 to 1.6.0 migration guide](docs/migration-1.6.md). How to contribute and how the
project is run: [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md).
