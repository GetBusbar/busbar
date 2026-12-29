# Adding a connection: providers for every plane

`providers:` is the **connection catalog**: a list of things that provide services (model APIs, MCP servers, A2A agents, realtime and voice backends, decision backends), not just LLM models. Each entry is one connection (a `url` or `command`, a protocol word, a credential, TLS), owned by the plane whose protocol word it names; plane sections reference it by name.

This guide is about connections for every plane: the `providers:` library holds a model API, an MCP server, an A2A agent and a decisions system alike, each as one entry (see [the connection library](configuration.md#the-connection-library-providers)). The sections below are the llm material first, then decisions and MCP.

Busbar's thesis is **protocols, not providers**. It implements its wire protocols natively on both sides, as words the loaded planes declare; a *provider* is just a catalog entry that says which protocol it speaks and where it lives. Adding one is a config entry you write yourself; no code changes hands. Any provider that speaks one of those protocols (for LLMs `anthropic`, `openai`, `gemini`, `bedrock`, `responses`, `cohere`; for decisions `jev` and `openai-decisions`; for MCP servers `mcp`) is a few lines of YAML. No new code, no pull request to Busbar, no waiting on an "integration."

## Five connections for a support application

A support desk might use a chat model, a documentation tool, a billing agent, a phone assistant and a ticket classifier. Here are example entries for its `providers.yaml`. Substitute your own agents and services for the example hosts.

```yaml
chat-api:     { protocol: openai, base_url: https://api.openai.com }
manuals:      { protocol: mcp, url: https://learn.microsoft.com/api/mcp }
billing:      { protocol: a2a, url: https://billing.example.com/a2a }
voice-api:    { protocol: openai_realtime, base_url: https://api.openai.com }
ticket-score: { protocol: jev, base_url: https://decisions.example.com }
```

In `config.yaml`, enable the entries you intend to use under `providers:` and bind each credential there. Each plane then references its own entry by name. For example, `pools.models.support.provider: chat-api` selects the chat connection, and `streams.models.<name>.provider: voice-api` on the phone assistant's stream model selects the realtime connection, even though the two hosts are identical. A tools server naming `manuals` and an agents registration naming `billing` still need their normal trust and caller grants. A `decisions.models.classifier` entry naming `ticket-score` gives the ticket classifier its public model name.

## What a provider entry is

Providers live in `providers.yaml` as a map of name → definition. The shipped catalog is a verified starting set; you add your own entries exactly the same way. A `config.yaml` provider entry supplies the credential and the operator's consent for an entry (and may override that entry's fields). A shipped entry does nothing until your `providers:` names it.

| Field | Required | What it is |
|---|---|---|
| `protocol` | **yes** | The wire protocol the provider speaks: one of the words the loaded planes declare. The models plane declares `anthropic`, `openai`, `gemini`, `bedrock`, `responses`, `cohere` and `bedrock-invoke`; the decisions plane declares `jev`, `nanojev`, `gemini-decisions` and `openai-decisions`; the streams plane declares `openai_realtime` and `gemini_live`, the far ends its members dial (`twilio_media_streams` is a caller-side word, the shape a Twilio call arrives in, not a provider protocol: a streams member on such a provider is refused). A word no loaded plane declares is refused when a model reaches the entry, and the refusal names the supported words. |
| `base_url` (or `url`) | **yes**, unless `command` | The destination. `url` is the same key under the connection library's spelling; write one of the two, never both. Scheme + host (+ optional path prefix). Must be `https://` for external endpoints. The plane appends the protocol's own path to it (`/v1/chat/completions`, `/v1/embeddings`, `/v1/audio/transcriptions`, `/v1/messages`, ...), so `base_url` is NOT the API root: write `https://api.openai.com`, never `https://api.openai.com/v1` (that sends `/v1/v1/chat/completions`). A prefix is kept in front: `https://gw.example/prefix` sends `/prefix/v1/chat/completions`. A provider whose API embeds its own version path uses `path` (see Non-standard endpoints). |
| `error_map` | no | Provider-specific **JSON** error codes → a canonical disposition: one of `auth`, `billing`, `rate_limit`, `context_length`, `overloaded`, `server_error`, `timeout`, `network`, or `client_error` (the shipped catalog mostly uses `billing`/`rate_limit`). HTTP-status errors (429/5xx/401/…) are classified automatically without this. |
| `path` | no | Override the upstream request path appended to `base_url`: for providers that embed an API version in `base_url`. Static, ignores the per-request model. |
| `path_base` | no | For URL-model protocols (Gemini): override the hardcoded base segment (`/v1beta/models`) while keeping the per-request `/{model}:verb` suffix, e.g. to reach Google Vertex AI's project/location-scoped layout. |
| `auth` | no | The egress auth mechanism, when a backend doesn't use its protocol's native auth. The accepted words are the outbound styles the admitted `kind: auth` plugins declare; the kernel names none itself, and a word no admitted auth plugin declares is refused at load (no admitted auth plugin implements the outbound style). Typical styles: `bearer` (default), `api-key` (header style), `jwt-bearer` (OAuth 2.0 JWT-bearer, RFC 7523, mints and auto-refreshes a token from a service-account key; e.g. Google Vertex AI) and `oauth-client-credentials` (OAuth 2.0 client-credentials, RFC 6749 §4.4, the `api_key` reference resolves to `client_id:client_secret`; e.g. Azure OpenAI via Entra ID). `jwt-bearer` and `oauth-client-credentials` need an installed auth plugin that declares them. |
| `token_url` | no | OAuth token endpoint for `auth: oauth-client-credentials`. Required for that auth style. |
| `scope` | no | OAuth scope for `auth: oauth-client-credentials`. Required for that auth style. |
| `subject` | no | JWT-bearer `sub` claim (RFC 7523 §3) for `auth: jwt-bearer`. Opt-in only. Leave unset for a plain service account (e.g. the default Vertex AI setup below); set it only for Google domain-wide-delegation impersonation or a third-party IdP that requires `sub`. |
| `health` | no | Optional health-probe configuration. |
| `command` | no | A destination started as a local command instead of a URL (an MCP server over stdio, for example). An entry states `base_url`/`url` or `command`; stating neither is refused (``missing field `base_url` ``). |
| `tls` | no | The connection's own trust (`trust`, `pin_spki`). It is read by the plane that reaches the entry: `mcp` and `a2a` entries honour it, and a models entry refuses it (a plane that takes no such key refuses an entry that states one, so a pin is never silently ignored): per-host trust for a model API is `outbound.tls.destinations`. |

A protocol word declared by two loaded planes is refused at startup, naming both (BUSBAR-3412).

The API key is **not** in this file. `config.yaml` supplies it as a secret reference (`api_key: { env: VAR }` / `{ file: /path }` / a secret plugin, or `none` for an upstream that takes no credential), so secrets never live in config.

## Add one in three steps

**1. Define the provider** in `providers.yaml` (an OpenAI-protocol example):

```yaml
# providers.yaml
my-provider:
  protocol: openai
  base_url: https://api.my-provider.com      # no /v1: the plane appends /v1/<operation>
  # optional: map provider-specific JSON error codes to a disposition
  error_map:
    insufficient_quota: billing
    rate_limit_exceeded: rate_limit
```

**2. Deploy it** in `config.yaml`: name it, point at the env var holding its key, and give it a model:

```yaml
providers:
  my-provider: { api_key: { env: MY_PROVIDER_KEY } }

pools:
  models:
    my-model: { provider: my-provider, max_concurrent: 20 }
```

**3. Run it:**

```bash
export MY_PROVIDER_KEY=sk-...
./busbar   # `my-model` is now reachable, and poolable alongside any other provider
```

## Choosing the protocol

The `protocol` is the provider's **native wire format**: what its own SDK speaks. Pick the one that matches:

- **`openai`**: any endpoint compatible with OpenAI Chat Completions (`/v1/chat/completions`). The bulk of the hosted long-tail (Groq, Together, Fireworks, DeepSeek, and most "OpenAI-compatible" APIs) lives here.
- **`anthropic`**: `/v1/messages` (Anthropic and Anthropic-compatible backends).
- **`gemini`**: Google Generative Language (`x-goog-api-key`, `:generateContent`).
- **`bedrock`**: AWS Bedrock Converse (SigV4-signed).
- **`responses`**: OpenAI Responses (`/v1/responses`).
- **`cohere`**: Cohere v2 (`/v2/chat`).

A client speaking *any* of these protocols can target a provider speaking *any other*, and Busbar translates between them: every modelled field arrives in the target's native shape, and what cannot cross is dropped at the seam rather than mangled. Same-protocol routes are not translated at all, they are forwarded byte-for-byte. What "lossless" does and does not mean, including the constructs that do not cross in 1.6.0, is defined in [Protocols and translation](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/protocols.md#what-lossless-means-here). The provider's protocol only says how Busbar talks to it upstream.

## Who speaks what: the model landscape as a lookup

Models are built by model makers; each maker's models are reached over a wire protocol, a *language*, and there are only about six in the world. This table is the lookup for "does Busbar support model X": find who makes it, see what language serves it. We audited the full public catalog of a 400-model aggregator against this table (56 organizations, July 2026): none of them requires a seventh language.

| Who makes the model | Their models are served over | Busbar route |
|---|---|---|
| OpenAI (GPT, o-series) | `openai`, `responses`: they define both | `openai` / `responses` |
| Anthropic (Claude) | `anthropic`: they define it | `anthropic`, or `bedrock` |
| Google (Gemini, Gemma) | `gemini`: they define it | `gemini` |
| Amazon (Nova) + Bedrock-hosted models | `bedrock`: they define it | `bedrock` |
| Cohere (Command) | `cohere`: they define it | `cohere` |
| Alibaba (Qwen), DeepSeek, Z.ai (GLM), Mistral, xAI (Grok), Moonshot (Kimi), MiniMax, NVIDIA (Nemotron), Meta (Llama API), Perplexity (Sonar) | First-party endpoints speaking `openai` | Shipped catalog entries (`dashscope`, `deepseek`, `zai-api`, `mistral`, `xai`, `moonshot`, `minimax`, `nvidia-nim`, `meta-llama`, …) |
| Baidu (ERNIE), ByteDance (Doubao/Seed), Tencent (Hunyuan), StepFun, Upstage (Solar), Reka, AI21 (Jamba), Liquid (LFM), Writer (Palmyra), Inception (Mercury) | First-party endpoints speaking `openai`, per their own docs | A few lines in your `providers.yaml` |
| Open-weights makers: Microsoft (Phi), IBM (Granite), Ai2 (OLMo), NousResearch, Xiaomi (MiMo), Sakana, and the fine-tune community (Sao10K, TheDrummer, Gryphe, …) | No first-party hosted API needed: served by `openai`-speaking hosts | Catalog hosts: `groq`, `together`, `fireworks`, `deepinfra`, `novita`, `featherless`, `cerebras`, `sambanova`, `hyperbolic`, … |
| Aggregator-only or private-deploy makers (Inflection's Pi, poolside) | Their own first-party dialects, but served over `openai` by aggregators | The `openrouter` catalog entry, or the host that serves them |

Two honest notes. First, "supported" here means *reachable in its full native fidelity over one of the six languages*: for open-weights and aggregator-served models, that's the host's endpoint rather than the maker's own. Second, the one first-party endpoint in that audit that speaks its own dialect (Inflection) is still one lane away through an `openai`-speaking host, so the lookup's answer is unchanged; a model would need to be served *exclusively* over a genuinely novel wire format to fall outside it, and we haven't found one.

## Local models: Ollama, LM Studio, llama.cpp, vLLM

A local inference server speaks the OpenAI protocol, so it is a provider like any other. It needs an
entry in **your own** `providers.yaml`, not the shipped catalog: busbar's shipped catalog is
`https://` only by design, so a plaintext default can never arrive by surprise from an upgrade. Your
own catalog carries no such restriction, which is exactly where a local upstream belongs.

Add the entry to the `providers.yaml` you deploy:

```yaml
ollama:
  protocol: openai
  base_url: http://localhost:11434           # no /v1: the plane appends /v1/<operation>
  error_map: {}
```

Then use it from `config.yaml` as normal:

```yaml
providers:
  ollama:
    api_key: none                  # this upstream takes NO credential — declare it

pools:
  insecure_transport: { accept: plaintext, reason: "local Ollama on this host, no TLS" }
  models:
    llama-local:
      provider: ollama
      upstream_model: "llama3.1:8b"
  default:
    members:
      - model: llama-local
```

Conventional ports, for the entry's `base_url`:

| Server | Port |
| --- | --- |
| Ollama (`ollama serve`) | 11434 |
| LM Studio local server | 1234 |
| `llama-server` (llama.cpp) | 8080, which collides with busbar's own default listen: change one |
| vLLM (`vllm serve`) | 8000 |

Two wrinkles worth stating plainly. `api_key` is required on every provider, including one that wants
no credential — but you declare that rather than fake it: `api_key: none` starts the lane with no
credential, sends no auth header and skips the health prober. (A reference that does not resolve
refuses boot, so pointing at a variable you never set is not a workaround.) And plain `http://` is
refused for every host, loopback included, unless the block of the plane that dials it carries an
explicit, audited `insecure_transport: { accept: plaintext, reason: "..." }` (BUSBAR-3141), as in the
`pools:` block above. A credential is never sent in clear to a host that is not loopback, whatever
the acceptance says: such a dial is refused (BUSBAR-5051, verdict `plaintext`). Serve such a
provider over `https://`, or give it `api_key: none`. Standalone `busbar-migrate` writes the
acceptance for you when upgrading a 1.5.5 configuration that names an `http://` provider (BUSBAR-3162). Consent is the operator's and lives in `config.yaml` only (see [consent](configuration.md#consent-allow_private-and-insecure_transport)): the catalog entry above states the endpoint and nothing else.

### A provider behind a private certificate authority

A provider served over `https://` with a certificate from your own CA (an internal vLLM gateway, a
self-hosted proxy) needs no provider-level CA key. The CA is trusted in the one outbound trust store,
[`outbound.tls`](configuration.md#advancedtls), scoped to that provider's host, so the same anchor
validation, fingerprint log, audit record and expiry sweep apply as for every other outbound dial:

```yaml
# providers.yaml
internal-vllm:
  protocol: openai
  base_url: https://vllm.corp.internal       # no /v1: the plane appends /v1/<operation>
  error_map: {}
```

```yaml
# config.yaml
outbound:
  tls:
    destinations:
      - match: vllm.corp.internal          # the base_url host: exact name, IP or CIDR
        trust_anchors: [ { file: /etc/busbar/ca/corp-root.pem } ]
```

The anchors of a matching entry replace the bundled roots for that host alone (add
`include_roots: true` to keep them). The certificate chain, host name and validity are always
verified; no setting turns verification off. List the CA that issued the server's certificate, not
the server certificate itself (BUSBAR-3137).

### Mixing local and hosted in one pool

Local members sit in a pool beside hosted ones and take part in the same failover, breaker and policy
machinery. Local members have no rate card, so they cost nothing in the spend ledger: that is
correct, but it means a `cheapest` policy always prefers them. Use explicit weights when that is not
what you want.

```yaml
pools:
  default:
    members:
      - model: llama-local
        weight: 10
      - model: gpt-4o
        weight: 1
```

### Running busbar in Docker

Two things change.

**Name the inference container, and keep the plaintext acceptance.** A compose service name or
`host.docker.internal` works as the `base_url` host: a provider host you configure is admitted because
you configured it. The `pools:` block still needs its `insecure_transport` acceptance, and the lane
still takes `api_key: none`, because the container is not loopback:

```yaml
ollama:
  protocol: openai
  base_url: http://ollama:11434              # no /v1: the plane appends /v1/<operation>
  error_map: {}
```

**Bind the server to all interfaces.** Inside a container, `localhost` is the container. Ollama
defaults to loopback only, so set `OLLAMA_HOST=0.0.0.0` before `ollama serve`. LM Studio has a
"Serve on Local Network" toggle. A connection refused to an otherwise correct local model is almost
always this.

Running busbar directly on the host avoids the second.

## Decisions: hosted and self-hosted

The decisions plane has its own protocol words, so its providers are entries in the same catalog. An entry carries a
`protocol` and a connection and nothing else that names a plane: the plane that declares the word judges the entry,
and an entry whose word no loaded plane declares does nothing until a decisions model names it (it is then refused,
naming the words the loaded planes support). The decisions plane declares no native credential presentation, so every
decisions entry states its `auth`. An entry writes no `error_map` (the models plane owns that key, and the decisions
plane owns none).

| Entry | `protocol` | `base_url` | Credential | Notes |
|---|---|---|---|---|
| `typesafe` | `jev` | `https://api.typesafe.ai` | bearer | TypeSafe System One |
| `openai-decisions` | `openai-decisions` | `https://api.openai.com` | bearer | caller side is `POST /v1/decisions` |
| `liquid-decisions` | `jev` | `https://api.liquid.ai/decisions` | bearer | implements TypeSafe's System One API |
| `upstage-decisions` | `jev` | `https://api.upstage.ai` | bearer | BETA: Upstage says the schema may change; confirm the base host at staging |
| `openrouter-decisions` | `jev` | `https://openrouter.ai/api` | bearer | |
| `ollama-cloud-decisions` | `jev` | `https://ollama.com` | bearer | |

Each shipped entry cites the vendor's own page in `providers.yaml`. Not shipped: a Gemini Decisions entry (its key
travels in the `x-goog-api-key` header, which a catalog entry cannot state) and Cloudflare Clef (its path and
answer envelope are not shown to be System One's).

### Self-hosted decisions servers

These are not shipped, because the shipped catalog is `https://` only (see Local models above). Add them to your own
`providers.yaml`, and accept plaintext in the decisions section:

```yaml
# providers.yaml
ollama-local-decisions:           # Ollama v0.35.0 or later: POST /v1/systemone
  protocol: jev
  base_url: http://127.0.0.1:11434
  auth: bearer
strands-decider:                  # strands-decider serve: POST /v1/systemone
  protocol: jev
  base_url: http://127.0.0.1:8000
  auth: bearer
clm:                              # clm-serve: POST /v1/systemone
  protocol: jev
  base_url: http://127.0.0.1:8700
  auth: bearer
```

```yaml
# config.yaml
providers:
  strands-decider:
    api_key: none                 # this server takes no credential
decisions:
  insecure_transport: { accept: plaintext, reason: "local decisions server on loopback" }
  models:
    local-decider:
      provider: strands-decider
```

## MCP servers

MCP servers are entries in the same catalog under the word `mcp`. They are written with `url`, the connection
library's spelling of the destination (`base_url` is the same key), and carry nothing that names a plane: the plane
that declares `mcp` judges the entry, and until a loaded plane declares it the entry does nothing. A local server
over stdio is written with `command` instead of a URL, in your own `providers.yaml`. A server that needs a credential
takes yours, bound by `providers.<name>.auth: <instance>`, an `identity-providers:` instance of the bearer style that holds the secret; the catalog never holds one. An `api_key` on an MCP entry is refused: a registration does not present it. A per-caller credential uses `upstream_credentials` or token exchange ([token-exchange.md](token-exchange.md)).

| Entry | `protocol` | `url` | Credential | Source |
|---|---|---|---|---|
| `microsoft-learn-mcp` | `mcp` | `https://learn.microsoft.com/api/mcp` | none | https://learn.microsoft.com/en-us/training/support/mcp |
| `cloudflare-docs-mcp` | `mcp` | `https://docs.mcp.cloudflare.com/mcp` | none | https://developers.cloudflare.com/agents/model-context-protocol/mcp-servers-for-cloudflare/ |
| `github-mcp` | `mcp` | `https://api.githubcopilot.com/mcp/` | your GitHub token, bearer | https://github.com/github/github-mcp-server |
| `stripe-mcp` | `mcp` | `https://mcp.stripe.com` | your Stripe key (restricted recommended), bearer | https://docs.stripe.com/mcp |

```yaml
# config.yaml
identity-providers:
  gh:
    module: auth-header
    settings:
      style: bearer
      credential: { env: GITHUB_TOKEN }   # the secret lives on the instance
providers:
  microsoft-learn-mcp:
    api_key: none                 # this server takes no credential
  github-mcp:
    auth: gh                      # overrides the catalog row's `auth: bearer` style word
```

No public A2A agent is shipped: none was verified.

## `error_map` and the breaker (why we vet)

HTTP-status failures (429, 5xx, 401, …) are classified by the circuit breaker automatically. But some providers signal **billing** or **rate-limit** conditions with their own JSON error codes: sometimes even inside a `200` body. `error_map` translates those codes into a disposition so the breaker reacts correctly: a `billing` failure becomes a sticky 30-minute hard-down, a `rate_limit` becomes a short transient cooldown.

This is exactly why the shipped catalog is **verified, not scraped**: a wrong mapping makes the breaker mis-classify a failure. When you add a provider, check its error documentation and map the billing/rate-limit codes; leave `error_map` empty if it only uses standard HTTP statuses.

## Lane capabilities

When a request crosses from one protocol to another, busbar writes it in the target protocol's
spelling. For three controls the correct spelling depends on the upstream **model**, and the request
cannot tell busbar which one it is talking to. A provider entry declares them. Each one is optional,
and when a key is omitted busbar sends what it sent before the key existed, so nothing you already run
changes. The one exception is `native_structured_output`: a JSON output mode an Anthropic lane cannot
carry is refused with 400 instead of being dropped (see its row below).

| Key | Values | Default | What it changes |
|---|---|---|---|
| `max_output_key` | `max_tokens` \| `max_completion_tokens` | `max_tokens` | The key an **OpenAI-protocol** upstream receives a translated output-token cap under. OpenAI's own API deprecates `max_tokens`, and its o-series and gpt-5 models reject it. Many OpenAI-compatible hosts understand only `max_tokens`, and a host that ignored `max_completion_tokens` would run with no output cap at all. |
| `anthropic_adaptive_thinking` | `true` \| `false` | `false` | How an **Anthropic-protocol** upstream receives a reasoning ask given as an effort word (OpenAI `reasoning_effort`, Responses `reasoning: {effort: ...}`). `true`: `thinking: {type: adaptive}` plus `output_config.effort`. `false`: `thinking.budget_tokens`, from the model plane's `reasoning_effort_budgets` table (a limit inside its own root block; see [models plane configuration](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/configuration.md#limits)). Opus 4.7 and later, Sonnet 5 and Fable accept only adaptive thinking; older Claude models accept only `budget_tokens`. |
| `native_structured_output` | `true` \| `false` | `false` | How an **Anthropic-protocol** upstream receives a JSON output mode with a schema. `true`: native `output_config.format`. `false`: the request is refused with 400 `invalid_request`. A JSON output mode without a schema has no Anthropic form and is refused with 400 on every lane. Each refusal writes a `rejected` `egress.unrepresentable` audit row naming the member. |

A provider that serves models of several generations declares per-model overrides under
`model_capabilities`. The **first** rule whose `models` glob list matches the lane's wire model
(`upstream_model`, else the model name) sets every key it names, on top of the provider-level values.
The only wildcard is `*`, which matches any run of characters.

Three more keys exist only inside a `model_capabilities` rule, because each is a fact about one model
generation rather than about a provider:

| Key | Values | Default | What it changes |
|---|---|---|---|
| `reasoning_none` | `true` \| `false` | `false` | How an **OpenAI-** or **Responses-protocol** upstream receives a reasoning-off ask. `true`: `reasoning_effort: "none"` (`reasoning: {effort: "none"}` on Responses). `false`: the effort is omitted, since a model that does not know the word rejects it. GPT-5.1 and GPT-5.2 accept `none`. |
| `thinking_always_on` | `true` \| `false` | `false` | How an **Anthropic-** or **Bedrock-protocol** upstream receives a reasoning-off ask. `true`: `thinking` is omitted. `false`: `thinking: {type: disabled}`. Claude Opus 5.5 and Fable 5 cannot switch thinking off and reject `disabled`. |
| `responses_cache_ttl` | `true` \| `false` | `false` | Declares that a **Responses-protocol** model bills prompt-cache writes by lifetime and reports them split, `usage.input_tokens_details.cache_write_tokens_details.ttl_30m_tokens` and `ttl_12h_tokens`. `true`: a request may ask for a 12h lifetime (`prompt_cache_options.ttl` or a `prompt_cache_breakpoint` `ttl`), and every reply must carry both counts. A reply without them leaves its input side unpriced (unresolved, never settled at the aggregate write rate), while output is still billed. `false`: a 12h lifetime is refused with a 400 on every OpenAI and Responses route. Busbar could only price it at the aggregate cache-write rate, which is a tier the upstream did not report. Every other spec-valid cache control (`prompt_cache_key`, `prompt_cache_retention`, a 30m `ttl`, `mode`, `prewarm`, `comparison_response_id`, 30m breakpoints) goes upstream unchanged either way. A model that does not use the `responses` protocol cannot declare it: that is a startup error. |

```yaml
anthropic:
  protocol: anthropic
  base_url: https://api.anthropic.com
  error_map: {}
  model_capabilities:
    - models: ["claude-opus-4-7*", "claude-opus-5*", "claude-sonnet-5*", "claude-fable-5*"]
      anthropic_adaptive_thinking: true
      native_structured_output: true
    - models: ["claude-mythos-*", "claude-haiku-5-5*", "claude-haiku-4-5*", "claude-opus-4-8*",
               "claude-opus-4-6*", "claude-opus-4-5*", "claude-sonnet-4-6*", "claude-sonnet-4-5*"]
      native_structured_output: true

openai:
  protocol: openai
  base_url: https://api.openai.com
  error_map: {}
  max_output_key: max_completion_tokens
```

The shipped catalog already sets these for `openai`, and for the `anthropic` models listed above. It
also sets `thinking_always_on` for Claude Opus 5.5 and Fable 5 on `anthropic` and `bedrock`, and
`reasoning_none` for GPT-5.1 and GPT-5.2 on `openai` and `responses`. The
Azure OpenAI fill-in templates at the foot of `providers.yaml` (comments you copy into your config, not live catalog entries) set `max_output_key: max_completion_tokens`. Every other catalog host keeps the
defaults. A deployment in `config.yaml` can set any of the keys itself: a value overrides the
catalog's, and a `model_capabilities` list replaces the catalog's list.

The capabilities apply only when a request **crosses** protocols. A same-protocol request goes
upstream as the bytes the client sent. The exception is `responses_cache_ttl`, which also governs same-protocol
requests and their billing.

## Non-standard endpoints

Some backends use a custom path or auth style. Put their endpoint definitions in `providers.yaml`:

```yaml
# Version embedded in base_url, endpoint is /chat/completions (no /v1):
zai-api:
  protocol: openai
  base_url: https://api.z.ai/api/paas/v4
  path: /chat/completions

# api-key header instead of bearer (e.g. Azure-style):
my-azure:
  protocol: openai
  base_url: https://my-resource.openai.azure.com/openai/deployments/gpt-4o
  path: /chat/completions?api-version=2024-02-01
  auth: api-key

# Azure OpenAI via Entra ID (AAD): OpenAI protocol, but a bearer minted from an app registration's
# client_id:client_secret at the tenant token endpoint (auto-refreshed) instead of an api-key.
azure-entra:
  protocol: openai
  base_url: https://my-resource.openai.azure.com
  path: /openai/deployments/gpt-4o/chat/completions?api-version=2024-06-01
  auth: oauth-client-credentials
  token_url: https://login.microsoftonline.com/MY-TENANT/oauth2/v2.0/token
  scope: https://cognitiveservices.azure.com/.default

# Google Vertex AI (Gemini): the same gemini protocol at a project/location-scoped URL, authed with a
# self-minting OAuth token instead of an API key. `path_base` reshapes the URL; `auth: jwt-bearer`
# mints + auto-refreshes a bearer from the service-account JSON supplied by the deployment.
gemini-vertex:
  protocol: gemini
  base_url: https://us-central1-aiplatform.googleapis.com
  path_base: /v1/projects/YOUR_PROJECT/locations/us-central1/publishers/google/models
  auth: jwt-bearer
  error_map:
    RESOURCE_EXHAUSTED: rate_limit

# Claude-on-Vertex is the same shape on the anthropic protocol (publishers/anthropic). busbar moves
# the model into the URL (:rawPredict) and adds the required anthropic_version body field for you:
claude-vertex:
  protocol: anthropic
  base_url: https://us-central1-aiplatform.googleapis.com
  path_base: /v1/projects/YOUR_PROJECT/locations/us-central1/publishers/anthropic/models
  auth: jwt-bearer
  error_map: {}
```

In `config.yaml`, supply the credential for each provider you enable. An environment reference
for Vertex must contain the service-account JSON. Use a file reference to read it from disk.

```yaml
providers:
  azure-entra: { api_key: { env: AZURE_ENTRA_CREDS } }      # client_id:client_secret
  gemini-vertex: { api_key: { env: VERTEX_SA_KEY } }        # service-account JSON
  claude-vertex: { api_key: { file: /run/secrets/vertex.json } }
```

See the [configuration reference](/docs/configuration/) for every field and default.
