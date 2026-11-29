# Wire protocols and cross-protocol translation

The models plane accepts eight caller dialects. Anthropic, OpenAI Chat, Gemini, Bedrock, Responses and Cohere can also serve pool members. AG-UI 1.0 and the Vercel AI SDK UI Message Stream are caller protocols for chat. Busbar authenticates the caller, resolves the pool and translates through the chat IR. Same-protocol calls preserve native fields subject to adjustments such as model selection and stream framing. Cross-protocol calls carry fields the selected backend can represent. See [translation behavior and limits](#what-lossless-means-here).

A streaming chat response belongs to a request unit and finishes under the applicable request budget.

This document covers:

1. [One protocol in, any backend out](#one-protocol-in-any-backend-out)
1. [What "point any SDK at one URL" means in practice](#what-point-any-sdk-at-one-url-means)
2. [The eight caller protocols](#the-eight-caller-protocols), ingress route, auth carrier, SDK wiring, notes
3. [Body-model vs path-model ingress](#body-model-vs-path-model-ingress)
4. [Cross-protocol translation](#cross-protocol-translation)
5. [What survives translation and what does not](#what-survives-translation-and-what-does-not)
6. [Worked example: OpenAI SDK calling Anthropic Claude](#worked-example-openai-sdk-calling-anthropic-claude)
7. [Worked example: Anthropic SDK calling a Gemini backend](#worked-example-anthropic-sdk-calling-a-gemini-backend)

---

## One protocol in, any backend out

<svg viewBox="0 0 760 434" role="img" aria-label="The six provider dialects shown here support both ingress and egress. They can serve all eight caller dialects through the chat IR. Same-protocol hops keep the native protocol. Busbar can edit selected request members, reframe Gemini streams as JSON arrays, and filter OpenAI Chat usage from streams when the caller has not opted in. Cross-protocol hops translate representable fields, including inline Cohere grounding passages. Provider-only controls such as safetySettings, guardrailConfig and previous_response_id stay with their native protocol." style="width:100%;height:auto;max-width:760px;font-family:ui-sans-serif,system-ui,sans-serif;">
  <defs>
    <marker id="ir-both" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#94a3b8"/>
    </marker>
    <marker id="pt-both" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#a3e635"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="760" height="434" fill="#111a2e"/>
  <text x="102" y="26" text-anchor="middle" fill="#94a3b8" font-size="12" font-weight="700" letter-spacing="0.04em">PROVIDER SDK</text>
  <text x="658" y="26" text-anchor="middle" fill="#94a3b8" font-size="12" font-weight="700" letter-spacing="0.04em">BACKEND SPEAKS</text>
  <!-- passthrough lane: same protocol in and out bypasses cross-protocol translation -->
  <line x1="184" y1="62" x2="576" y2="62" stroke="#a3e635" stroke-width="1.5" stroke-opacity="0.9" stroke-dasharray="5 4" marker-start="url(#pt-both)" marker-end="url(#pt-both)"/>
  <rect x="296" y="52" width="168" height="20" rx="6" fill="#111a2e"/>
  <text x="380" y="66" text-anchor="middle" fill="#a3e635" font-size="10.5" letter-spacing="0.02em">same protocol: passthrough</text>
  <!-- spokes (drawn first, under the chips) -->
  <g stroke="#94a3b8" stroke-width="1.5" marker-start="url(#ir-both)" marker-end="url(#ir-both)">
    <line x1="184" y1="62"  x2="296" y2="200"/>
    <line x1="184" y1="120" x2="296" y2="200"/>
    <line x1="184" y1="178" x2="296" y2="200"/>
    <line x1="184" y1="236" x2="296" y2="200"/>
    <line x1="184" y1="294" x2="296" y2="200"/>
    <line x1="184" y1="352" x2="296" y2="200"/>
    <line x1="464" y1="200" x2="576" y2="62"/>
    <line x1="464" y1="200" x2="576" y2="120"/>
    <line x1="464" y1="200" x2="576" y2="178"/>
    <line x1="464" y1="200" x2="576" y2="236"/>
    <line x1="464" y1="200" x2="576" y2="294"/>
    <line x1="464" y1="200" x2="576" y2="352"/>
  </g>
  <!-- hub -->
  <rect x="300" y="152" width="160" height="96" rx="16" fill="#a3e635" fill-opacity="0.05" stroke="#a3e635" stroke-width="2.5" stroke-opacity="0.5"/>
  <text x="380" y="196" text-anchor="middle" fill="#ffffff" font-size="16" font-weight="700">Superset IR</text>
  <text x="380" y="216" text-anchor="middle" fill="#a3e635" font-size="10.5" letter-spacing="0.02em">both ways, natively</text>
  <!-- protocol chips -->
  <g font-size="13" font-weight="600" fill="#e6edf7">
    <g>
      <rect x="24"  y="40"  width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="104" y="66"  text-anchor="middle">OpenAI</text>
      <rect x="24"  y="98"  width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="104" y="124" text-anchor="middle">Anthropic</text>
      <rect x="24"  y="156" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="104" y="182" text-anchor="middle">Gemini</text>
      <rect x="24"  y="214" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="104" y="240" text-anchor="middle">Bedrock</text>
      <rect x="24"  y="272" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="104" y="298" text-anchor="middle">Cohere</text>
      <rect x="24"  y="330" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="104" y="356" text-anchor="middle">Responses</text>
    </g>
    <g>
      <rect x="576" y="40"  width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="656" y="66"  text-anchor="middle">OpenAI</text>
      <rect x="576" y="98"  width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="656" y="124" text-anchor="middle">Anthropic</text>
      <rect x="576" y="156" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="656" y="182" text-anchor="middle">Gemini</text>
      <rect x="576" y="214" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="656" y="240" text-anchor="middle">Bedrock</text>
      <rect x="576" y="272" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="656" y="298" text-anchor="middle">Cohere</text>
      <rect x="576" y="330" width="160" height="44" rx="10" fill="#1a2740" stroke="#2c3a52"/><text x="656" y="356" text-anchor="middle">Responses</text>
    </g>
  </g>
  <!-- legend: passthrough vs translated -->
  <g font-size="11" letter-spacing="0.01em">
    <line x1="60" y1="408" x2="92" y2="408" stroke="#a3e635" stroke-width="1.5" stroke-opacity="0.9" stroke-dasharray="5 4"/>
    <text x="100" y="412" fill="#94a3b8">same protocol: <tspan fill="#a3e635">native wire format</tspan></text>
    <line x1="430" y1="408" x2="462" y2="408" stroke="#94a3b8" stroke-width="1.5"/>
    <text x="470" y="412" fill="#94a3b8">cross-protocol: translated through the IR</text>
  </g>
</svg>

*Same-protocol hops keep the native protocol. Busbar can splice selected request members, reframe Gemini streams as JSON arrays, and filter OpenAI Chat usage from streams when the caller has not opted in. Cross-protocol hops translate representable fields, including inline Cohere grounding passages. Provider-only controls such as `safetySettings`, `guardrailConfig` and `previous_response_id` stay with their native protocol. See [What survives translation and what does not](#what-survives-translation-and-what-does-not).*

The caller chooses one of eight dialects by its endpoint. A pool can serve requests from all eight. The pool selects the backend, and the models plane returns the answer in the caller’s dialect.

Say you define a pool `fast` backed by Claude Opus (an `anthropic` backend) and GPT (an `openai` backend). Each of these clients can hit it natively, with no extra configuration:

| Your client speaks | It calls | Names `fast` via | Gets back |
|---|---|---|---|
| OpenAI | `POST /v1/chat/completions` | body `{"model": "fast"}` | an OpenAI response |
| Anthropic | `POST /fast/v1/messages` | URL path | an Anthropic response |
| Gemini | `POST /v1beta/models/fast:generateContent` | URL path | a Gemini response |
| Bedrock | `POST /model/fast/converse` | URL path | a Bedrock response |
| Cohere | `POST /v2/chat` | body `{"model": "fast"}` | a Cohere response |
| Responses | `POST /v1/responses` | body `{"model": "fast"}` | a Responses reply |
| AG-UI | `POST /v1/ag-ui/fast` | URL path | an AG-UI run event stream |
| useChat | `POST /v1/ui-message-stream/fast` | URL path | a UI Message Stream |

Client 1 makes an **OpenAI** request to `fast`; client 2 makes a **Bedrock** request to the *same* `fast`. Each request carries one input protocol, its own, and gets its response back in that same protocol: the OpenAI client gets an OpenAI body even when Claude (Anthropic) answered. You never declare an "input protocol" on a pool; Busbar listens on all six and accepts whatever each client speaks.

**One protocol in (any of the six), any backend out.** The client picks the protocol; you pick the backends.

---

## What "point any SDK at one URL" means

Every major LLM provider ships (or is compatible with) a client SDK. Those SDKs are tightly coupled to a specific base URL and a specific wire protocol: the OpenAI Python SDK always speaks the OpenAI Chat Completions protocol; the Anthropic SDK always speaks the Anthropic Messages protocol; the Google Gen AI SDK always speaks the Gemini protocol.

Every registered SDK talks to Busbar by changing exactly two things:

- **`base_url`**: point it at Busbar instead of the vendor.
- **API key**: give it a Busbar client token (or your vendor key in `passthrough` mode) instead of the vendor key.

Nothing else changes in your application code. The SDK still calls the same method (`chat.completions.create`, `messages.create`, whatever). The body it constructs is valid for its native protocol. Busbar accepts it, resolves the model/pool, and forwards: translating to the lane's protocol if necessary.

**How ingress protocol identification actually works** (`exchange::arrive::detect`): mostly path-determined, with a small, deliberate header-first exception for auth-carrier ambiguity. The URL path is authoritative for every route this doc lists below, but a request carrying one of a few protocol-specific auth headers (`anthropic-version`/`anthropic-beta`, `x-goog-api-key`, or bare `x-api-key`, or an AWS SigV4 `Authorization` header) is routed by that header FIRST, before the path is even consulted. This exists specifically so a curl user who copies Anthropic's docs (which often omit `anthropic-version` in the simplest examples) still lands on the right protocol via `x-api-key` alone. It also means: **`x-api-key`, `x-goog-api-key`, `anthropic-version`/`anthropic-beta`, and an AWS SigV4 `Authorization` header are NOT interchangeable "any carrier reaches any protocol" tokens**. Sending one of these headers on a request whose BODY and PATH are for a *different* protocol routes to the header's protocol, not the path's, and typically 404s once that protocol's own operation resolver doesn't recognize the path. Stick to each protocol's own native auth carrier (or a bearer token, which never forces a specific protocol) and this never comes up in practice. No body-sniffing and no true content-negotiation either way: identification only ever looks at the path and this small, fixed set of headers.

---

## The eight caller protocols

### `anthropic`, Anthropic Messages API

**Ingress routes:**

```
POST /{name}/v1/messages
POST /{name}/{model}/v1/messages
```

`{name}` resolves first against your configured pools, then against your configured models. The two-segment form (`{provider}/{model}`) is an ad-hoc direct route that bypasses pool configuration and hits a specific provider+model pair directly: useful for debugging or for models you don't need to pool.

**Auth carrier (ingress):** `Authorization: Bearer <token>` or `x-api-key: <token>`. Both are accepted; bearer takes precedence. (Busbar's token-extraction precedence is `Authorization: Bearer`, then `x-api-key`, then `x-goog-api-key`: the same single Busbar token validates identically through any of those carriers.)

**Auth header (egress to Anthropic backend):** `x-api-key: <key>` (Anthropic's native carrier) by default, or `Authorization: Bearer <key>` if the provider's `auth` field is set to `bearer`. The shipped Anthropic catalog entry sets no `auth` field, so it uses the native `x-api-key`.

**Upstream path:** `POST /v1/messages`

**Token count:** `POST /v1/messages/count_tokens` (the body's `model` names the pool or model, judged against the key's grant like a Messages request) is sent only to an `anthropic` member at its own `/v1/messages/count_tokens` (not over a `path_base`, a fixed `path` or the Bedrock invoke envelope) and Anthropic's `{"input_tokens": n}` is relayed unchanged; a pool with no such member answers `400 invalid_request_error`, never an estimate. A count is governed like a Messages call: it is authenticated, judged against the key's grant, admitted against the key's and its groups' request limits (it counts as one request), routed and audited. Anthropic does not bill a count, so Busbar charges **nothing** for it: no token usage and no request fee.

**Key property:** Anthropic is the only protocol that **requires** `max_tokens` on every request (its writer is the only one whose `requires_max_tokens()` returns `true`). On a cross-protocol hop where the source omitted it (OpenAI, Gemini, Cohere, Responses, and Bedrock do not require it), Busbar uses the lane's `default_max_tokens` first, then the plane-wide `pools.limits.default_max_tokens`, then the built-in default of `4096`. A caller-supplied value takes precedence over all three defaults.

**SDK wiring (Python):**

```python
import anthropic

client = anthropic.Anthropic(
    api_key="your-busbar-token",
    base_url="http://busbar:8080/my-pool",   # ← {name} is the pool or model
)

message = client.messages.create(
    model="ignored",   # busbar overwrites this with the selected lane's model
    max_tokens=1024,
    messages=[{"role": "user", "content": "Hello"}],
)
```

The Anthropic SDK appends `/v1/messages` to `base_url`, producing `POST /my-pool/v1/messages`: exactly the ingress route Busbar registers for `anthropic`.

**Note on streaming:** Anthropic ingress receives SSE (`text/event-stream`) from Busbar, regardless of which backend served the response. If the backend is Anthropic, the SSE frames pass through byte-for-byte. If it is any other protocol, Busbar re-frames the translated IR events as Anthropic SSE, including the `event: ping` frames a real Anthropic stream carries; see [Spec fidelity](#spec-fidelity) for why those stay although the published event union omits them.

---

### `openai`: OpenAI Chat Completions

**Ingress route:**

```
POST /v1/chat/completions
```

**Auth carrier (ingress):** `Authorization: Bearer <token>`.

**Auth header (egress):** `Authorization: Bearer <key>`.

**Upstream path:** `POST /v1/chat/completions`

**Model selection:** The `"model"` field in the request body names the model or pool. Busbar reads it, resolves it against your configured pools and models, and rewrites it to the upstream model name before forwarding.

**SDK wiring (Python):**

```python
from openai import OpenAI

client = OpenAI(
    api_key="your-busbar-token",
    base_url="http://busbar:8080/v1",
)

response = client.chat.completions.create(
    model="my-pool",     # a busbar pool or model name
    messages=[{"role": "user", "content": "Hello"}],
)
```

The OpenAI SDK appends `/chat/completions` to the versioned `base_url`, producing `POST /v1/chat/completions`. Busbar resolves `"my-pool"` against pool configuration, picks a lane by SWRR, translates if the lane speaks a different protocol, and returns the response in OpenAI Chat Completions format.

**Streaming:** `stream: true` in the body. Busbar emits SSE with the `data: [DONE]` terminator the OpenAI SDK expects. Each chunk carries a stable `id`, `created`, and `model` field: replayed from the synthesis anchor so the chunk shape is indistinguishable from native OpenAI responses.

---

### `responses`, OpenAI Responses API

**Ingress route:**

```
POST /v1/responses
```

**Auth carrier (ingress):** `Authorization: Bearer <token>`.

**Auth header (egress):** `Authorization: Bearer <key>`.

**Upstream path:** `POST /v1/responses`

**Model selection:** Same as `openai`: the `"model"` field in the body.

This protocol is the newer OpenAI surface (as distinct from the older Chat Completions shape). Busbar handles it identically to `openai` in terms of routing and auth; the reader/writer pair is specialized to the Responses API's wire format.

**Note on streaming (spec fidelity, 1.6.0):** a translated Responses stream carries every lifecycle frame the published spec declares for a text output: `response.created`, `response.output_item.added`, `response.content_part.added`, the `response.output_text.delta` frames, `response.output_text.done`, `response.content_part.done`, `response.output_item.done` and `response.completed`, with a contiguous `sequence_number` across all of them. 1.5.5 omitted the three `content_part` / `output_text.done` frames on cross-protocol hops; a client that walks the stream by `type` sees the same text and the same terminal event, and one that asserts the full lifecycle now sees it. Same-protocol (Responses-to-Responses) streams were and are byte-for-byte passthrough.

---

### `cohere`, Cohere Chat API (v2)

**Ingress route:**

```
POST /v2/chat
```

**Auth carrier (ingress):** `Authorization: Bearer <token>`.

**Auth header (egress):** `Authorization: Bearer <key>`.

**Upstream path:** `POST /v2/chat`

**Model selection:** The `"model"` field in the request body.

**SDK wiring (Python):** Use the Cohere v2 client, which issues `POST /v2/chat`:

```python
import cohere

co = cohere.ClientV2(
    api_key="your-busbar-token",
    base_url="http://busbar:8080",
)

response = co.chat(
    model="my-pool",
    messages=[{"role": "user", "content": "Hello"}],
)
```

Busbar resolves the pool, translates if needed, and returns a Cohere-shaped response.

---

### `gemini`: Google Gemini / Gen AI

**Ingress routes:**

```
POST /v1/models/{model}:generateContent
POST /v1/models/{model}:streamGenerateContent
POST /v1beta/models/{model}:generateContent
POST /v1beta/models/{model}:streamGenerateContent
```

Both the stable `/v1/` and the beta `/v1beta/` path prefixes are accepted, served through the same fallback dispatch as every other body-model/path-model protocol (see the note on ingress identification above). Anything under `/v1/models/` or `/v1beta/models/` other than a bare `GET` (which lists models) resolves to Gemini. The Google `google-generativeai` and `google-genai` SDKs use either surface depending on the version and the method called; Busbar accepts both so you do not need to know which one your SDK version issues.

**Auth carrier (ingress):** `x-goog-api-key: <token>` (the header the Gemini SDK sends). Busbar also accepts `Authorization: Bearer` on this route (any of Busbar's carriers validate the same token). With a non-empty `auth.chain`, the value is verified as a Busbar key: not forwarded to Google.

**Auth header (egress to Gemini backend):** `x-goog-api-key: <key>`.

**Upstream path.** Busbar generates `/v1beta/models/{model}:generateContent` for non-streaming requests and `/v1beta/models/{model}:streamGenerateContent?alt=sse` for streaming requests, using the configured `path_base` in place of `/v1beta/models` when present. A fixed provider `path` supplies the path and query in place of the generated URL. Include `alt=sse` in the fixed path when the endpoint requires it for SSE.

**Model selection (path-model):** The model is in the URL path: not in the body. The segment after `/models/` and before the `:action` suffix is the model identifier. See [Body-model vs path-model ingress](#body-model-vs-path-model-ingress) for how Busbar handles this.

**Streaming formats:** Gemini supports two streaming framing modes:
- **SSE (`?alt=sse`)** uses `text/event-stream`. When both the Gemini backend and caller use SSE, Busbar can relay the upstream frames byte-for-byte.
- **JSON-array framing** is the default for `streamGenerateContent` without `?alt=sse`. Busbar serializes the JSON event payloads as array elements, including when a Gemini backend supplies the original SSE stream.

**SDK wiring (Python):**

```python
import google.generativeai as genai

genai.configure(
    api_key="your-busbar-token",
    client_options={"api_endpoint": "http://busbar:8080"},
)

model = genai.GenerativeModel("my-pool")   # pool or model name
response = model.generate_content("Hello")
```

---

### `bedrock`: AWS Bedrock Converse API

**Ingress routes:**

```
POST /model/{model_id}/converse
POST /model/{model_id}/converse-stream
```

**Auth carrier (ingress):** AWS SDKs sign requests with SigV4 (`Authorization: AWS4-HMAC-SHA256 ...`). Busbar supports two tracks for Bedrock ingress depending on the auth chain.

**Track A: Open/passthrough (`auth.chain: []`, with `pools.upstream_credentials: passthrough` or without):** Busbar does not verify the inbound SigV4 signature. Bearer-style carriers (`Authorization: Bearer`, `x-api-key`, `x-goog-api-key`) are the only tokens Busbar's auth middleware reads in these modes. The SigV4 header is forwarded upstream to the Bedrock backend (`pools.upstream_credentials: passthrough`) or ignored entirely (plain `chain: []`). Use this when you want AWS SDK clients to target Busbar as a transparent Bedrock proxy with pooling and failover but without per-key governance controls.

**Track B: With keys (`auth.chain: [keys]`):** inbound `AWS4-HMAC-SHA256` verification is not done by the engine core or by this plane: it is the `kind: auth` plugin `busbar-auth-sigv4`, listed in `auth.chain` alongside `keys`. An operator mints a virtual key with `"issue_aws_credential": true` via `POST /api/v1/admin/keys` (still honoured in 1.6.0); the response returns an `aws_access_key_id` + `aws_secret_access_key` alongside the signed token (both shown once, never again). The Bedrock SDK authenticates with that credential pair, the plugin verifies the signature and body integrity (`x-amz-content-sha256`), and the request is then admitted with the same identity a bearer request would carry, so the key's group limits and pool ACL all apply. No passthrough is required.

**Auth header (egress to Bedrock backend):** Per-request AWS SigV4, computed by Busbar using the credential the lane's `api_key` reference resolves to. The key format is `ACCESS_KEY_ID:SECRET_ACCESS_KEY` (or `ACCESS_KEY_ID:SECRET_ACCESS_KEY:SESSION_TOKEN` for temporary credentials): Busbar splits on up to three colon-separated parts. The region is parsed from the Bedrock `base_url` hostname.

**Upstream paths:** `POST /model/{model}/converse` (non-stream) and `POST /model/{model}/converse-stream` (stream).

**Model selection (path-model):** The model is `{model_id}` in the ingress URL path.

**Wire format:** Bedrock uses a binary `application/vnd.amazon.eventstream` framing for streaming, with real CRC32 checksums. Busbar decodes these frames on the egress path (when a Bedrock backend is the upstream) and re-encodes translated events as valid binary eventstream frames for Bedrock-ingress clients. Non-stream responses use JSON.

**Note on streaming (spec fidelity, 1.6.0):** on the ConverseStream wire a text block begins with its first `contentBlockDelta`; `contentBlockStart` is emitted only for a tool-use block, where it carries the `toolUse` start (id and name). 1.5.5 opened every translated text block with an empty `contentBlockStart`, which the botocore model does not allow; 1.6.0 matches what Bedrock itself sends. A client using the AWS SDK's event iterator sees identical text and identical `contentBlockStop` / `messageStop` / `metadata` frames; only a client that counted `contentBlockStart` frames per text block will notice. Same-protocol (Bedrock-to-Bedrock) streams were and are byte-for-byte passthrough.

**SDK wiring (Python):**

```python
import boto3

bedrock = boto3.client(
    "bedrock-runtime",
    region_name="us-east-1",
    endpoint_url="http://busbar:8080",
)

response = bedrock.converse(
    modelId="my-pool",     # busbar pool or model name
    messages=[{"role": "user", "content": [{"text": "Hello"}]}],
)
```

---

### AG-UI 1.0 and Vercel UI Message Stream

Send JSON to `POST /v1/ag-ui/{pool}` or `POST /v1/ui-message-stream/{pool}` with a caller key in `Authorization: Bearer …`. The path selects the pool and both endpoints stream. Configure its members with one of the six provider protocols. A browser calling across origins needs the CORS responder on the listener, its exact origin, POST, and the request headers `authorization` and `content-type`. Expose `x-vercel-ai-ui-message-stream` when a browser needs to read that response header.

An AG-UI client sends a `RunAgentInput` with `threadId`, `runId` and `messages`. A minimal run looks like this.

```json
{"threadId":"support","runId":"turn-1","messages":[{"id":"m1","role":"user","content":"Hello"}]}
```

The run opens with `RUN_STARTED` and echoes the request IDs. Text, reasoning and tool calls come from model events. The frontend executes its tools and returns the results on the next request. A completed run reports pending tool IDs and available token usage. `RUN_ERROR` signals a failed run. Model calls produce no agent state changes or interrupts. The models plane uses the AG-UI SDK protocol types. [AG-UI 1.0 lifecycle](https://docs.ag-ui.com/spec/1.0/events/lifecycle)

Set the AI SDK chat transport's `api` to the UI Message Stream route. The request carries `messages[].parts`. Text, files, reasoning and completed tool parts enter chat history. Both endpoints accept frontend tool definitions, context entries and shared state. Grounding enters a user turn, with state written as JSON text so that every provider and prompt hook sees it. The UI response is SSE with `x-vercel-ai-ui-message-stream: v1`. It brackets a successful model call with `start-step` and `finish-step`, sends `finish`, then `[DONE]`. A continuation of the last assistant turn reuses its message ID. [Vercel AI SDK stream protocol](https://ai-sdk.dev/docs/ai-sdk-ui/stream-protocol)

Both routes use the pool's normal hook, metering and audit paths. A representable field is translated. Losing an optional field emits a warning and records its path in `AUDIT_DEGRADED`. A malformed request or one whose meaning cannot survive translation receives HTTP 400 before upstream execution. After streaming begins, the caller receives an in-band error.

## Spec fidelity

From 1.6.0, every ingress dialect above is held to the provider's **published, machine-readable**
API specification. Where a third party publishes a suite (the OpenAI and Anthropic SDKs, Cohere's
SDK, Open Responses), that suite judges the plane, run as provided. For the surfaces no third party
judges, the plane's own Rust test `plane-models-plugin/tests/vendor_spec.rs` holds it to the documents
kept verbatim beside it in `plane-models-plugin/tests/vendor_spec/`, each pinned by its SHA-256 so a
verdict cannot move because a provider quietly edited a page: Google's `generativelanguage`
discovery document and its Interactions OpenAPI document, AIP-193 and `google/rpc/code.proto` for
Gemini errors, the botocore model for `bedrock-runtime` (Converse, ConverseStream, the event union
and the exceptions) and Cohere's OpenAPI document. That test is ours, not conformance. Every answer
and stream event the plane writes for a Gemini, Bedrock or Cohere caller, every request it writes to
a Gemini, Bedrock or Cohere far end, and every error body is checked: JSON bodies against the
response schema, each SSE `data:` event and each element of Gemini's JSON-array stream against the
response schema, each Bedrock binary frame (both CRCs checked, `:event-type` and `:content-type`)
against the named event member, each Gemini error against AIP-193 with the `google.rpc.Code` its
status maps to, and each Bedrock error against the exception `x-amzn-errortype` names, sent with
that exception's HTTP status.

The rule when 1.5.5's bytes and the spec disagreed was that the spec wins. Two stream shapes
changed as a result. Both changes apply to cross-protocol hops. Same-protocol Bedrock and
Responses streams retain their native event shapes.

- **Bedrock:** a translated text block no longer opens with an empty `contentBlockStart`; the
  frame is emitted for tool-use blocks only, as Bedrock itself does. See the
  [`bedrock` note on streaming](#bedrock-aws-bedrock-converse-api).
- **Responses:** a translated stream carries `response.content_part.added`,
  `response.output_text.done` and `response.content_part.done` with a contiguous
  `sequence_number`, which 1.5.5 omitted. See the
  [`responses` note on streaming](#responses-openai-responses-api).

One disagreement is resolved the other way, on purpose. Anthropic's published `MessageStreamEvent`
union has no `ping` member, although Anthropic's documentation says `ping` events may occur and
real Anthropic streams carry them. Busbar keeps emitting `event: ping` in translated Anthropic
streams: it is a documented event, an Anthropic client that cannot take it is not an Anthropic
client, and dropping it would make a Busbar-fronted stream less like the real thing rather than
more. Anthropic's stream is therefore read against both of Anthropic's documents: the published
union, plus the two events its streaming guide documents outside it (`ping`, exactly
`{"type":"ping"}`, and `error`, the spec's own `ErrorResponse`), each under its own SSE event name.
Any other event type still fails the published union.

Anything else you observe that differs from what the provider's own endpoint returns on a
same-protocol route is a bug, and on a cross-protocol route is either listed under
[Fields the target protocol cannot express](#fields-the-target-protocol-cannot-express) or a bug.

---

## Operations: more than chat

Since 1.2, chat is one of six operations. Embeddings, moderations, image generation, audio (transcription, speech-to-English translation, and text-to-speech), and rerank all run through the same translation layer, in both directions, errors and usage totals included. A client speaking one protocol can call any operation on a backend speaking another, wherever both sides support it.

There is nothing to configure. A lane or pool serves whichever operations its protocol supports; you call the operation's surface instead of the chat surface, with the same model or pool name.

### Support matrix

| Operation | openai | anthropic | gemini | bedrock | cohere | responses |
|---|---|---|---|---|---|---|
| Chat | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Embeddings | ✓ | n/a | ✓ | ✓ | ✓ | n/a |
| Moderations | ✓ | n/a | n/a | n/a | n/a | n/a |
| Image generation | ✓ | n/a | ✓ | ✓ | n/a | n/a |
| Audio (transcription and speech) | ✓ | n/a | ✓ | n/a | n/a | n/a |
| Rerank | n/a | n/a | n/a | ✓ | ✓ | n/a |

The matrix reads both ways: a checked cell means that protocol speaks the operation as a client dialect (ingress) and as a backend (egress). Any checked ingress can route to any checked egress on the same row; Busbar translates between them.

### Native surfaces per protocol

Each protocol keeps its own real wire surface for each operation, exactly as its SDK sends it:

| Protocol | Operation surfaces |
|---|---|
| openai | `/v1/embeddings`, `/v1/moderations`, `/v1/images/generations`, `/v1/audio/transcriptions` (and `/v1/audio/translations`), `/v1/audio/speech` |
| gemini | `:embedContent` (and `:batchEmbedContents`) for embeddings, `:predict` for images; audio rides `:generateContent`, split by body (`responseModalities: ["AUDIO"]` is text-to-speech, an inline audio part is transcription) |
| bedrock | Converse is chat; `/model/{id}/invoke` multiplexes by body (`textToImageParams` is image generation, `inputText` is embeddings, `query` + `documents` is rerank) |
| cohere | `/v2/embed`, `/v2/rerank` |

### Calling an operation a backend lacks

The `n/a` cells in the matrix are real gaps: some backends do not implement some operations. Calling one anyway (image generation against an Anthropic lane, for example) returns a clean, well-formed 404 in the caller's own protocol dialect. It never crashes, never leaks an upstream error shape, and never affects the lane's health for other traffic. In a pool, a backend without the operation is simply not a candidate for that request.

### OpenAI image routes

Busbar mounts `POST /v1/images/generations` for OpenAI image generation. The OpenAI SDK's edit and
variation methods call `/v1/images/edits` and `/v1/images/variations`, which are outside the plane's
mounted routes.

## Body-model vs path-model ingress

The six provider protocols split into two groups based on where the target model (or pool name) lives in the request:

### Body-model protocols: `openai`, `responses`, `cohere`

The `"model"` field is in the JSON body. Busbar reads it, resolves it, and begins the forwarding pipeline. The `"stream"` intent is also in the body (`"stream": true`).

These three protocols share one ingress implementation (the plane's `exchange::arrive::arrive`, which the kernel calls for every request that no static route claims; it detects the dialect from the path and reads the model from the body). The only difference between them is the protocol name and the shape of their native error envelopes.

### Path-model protocols: `gemini`, `bedrock`, `ag-ui`, `ui-message-stream`

The model and stream intent live in the URL, not the body:

- **Gemini:** `/v1beta/models/{model}:generateContent` (non-stream) vs `/v1beta/models/{model}:streamGenerateContent` (stream). The model and action are packed into the last path segment separated by `:`. The plane's `arrive` takes the whole path and splits the last segment on its last colon.
- **Bedrock:** `/model/{model_id}/converse` vs `/model/{model_id}/converse-stream`. Busbar determines stream intent from which route matched.
- **Browser chat.** The last segment selects the pool on both browser routes. Both request a stream.

Because the body does not carry `"model"` or `"stream"`, Busbar injects them into the parsed body before running the same pool-resolution and forwarding code as body-model protocols. This injection is internal: the upstream never sees it (the injected shim keys are stripped before the egress write).

### `anthropic`, routed by path, handled separately

Anthropic ingress takes its pool-or-model name from the URL (`{name}` in `/{name}/v1/messages`), so like the path-model protocols the model field in the Anthropic body does not drive routing. But it is handled by its own handlers rather than the shared body/path-model code: `ingress::named` for `/{name}/v1/messages` and `ingress::adhoc` for the two-segment ad-hoc form (`/{name}/{model}/v1/messages`).

---

## Cross-protocol translation

When the ingress protocol and the selected lane's egress protocol differ, Busbar translates through a superset intermediate representation (IR). This is the single mechanism that makes "point any SDK at Busbar and reach any backend" work.

### The translation pipeline

**Request translation** (`exchange::attempt::translate_request`):

```
ingress.reader().read_request(body)   →   IrRequest   →   egress.writer().write_request(ir)
```

Steps, in order:

1. The ingress reader parses the request body into an `IrRequest`.
2. If the egress protocol requires `max_tokens` (only Anthropic does) and the IR has none, Busbar applies the lane's `default_max_tokens`, then `pools.limits.default_max_tokens`, then the built-in default of `4096`, in order of precedence.
3. Tool IDs the client echoes back in `tool_result` blocks are decoded from the ingress-native shape to the egress backend's original id, so the backend sees the id it actually issued. (The reverse remap, egress id to ingress-native, runs on the response side.)
4. For a translated chat request, Busbar clamps `n > 1` to one candidate and records the clamp as a degraded control.
5. The `extra` map: which holds unmodeled source-protocol fields like OpenAI's `logprobs` or `logit_bias`, is cleared before writing. This is the structural leak guard: OpenAI-only fields must not reach an Anthropic or Gemini backend, where they would be rejected or silently ignored.
6. The egress writer serializes the IR into the upstream protocol's wire format.
7. Router shim keys are stripped (the Gemini JSON-array flag, and `"stream"` for path-model egress where stream intent is in the URL).
8. The `"model"` field is rewritten to the selected lane's actual model identifier.

(On a same-protocol request, Busbar uses the [passthrough path](#same-protocol-passthrough) with any required request edits.)

**Response translation** (non-streaming):

```
egress.reader().read_response(body)   →   IrResponse   →   ingress.writer().write_response(ir)
```

The upstream response is buffered (up to the configured `request_body_max_bytes`, 32 MiB by default), parsed, and re-serialized in the caller's protocol format. On a cross-protocol hop, the upstream-assigned `id` is stripped and the ingress writer mints a native-format ID; `model` and `created` are preserved as the synthesis anchor.

**Response translation (streaming):** `StreamTranslate` composes the reader and writer event-by-event:

```
while let Some(event) = egress.reader().read_response_events(frame, &mut state) {
    ingress.writer().write_response_event(event)  →  emitted to client
}
```

Busbar reassembles frames that arrive split across TCP chunks, threads per-request `StreamDecodeState` (necessary for protocols like OpenAI whose flat chunk stream requires block-boundary synthesis), and emits the correct framing for the ingress protocol: SSE for the five SSE protocols on ingress (with the `data: [DONE]` terminator for OpenAI), Gemini's JSON-array framing when `?alt=sse` was absent, or binary CRC32-valid eventstream frames for Bedrock-ingress clients.

### Same-protocol passthrough

When ingress and egress protocols and stream framing match, Busbar generally relays the upstream stream bytes as received.

- **Gemini.** When the backend returns SSE and the caller uses `?alt=sse`, the relay can preserve the upstream SSE bytes. For `streamGenerateContent` without `?alt=sse`, Busbar serializes the upstream SSE events' JSON payloads as array elements, retaining JSON fields such as vendor extensions.
- **OpenAI Chat.** Unless the caller sets `stream_options.include_usage` to `true`, Busbar strips the top-level `usage` member from SSE frames that carry choices and suppresses usage-only frames.

If the backend returns a buffered reply to a caller who requested an event stream, Busbar can synthesize the stream from that reply. For Anthropic Messages served by Bedrock's `InvokeModelWithResponseStream`, Busbar unwraps the AWS EventStream frames into Anthropic SSE.

For usage accounting, `StreamTranslate::new_same_proto` still decodes response frames through the reader into IR. The Anthropic path decodes only `message_start`, `message_delta` and `error` frames.

On a same-protocol JSON request, Busbar edits individual members at the byte level. When a pool alias differs from a body-model lane's wire model, Busbar replaces the `model` value and preserves the untouched fields' whitespace and JSON spellings. Other edits include removing internal routing keys, moving model and stream intent out of path-model bodies, and adding `stream_options.include_usage` when the backend needs an explicit usage opt-in. For an Anthropic lane configured with a Vertex path base, Busbar removes `model` and sets `anthropic_version` to `vertex-2023-10-16` even when the caller names the exact wire model. Requests that need no body edits or provider-specific wrapping pass through byte-for-byte.

A `busbar_translations_total{from, to}` Prometheus counter is incremented per cross-protocol hop and is not touched for same-protocol requests.

### Non-2xx cross-protocol responses

Upstream error responses (non-2xx) are **never** relayed verbatim on a cross-protocol hop. The upstream error is parsed, classified, and re-serialized as a native error envelope in the ingress protocol's shape. For example, a `429` from a Gemini backend reaching an OpenAI-ingress client is reshaped into an OpenAI-shaped error with `type: "rate_limit_error"`. The error kind mapping is deterministic (`401` → `authentication_error`, `403` → `permission_error`, `429` → `rate_limit_error`, `503` → `overloaded`, `504` → `timeout`, other 5xx → `api_error`, other 4xx → `invalid_request_error`); each ingress writer renders that kind into its own native envelope (e.g. OpenAI emits `authentication_error` with `code: "invalid_api_key"`).

Same-protocol error responses (`4xx`) are relayed verbatim.

---

## What survives translation and what does not

### What "lossless" means here

Same-protocol passthrough and cross-protocol translation have different guarantees:

- **Same protocol:** native fields do not need conversion through a different wire format. See the [same-protocol note](#same-protocol-note) for byte passthrough, request edits and stream adjustments.
- **Cross protocol:** modeled fields are encoded in the target protocol's native shape where that shape exists. This is not a guarantee that every provider-specific feature survives, or that every backend accepts every translated request.

A parseable response and complete field preservation are separate properties. A response can match your SDK's schema while omitting metadata that the target protocol cannot express. Fields can also be normalized, such as a provider-specific stop reason mapped to the target's enum.

In the **1.6.0 development models plane**, translation records dropped fields and emits diagnostics. Some request combinations cannot be represented safely and are rejected before dispatch, rather than sent as a different request. Consult [Fields the target protocol cannot express](#fields-the-target-protocol-cannot-express) for individual limits, and use a compatible same-protocol backend when the request depends on one of those features. The historical measurements below retain their own version labels; they are not new measurements of the development build.

### Closed in 1.6.0

This section used to be headed "Known gaps in 1.6.0" and published a table of measured defects. **That table is empty.** Every construct it named now either crosses correctly, or has no representation in the target protocol and degrades to the closest valid native form with a `warn!` — the second case is a design limit and lives in [Fields the target protocol cannot express](#fields-the-target-protocol-cannot-express), not here.

The table is kept as an inventory of what closed, because "we fixed it" is worth less than "here is the construct, here is where it crosses, here is the test that proves it".

| Construct | How it crosses now | Proven by |
|---|---|---|
| Non-image attachments: OpenAI `input_audio` / `file`, Responses `input_file`, Anthropic `document`, Bedrock `document` / `video`, Gemini non-image `inlineData` / `fileData`, Cohere tool-result `document` | `IrBlock::Media { kind: Document \| Audio \| Video, source, name, cache_control }`. Every reader populates it and every writer projects it into its own native slot (Gemini `inlineData`/`fileData` takes any mime; Bedrock has `document` and `video`; Anthropic and Responses have `document`/`input_file`; OpenAI Chat has `input_audio` and `file`). Where a target genuinely has no slot — Anthropic has no audio or video content block, Bedrock Converse has no audio block — the attachment is dropped with a `warn!` naming the kind, **never** as an empty text block, which is indistinguishable from having sent nothing | `openai_attachments_survive_the_ir_rather_than_becoming_empty_text`, `attachments_reach_gemini_as_inline_data`, `responses_input_file_survives_the_ir`, `bedrock_document_is_modelled_without_double_emitting`, `cohere_tool_result_document_is_not_stringified`, `gemini_non_image_inline_data_is_not_an_image_block` |
| Anthropic `search_result` blocks | The retrieved passages are entirely text by Anthropic's own schema, so they cross as a `Text` block carrying the passage plus a source/title header, with the provenance attached as an `IrCitation`. The raw block stays parked in the unmodeled-block sentinel, so an Anthropic→Anthropic hop still re-emits the original bytes verbatim | `anthropic_search_result_reaches_a_foreign_client` |
| Citations from **Cohere** | Cohere retains each native citation group and projects each representable document source in order when translating. OpenAI Chat and Responses require a visible answer span and a URL. Gemini can carry source metadata without a span. Bedrock requires associated text, and Anthropic requires a native source locator. Thinking and plan citations stay on the native wire. A cross-protocol stream drops a citation if its visible content part is closed or its position cannot be confirmed. | `cohere_citation_groups_preserve_all_sources_and_keep_private_locators_out_of_visible_text`, `cohere_source_only_groups_reach_targets_that_accept_unanchored_metadata`, `cohere_citation_stream_binds_only_to_the_matching_visible_part` |
| Streaming citation deltas toward OpenAI, Cohere **and Bedrock** clients | All three emit natively: OpenAI `choices[].delta.annotations`, Cohere `citation-start`, Bedrock `contentBlockDelta.delta.citation`. The Bedrock writer declares `max_citations_per_delta() == Some(1)` so a multi-citation delta is fanned out into one frame each rather than serialized as an array its union decoder rejects. Its BUFFERED twin landed with it — a cited text block becomes a Converse `citationsContent` block — because closing only the streaming half would have left the same asymmetry inverted: sources when you stream, none when you do not. An uncited text block keeps the plain `{"text": …}` shape, so no ordinary response is reshaped | `streamed_citations_reach_openai_and_cohere_clients`, `streamed_citations_reach_a_bedrock_client`, `buffered_citations_reach_a_bedrock_client`, `bedrock_uncited_text_keeps_the_plain_shape`, `bedrock_citation_omits_a_location_it_cannot_honestly_fill` |
| Usage **sub-buckets**, buffered **and streaming** | `IrUsageDetail { reasoning_tokens, cache_creation_5m_input_tokens, cache_creation_1h_input_tokens, search_units }`. Every field is a SLICE of a total in `IrUsage`, never an addition, so carrying a bucket can never change what busbar bills. Read from OpenAI `completion_tokens_details`, Responses `output_tokens_details`, Gemini `thoughtsTokenCount`, Anthropic `usage.cache_creation.ephemeral_{5m,1h}_input_tokens` and Cohere `billed_units.search_units` — on the terminal STREAM frame as well as the buffered body, so the same request no longer reports a breakdown at `stream: false` and a hard `0` at `stream: true` | `openai_reasoning_tokens_reach_the_ir`, `responses_reasoning_tokens_are_not_zeroed`, `gemini_thoughts_token_count_is_the_reasoning_sub_bucket`, `anthropic_cache_tier_split_survives_the_ir`, `cohere_search_units_reach_the_ir`, `streamed_usage_sub_buckets_are_not_zeroed`, `streamed_anthropic_cache_tiers_survive`, `streamed_cohere_search_units_survive` |
| Gemini `groundingMetadata` | A Google-Search-grounded answer puts its sources in `groundingMetadata` (`groundingChunks[]` + `groundingSupports[]`). Busbar reads sources from both `groundingMetadata` and the older `citationMetadata` into `IrCitation`s. Grounding sources enter the IR even when Google omits support spans and can reach clients such as OpenAI and Cohere. Anthropic web-search citations require an opaque `encrypted_index` that Gemini does not supply, so Anthropic clients receive the answer text with those citations omitted | `gemini_grounding_metadata_reaches_a_foreign_client`, `gemini_grounding_chunks_cross_without_support_spans` |
| Request knobs that ride the `extra` map | Still cleared at the seam — that is correct for a field with no analog — but **every** key is now named in one `warn!` before the clear, sorted and greppable, with `cachedContent` and `messages[].name` additionally getting their own line naming the specific consequence. No key leaves silently | `ir/variant.rs` `prepare_for_egress`; `cross_protocol_extra_tests.rs` |
| Cohere assistant `tool_plan` | Read as an `IrBlock::Thinking`, not prepended to the assistant turn, and re-emitted into Cohere's native `message.tool_plan` slot. The model's internal plan can no longer surface to the end user as the first paragraph of the answer | `cohere_tool_plan_is_reasoning_not_visible_text` |
| `tools[].strict` | First-class on `IrTool` and carried per function tool by OpenAI Chat, Responses, Anthropic and Bedrock. Gemini drops it, and Cohere can carry a shared value in its request-level `strict_tools` flag. See the cannot-express table below for the drop behavior | `tool_strict_crosses_the_openai_responses_pair`, `ant05_tool_strict_is_written`, `bed08_output_config_and_tool_strict_map_both_ways`, `coh12_all_strict_foreign_tools_render_as_strict_tools` |
| `messages[].name` | No protocol other than OpenAI Chat models a participant name, so this is a target-protocol limit (see the cannot-express table). It survives the model splice on a same-protocol pool-alias route. A cross-protocol drop emits a `warn!` naming it in the caller's own vocabulary | `openai_message_name_survives_a_same_protocol_reserialize` |
| Response-side provider metadata: Gemini `safetyRatings`, Bedrock guardrail `trace` | These genuinely cannot cross (see the cannot-express table) — a guardrail assessment is an AWS account artifact and a harm-category rating uses Google's own vocabulary, and no target protocol has a field of that shape. What changed is that the drop is now **signalled**: the cross-protocol response seam names the fields present in the upstream body before they are discarded | `codec::dialect::drop_untranslatable_response_metadata`, called from the response seam in `exchange/reply/whole.rs` |

**The standing rule this section now enforces:** a construct either crosses, or it is not carried, and a construct that is not carried ends in exactly one of three outcomes: (1) dropped with a `warn!` that names it; (2) dropped with a `warn!` and recorded as a degraded-control row; or (3) refused with a 400 because dropping it would make the far end bill what the request declined (see the cannot-express table below). No field leaves silently. If you find one, it is a bug — please file it.

### Always preserved

These fields survive a cross-protocol hop because they are first-class in the IR:

| Field | IR representation |
|---|---|
| `system` prompt | `IrRequest.system` |
| Messages (user / assistant / tool turns) | `IrRequest.messages: Vec<IrMessage>` |
| Text blocks | `IrBlock::Text { text, cache_control, citations }` |
| Thinking / extended-thinking blocks | `IrBlock::Thinking { text, signature, redacted, cache_control }`. `redacted: true` means `text` holds opaque provider-encrypted bytes, not plaintext |
| Tool definitions | `IrRequest.tools`: `IrTool { name, description, input_schema }` |
| Tool-use and tool-result blocks | `IrBlock::ToolUse`, `IrBlock::ToolResult`. A Gemini `functionResponse.response` must be an object, so a plain result rides in an `{"output": ...}` envelope: a lone `output` that is a string, number, boolean or array reaches every other dialect as the result itself (`"Sunny."`, not `{"output":"Sunny."}`), and the Gemini writer wraps a foreign text result the same way. Any other response object reaches the other dialect as its JSON text |
| Image blocks | `IrBlock::Image { source: IrImageSource, detail, cache_control }` (media type and data live in `IrImageSource::Base64 { media_type, data }`). `detail` (`low` / `high`) crosses the OpenAI Chat, Responses and Cohere trio; `auto` is every dialect's default and reads as no detail, so a Responses image (whose `detail` the API requires) reaches OpenAI Chat and Cohere without one, and a Responses far end is sent `detail: "auto"` for an image that states none |
| Document / audio / video attachments | `IrBlock::Media { kind: IrMediaKind, source: IrImageSource, name, cache_control }` — the same typed source carrier `Image` uses. Projected into each target's native slot; dropped with a `warn!` naming the kind only where the target has no slot at all (Anthropic and Bedrock have no audio block; Bedrock and OpenAI Chat have no video/document-audio pairing respectively) |
| Prompt-cache breakpoints (`cache_control`) | First-class on text, tool-use, tool-result, **thinking, and image** blocks: an Anthropic cache breakpoint survives a same-protocol model rewrite |
| Structured output (`response_format` / `responseSchema`) | `IrRequest.response_format`, mapped into **each backend's native shape** (OpenAI `json_schema`, Cohere `json_object`, Gemini `responseMimeType`/`responseSchema`), never forwarded in a foreign shape the backend rejects |
| Stop reason (`finish_reason` / `stop_reason` / `finishReason`) | Normalized to a **valid member of each protocol's enum** on egress: an unknown/foreign reason degrades to that protocol's SDK-safe value rather than leaking an off-enum string the client can't parse |
| `max_tokens` | `IrRequest.max_tokens` |
| `temperature` | `IrRequest.temperature: f64` (not f32, no lossy round-trip) |
| `top_p`, `top_k` | `IrRequest.top_p`, `IrRequest.top_k` |
| `stop` sequences | `IrRequest.stop: Vec<String>` |
| `stream` flag | `IrRequest.stream` |
| `n` (multiple completions) | OpenAI Chat `n` and Gemini `generationConfig.candidateCount` map to `IrRequest.n`. Every translated chat route clamps counts above one to one and records a degraded control, because the response IR carries a single candidate. Same-protocol passthrough retains the native count |
| `frequency_penalty`, `presence_penalty`, `seed` | First-class IR fields; survive cross-protocol hops (dropped with `warn!` where the target protocol has no analog) |
| Grounding/web-search citations | `IrCitation` (with `raw` escape hatch for byte-exact Anthropic re-emit). All six protocols have citation mappings, streaming included: Anthropic `citations_delta`, Gemini `citationMetadata` **and `groundingMetadata`**, Cohere `message.citations` / `citation-start`, OpenAI and Responses `annotations`, Bedrock `citationsContent` (buffered) and `contentBlockDelta.delta.citation` (streaming). A citation can cross without a location where the target allows it. Anthropic omits web-search citations that lack its required `encrypted_index`, including Gemini grounding sources |
| Serving model name | `IrResponse.model` (so pooled cross-protocol responses report which model served) |
| Token usage | `IrUsage` (input/output tokens plus cache-creation and cache-read, with input-usage backfill on streams that only report it at message start) |
| Usage **sub-buckets** | `IrUsageDetail { reasoning_tokens, cache_creation_5m_input_tokens, cache_creation_1h_input_tokens, search_units }` — attribution only, never added to a total, so carrying a bucket cannot change what busbar bills. Carried on the buffered **and** streaming paths |
| `tools[].strict` | `IrTool.strict`, carried per function tool by OpenAI Chat, Responses, Anthropic and Bedrock (`toolSpec.strict`). Cohere can carry a shared value as `strict_tools`, and Gemini drops the flag. The Responses API requires the member, so a Responses far end is sent `strict: null` (its own default) for a tool whose caller stated none |

**Usage-token cross-protocol nuance (Anthropic/Bedrock → OpenAI/Gemini/Responses):** Anthropic and Bedrock responses carry a separate `cache_creation` token bucket that has no equivalent field in the OpenAI, Gemini, or Responses wire shapes. When such a response is translated to one of those protocols, the reported `prompt_tokens` / `input_tokens` total *includes* cache-creation tokens (so billing is complete), but the `cached_tokens` sub-field reflects only cache-read tokens, because the target wire shape has no cache-creation bucket to place them in. Billing is unaffected (all consumed tokens are counted); only the sub-field breakdown differs.

### Fields the target protocol cannot express

The table shows which fields carry across protocols, which use an approximation and which are omitted. Translation can change behavior even when the backend accepts the request and the client parses the response. For native routes, see [Same-protocol note](#same-protocol-note).

The tables below were **measured, not asserted**: each field was sent through Busbar to a same-protocol and a cross-protocol backend against a capture mock, and the egress wire bodies were diffed. **That measurement was made against 1.2.0 and has not been re-run since**, so on 1.6.0 read these rows as the engine's documented intent rather than a fresh reading. A 1.6.0 re-measurement is outstanding; the rows will carry its version and date when it lands. The most recent audit of the translation path (1.6.0, by code read plus an executed read/write round trip per protocol) is what produced [Closed in 1.6.0](#closed-in-160) above.

The models plane translates fields the target can represent. When an optional field has no representation, the reader or writer records the dropped path, emits a warning and supplies the path to the degraded audit record. When a request cannot be represented safely, the plane refuses it with HTTP 400. A provider-specific field can be omitted when the request crosses the IR or when the target writer has no corresponding field.

| Sent by | Field | Cross-protocol fate | What changes |
|---|---|---|---|
| AG-UI | Activity history, `resume`, unresolved provider file handles, unknown minor-version fields, message and tool annotations | Warn and record the dropped path | Activity and resume have no model action. Opaque file handles cannot be resolved across a pool. `forwardedProps` is accepted as opaque frontend data. |
| AG-UI | Unsupported protocol major, malformed known fields, invalid JSON tool arguments | HTTP 400 | The model receives no translated request. |
| UI Message Stream | Extra body keys, source and custom data parts in history | Warn and record the dropped path | Presentation-only history is omitted. Incomplete tool or approval states that cannot be replayed are refused with 400. |
| Model answer to either caller | Logprobs and stop detail | Warn and record the dropped path | AG-UI also drops finish reasons outside its run outcomes. UI streams map the coarse finish reason and drop usage with audit. The meter still uses the provider's IR usage. |
| OpenAI | `logprobs`, `top_logprobs` | **carried to Gemini** (`responseLogprobs`/`logprobs`), and the response data comes back in the caller's shape, streaming included; dropped toward backends with no logprobs concept (Anthropic, Bedrock; Cohere carries `logprobs` but has no `top_logprobs`), each drop with a `warn!` and recorded as a degraded control | per-token probabilities work across the OpenAI/Gemini pair |
| OpenAI | `logit_bias` | dropped at seam | token steering unavailable (token IDs are tokenizer-specific anyway) |
| OpenAI | `store`, `metadata`, `service_tier` | carried where the target has the field (`store` to Gemini and Responses; `metadata` to Responses, Gemini `labels` and Bedrock `requestMetadata`; `service_tier` to Anthropic and Responses); dropped at seam elsewhere (recorded as a degraded control) | bookkeeping and tier hints reach only the targets that model them |
| OpenAI | `stream_options` | honoured by Busbar, not forwarded: the caller's stream states usage as `include_usage` asks, and each far end is asked for its usage in its own dialect | nothing changes for the caller (the cross-dialect table's `cx_stream_options` case holds it) |
| OpenAI | `seed`, `frequency_penalty`, `presence_penalty` | IR-carried; dropped by targets without the knob (e.g. Anthropic) | sampling reproducibility/penalties unavailable on that backend |
| Anthropic | `top_k` | IR-carried; dropped by targets without the knob (e.g. OpenAI) | top-k sampling unavailable on that backend |
| Anthropic, OpenAI, Gemini, Bedrock, Cohere | stop sequences (`stop_sequences` / `stop` / `stopSequences`) | IR-carried; dropped toward Responses, whose API has no stop parameter (with `warn!`, recorded as a degraded control) | generation is not cut at the sequence on that backend; trim the answer client-side |
| Anthropic | `thinking.budget_tokens` | **carried when the target lane declares `reasoning: true`** (straight number copy to Gemini `thinkingBudget`; bucketized to OpenAI effort words) | thinking budgets cross protocols, gated by operator config |
| Anthropic | `metadata.user_id`, `service_tier` | carried to OpenAI and Responses (`user`, `service_tier`); dropped at seam elsewhere (recorded as a degraded control) | end-user attribution and tier hints reach only the OpenAI dialects |
| Gemini | `safetySettings` | dropped at seam | the target backend applies its own safety defaults; Gemini harm categories mean nothing elsewhere |
| Gemini | `cachedContent` | dropped at seam | the cache reference only exists at Google; the full prompt is reprocessed |
| Gemini | `thinkingConfig.thinkingBudget` | **carried when the target lane declares `reasoning: true`** (number copy to Anthropic; effort word to OpenAI; `-1` dynamic projects as medium) | thinking budgets cross protocols, gated by operator config |
| Gemini | other unmodeled `generationConfig` sub-fields | dropped at seam | provider-specific generation tweaks lost (`responseSchema`/`responseMimeType` are NOT in this list; structured output is IR-mapped) |
| Gemini | `labels` | carried to Bedrock `requestMetadata` and to the OpenAI dialects' `metadata`; dropped at seam elsewhere (recorded as a degraded control) | billing labels reach only the targets that model request metadata |
| Cohere | `documents` | carried as `text/plain` document attachments at the start of the first user turn (Anthropic `document`, OpenAI `file`, Responses `input_file`, Gemini `inlineData`, Bedrock `document`) | the grounding passages reach the backend and the backend applies its own citation behavior |
| Cohere | `citation_options`, `safety_mode` | dropped at seam | citations and safety mode fall back to backend defaults |
| Bedrock | `guardrailConfig` | dropped at seam | guardrails are AWS account resources; no other backend can apply one |
| Bedrock | `additionalModelRequestFields`, `performanceConfig`, `promptVariables` | dropped at seam (recorded as a degraded control), but for `additionalModelRequestFields.top_k`, which is carried as the target's own top-k (Anthropic `top_k`, Gemini `topK`, Cohere `k`) | model-specific escape hatches lost |
| Responses | `previous_response_id` | dropped at seam | conversation state lives at OpenAI; a foreign backend answers without that context |
| OpenAI, Responses | `prompt_cache_options` (`ttl`, `mode: implicit`, `comparison_response_id`), `prompt_cache_retention`, `prompt_cache_breakpoint` | dropped at seam (with `warn!`, recorded as a degraded control); **refused** with a 400 when the request sets `prompt_cache_options.prewarm: true` or `prompt_cache_options.mode: explicit` | the far end caches by its own defaults, and the reply is billed only on the cache counts that far end reports. The two opt-outs are refused because dropping them would make the far end bill what the request declined: generated output (prewarm), or an implicit cache write (explicit mode). On a same-protocol OpenAI or Responses route every spec-valid control reaches the upstream unchanged, except a 12h lifetime on a model without `responses_cache_ttl` (see the providers reference), which is refused because it could only be billed at the aggregate cache-write rate |
| Responses | `reasoning.effort` | **carried when the target lane declares `reasoning: true`** (to Anthropic/Gemini thinking budgets via the effort table); dropped with a warn otherwise | reasoning strength crosses protocols, gated by operator config |
| Responses | `store`, `metadata` | carried where the target has the field (`store` to OpenAI Chat and Gemini, `metadata` to OpenAI Chat, Gemini `labels` and Bedrock `requestMetadata`) | storage preference and bookkeeping reach the targets that model them |
| Responses | `truncation`, `include` | dropped at seam, except that `include: ["message.output_text.logprobs"]` is mapped to a logprobs request where the target supports it | provider-specific truncation and output inclusion settings are lost |
| OpenAI | `messages[].name` | dropped at seam (with `warn!`) | no other protocol frames a turn as anything but (role, content), so a multi-speaker transcript reaches the backend without its speaker labels. The field's bytes survive a same-protocol pool alias's model splice |
| OpenAI, Responses | `tools[].strict` | carried per function tool to OpenAI Chat, Responses, Anthropic and Bedrock (`toolSpec.strict`). Gemini drops the flag with a `warn!` naming the affected tools. Cohere sets request-level `strict_tools` only when every sent tool specifies the same value and warns when it drops a supplied flag | validate tool arguments on routes that drop the strict flag |
| Gemini | `safetyRatings` (response side) | dropped at the response seam (with `warn!`) | harm-category ratings use Google's own category and probability vocabulary; no target protocol has a field of that shape. `promptFeedback.blockReason` **is** mapped to a stop reason, so a blocked prompt still reads as blocked. `groundingMetadata` is carried where the client protocol can represent the citations |
| Bedrock | guardrail `trace` (response side) | dropped at the response seam (with `warn!`) | a guardrail assessment is an AWS account artifact with no cross-vendor shape. If the trace is compliance evidence, route to a same-protocol Bedrock lane, where the upstream body reaches the client verbatim |

Some fields that LOOK protocol-specific actually have an exact analog on the other side, so Busbar carries them instead of dropping them (measured, both directions): OpenAI `user` travels as Anthropic `metadata.user_id` (the same end-user identifier), OpenAI `parallel_tool_calls` travels as Anthropic `tool_choice.disable_parallel_tool_use` (the same switch, inverted), **the reasoning ask crosses all three protocols that model it** (`reasoning_effort` / `thinking.budget_tokens` / `thinkingBudget`, converted through a configurable effort table and gated by the per-lane `reasoning` capability flag; see the [configuration reference](https://getbusbar.com/docs/configuration/#cross-protocol-reasoning-reasoning)), and **logprobs cross the OpenAI/Gemini pair in full**: the ask (`logprobs`/`top_logprobs` ↔ `generationConfig.responseLogprobs`/`logprobs`) travels one way and the per-token data (`choices[].logprobs.content[]` ↔ `candidates[].logprobsResult`) travels back, buffered and streaming. Cohere's logprobs stay same-protocol-only: its wire shape carries bare token IDs under Cohere's own tokenizer, which cannot honestly fill another protocol's token-string shape. Anthropic egress drops a generic OpenAI `metadata` object because its metadata only holds `user_id`.

Inline Cohere grounding passages in `documents` cross as text attachments. Use a same-protocol backend when a request depends on provider-specific references or settings such as Gemini's `cachedContent` or `safetySettings`, Bedrock's `guardrailConfig`, Cohere's `citation_options` or Responses' `previous_response_id`. Pin the pool or use `exclusions` or direct routing to select that backend. Translated requests can still run when the target omits an unsupported sampling control such as `logit_bias`, `top_k` or `seed`.

Also note: **protocol-specific identifiers** are replaced, not leaked. The upstream's `id` is swapped for an ingress-native minted ID on cross-protocol responses, so Anthropic `msg_...` IDs never appear in OpenAI-shaped responses. That is translation working, not loss.

### The `extra` map

Fields that the ingress reader encounters but does not model as first-class IR fields are stored in `IrRequest.extra` (a passthrough JSON map). On a same-protocol passthrough they reach the upstream unchanged. On a cross-protocol hop, `extra` is cleared in its entirety before the egress write (the same step that drops `logprobs` and `logit_bias`): intentionally, so source-protocol-specific fields never reach a backend that rejects unknown fields.

### Same-protocol note

The request body stays byte-for-byte when it needs no edit or provider-specific wrapping. Pool aliases splice the model into the existing JSON, and provider-specific options can require additional edits. Native streams generally keep their original bytes when framing matches. Gemini JSON-array framing, OpenAI Chat usage filtering and transport adaptations can change what the client receives. See [Same-protocol passthrough](#same-protocol-passthrough).

---

## Worked example: OpenAI SDK calling Anthropic Claude

**Scenario:** Your application uses the OpenAI Python SDK. You want to route requests to Claude through Busbar using the OpenAI Chat Completions wire format on ingress, while the backend speaks the Anthropic Messages protocol.

### 1. Configure Busbar

```yaml
# config.yaml
listen: "0.0.0.0:8080"

identity-providers:
  admin-tokens: { module: admin-tokens, token: { env: BUSBAR_ADMIN_TOKEN } }

auth:
  chain: [keys]        # callers present minted signed keys
  admin_auth: [admin-tokens]           # a bare PROVIDER NAME (defined above)

providers:
  anthropic:
    api_key: { env: ANTHROPIC_KEY }

models:
  claude-sonnet:
    provider: anthropic
    max_concurrent: 20
    default_max_tokens: 4096

pools:
  fast:
    members:
      - model: claude-sonnet
        weight: 1
```

Start Busbar in the first terminal and leave it running.

```bash
export BUSBAR_ADMIN_TOKEN=my-admin-token
export ANTHROPIC_KEY=sk-ant-...
BUSBAR_CONFIG=./config.yaml ./busbar
```

### 2. Mint a caller key

Once Busbar is listening, open a second terminal and set the same admin token. The key creation response returns the signed caller token once.

```bash
BUSBAR_ADMIN_TOKEN=my-admin-token
BUSBAR_TOKEN=$(curl -s -X POST http://127.0.0.1:8081/api/v1/admin/keys \
  -H "Authorization: Bearer $BUSBAR_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"local-dev"}' | jq -r .token)
export BUSBAR_TOKEN
```

### 3. Call it with the OpenAI SDK

Save the example as `call_busbar.py` and run `python3 call_busbar.py` in the second terminal so Python inherits `BUSBAR_TOKEN`.

```python
import os
from openai import OpenAI

client = OpenAI(
    api_key=os.environ["BUSBAR_TOKEN"],   # your minted busbar key, not an OpenAI key
    base_url="http://localhost:8080/v1",
)

response = client.chat.completions.create(
    model="fast",               # the busbar pool name
    messages=[
        {"role": "user", "content": "What is the capital of France?"},
    ],
)

print(response.choices[0].message.content)
```

### What happens on the wire

1. The OpenAI SDK issues `POST http://localhost:8080/v1/chat/completions` with body:

   ```json
   {
     "model": "fast",
     "messages": [{"role": "user", "content": "What is the capital of France?"}]
   }
   ```

2. Busbar's auth middleware reads `Authorization: Bearer <token>`, verifies the signed key (signature + expiry + denylist), and admits the request.

3. The plane's `arrive` step (`exchange::arrive::arrive`) reads `"model": "fast"` from the body, resolves `fast` against the pool table, and picks `claude-sonnet` via SWRR.

4. `claude-sonnet` maps to the `anthropic` provider (egress protocol `anthropic`). Ingress protocol is `openai`. They differ: translation runs.

5. `exchange::attempt::translate_request`:
   - The OpenAI reader parses the body into an `IrRequest` with one user message and `stream: false`.
   - No `max_tokens` in the IR. Anthropic `requires_max_tokens()` returns `true`. The lane's `default_max_tokens: 4096` is injected → `IrRequest.max_tokens = Some(4096)`.
   - The Anthropic writer serializes to (with `"model"` rewritten to the lane's actual model):

     ```json
     {
       "model": "<lane model>",
       "max_tokens": 4096,
       "messages": [{"role": "user", "content": "What is the capital of France?"}]
     }
     ```

6. Busbar issues `POST https://api.anthropic.com/v1/messages` with `x-api-key: sk-ant-...` and the translated body.

7. Anthropic returns a Messages-format response:

   ```json
   {
     "id": "msg_01XFDUDYJgAACzvnptvVoYEL",
     "type": "message",
     "role": "assistant",
     "content": [{"type": "text", "text": "Paris."}],
     "model": "<anthropic model>",
     "stop_reason": "end_turn",
     "usage": {"input_tokens": 14, "output_tokens": 5}
   }
   ```

8. Response translation runs (`anthropic` → `openai`):
   - The upstream `id` (`msg_01XFD...`) is stripped; Busbar mints an OpenAI-format ID. `model` and `created` are preserved.
   - The Anthropic reader parses to an `IrResponse` carrying the text block, `stop_reason: "end_turn"`, and usage `{input: 14, output: 5}`.
   - The OpenAI writer serializes to a `chat.completion` object:

     ```json
     {
       "id": "chatcmpl-<busbar-minted>",
       "object": "chat.completion",
       "created": 1718000000,
       "model": "<anthropic model>",
       "choices": [{
         "index": 0,
         "message": {"role": "assistant", "content": "Paris."},
         "finish_reason": "stop"
       }],
       "usage": {"prompt_tokens": 14, "completion_tokens": 5, "total_tokens": 19}
     }
     ```

9. The OpenAI SDK receives a response it considers valid OpenAI Chat Completions output. `response.choices[0].message.content` is `"Paris."`. The SDK is unaware that Anthropic served it.

---

## Worked example: Anthropic SDK calling a Gemini backend

**Scenario:** Your application uses the Anthropic Python SDK. You want to route some requests to a Gemini backend (for cost or capability reasons) without changing any application code.

### 1. Configure Busbar

```yaml
providers:
  anthropic:
    api_key: { env: ANTHROPIC_KEY }
  gemini:
    api_key: { env: GEMINI_KEY }

models:
  claude-sonnet:
    provider: anthropic
    max_concurrent: 20
    default_max_tokens: 4096
  gemini-flash:
    provider: gemini
    max_concurrent: 30
    default_max_tokens: 4096

pools:
  smart:
    members:
      - model: claude-sonnet
        weight: 3
      - model: gemini-flash
        weight: 1
```

### 2. Call it with the Anthropic SDK

```python
import anthropic

client = anthropic.Anthropic(
    api_key="my-busbar-token",
    base_url="http://localhost:8080/smart",   # {name} = the pool
)

message = client.messages.create(
    model="ignored",   # overridden by busbar
    max_tokens=512,
    messages=[{"role": "user", "content": "Summarize the water cycle in two sentences."}],
)

print(message.content[0].text)
```

When SWRR selects the `gemini-flash` lane (roughly a quarter of the time at these weights), the request is an `anthropic`-ingress → `gemini`-egress translation:

- The Anthropic reader parses the body, including `max_tokens: 512` (caller-supplied, so no injection needed).
- The Gemini writer serializes to the Gemini `generateContent` shape, mapping the messages array and the user's `max_tokens` to Gemini's `generationConfig.maxOutputTokens`.
- Busbar constructs the upstream URL `POST <gemini base_url>/v1beta/models/<lane model>:generateContent` with `x-goog-api-key: <GEMINI_KEY>`.
- Gemini responds in its own format; the Gemini reader parses it; the Anthropic writer produces an Anthropic Messages response. The Anthropic SDK receives it and sees a valid `Message` object. `message.content[0].text` holds the response.

When SWRR selects the `claude-sonnet` lane, both sides use Anthropic Messages. The example sends `model="ignored"`, so Busbar splices the lane's wire model into that JSON field and leaves the rest of the body intact. It also sets the upstream `x-api-key` header. For this lane, a request that already names the exact wire model and needs no other edits keeps its original body bytes.

The application code is identical in both cases.

---

## Protocol compatibility matrix

The chat IR connects all eight callers to the six provider protocols. Each translated pair follows the field rules above.

| Ingress ↓ / Egress → | `anthropic` | `openai` | `gemini` | `bedrock` | `responses` | `cohere` |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| `anthropic` | passthrough | translated | translated | translated | translated | translated |
| `openai` | translated | passthrough | translated | translated | translated | translated |
| `gemini` | translated | translated | passthrough | translated | translated | translated |
| `bedrock` | translated | translated | translated | passthrough | translated | translated |
| `responses` | translated | translated | translated | translated | passthrough | translated |
| `cohere` | translated | translated | translated | translated | translated | passthrough |
| `ag-ui` | translated | translated | translated | translated | translated | translated |
| `ui-message-stream` | translated | translated | translated | translated | translated | translated |

"Passthrough" keeps the native protocol while allowing request splices and response adjustments such as Gemini JSON-array framing, OpenAI Chat usage filtering and transport adaptations. Busbar still reads response usage on this path. See [Same-protocol passthrough](#same-protocol-passthrough). "Translated" means Busbar converts the request and response through the IR to each side's wire format.

A heterogeneous pool (members spanning more than one egress protocol) emits a warning at startup. The warning is informational, the pool works, but tells you that some requests through it will translate and some will not, depending on which lane SWRR picks.

---

## Quick reference: routes and SDK swap

| Protocol | Ingress route(s) | SDK config, change `base_url` to | Auth header sent by SDK |
|---|---|---|---|
| `anthropic` | `POST /{name}/v1/messages` | `http://busbar:8080/<pool-or-model>` | `x-api-key` or `Authorization: Bearer` |
| `openai` | `POST /v1/chat/completions` | `http://busbar:8080/v1` | `Authorization: Bearer` |
| `responses` | `POST /v1/responses` | `http://busbar:8080/v1` | `Authorization: Bearer` |
| `cohere` | `POST /v2/chat` | `http://busbar:8080` | `Authorization: Bearer` |
| `gemini` | `POST /v1[beta]/models/{model}:generateContent`, `POST /v1[beta]/models/{model}:streamGenerateContent` | `http://busbar:8080` (via `api_endpoint`) | `x-goog-api-key` |
| `bedrock` | `POST /model/{model_id}/converse[-stream]` | `http://busbar:8080` (via `endpoint_url`) | SigV4, with keys: minted `aws_access_key_id`/`aws_secret_access_key` (verified by Busbar); open mode: `auth.chain: []` (+ `pools.upstream_credentials: passthrough` to forward creds) |
| `ag-ui` | `POST /v1/ag-ui/{pool}` | AG-UI run endpoint | Bearer caller key |
| `ui-message-stream` | `POST /v1/ui-message-stream/{pool}` | useChat transport `api` | Bearer caller key |
