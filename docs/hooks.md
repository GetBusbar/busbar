# Hooks: your logic on the request path

Hooks let your policy inspect, steer, or rewrite a request or response at the transport boundary (`transport <-> hook <-> plane <-> hook <-> transport`). A **tap** (the default) observes off-path without deciding; a **gate** (`kind: gate`) runs inline and can block, restrict, order, or rewrite traffic. Busbar bounds hook execution and fails closed (`on_error: reject`) by default for every gate. Use explicit `on_error: nothing` / `pass` only for optional non-security gates that may proceed unchanged when a hook fails.

When a rewrite fails and `on_error` names a fallback hook, core sends the fallback
the original request projection, subject to that hook's content grants. Partial or
malformed rewrite output is never forwarded. This release writes no record of which
hook was sent content; a hook that needs such a trail keeps its own. A fallback rejection
refuses the request, while an abstention preserves the original body. If every
fallback fails, the chain's configured terminal applies.

A hook is a **`kind: hook` plugin**: the same signed-tarball, in-process plugin ABI that store, secret, and auth plugins use. There is no other hook transport. Out-of-process isolation is available through a hook plugin that forwards each per-request hook call to an operator-run service. Write a hook once and it runs against all six LLM protocols and every provider, with failover and circuit breaking underneath it, in one hop.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 340" role="img" aria-label="A gate controls execution; a tap observes it. Taps run at their configured stages. The diagram shows a response-stage tap." style="width:100%;height:auto;font-family:ui-sans-serif,system-ui,sans-serif">
<title>A gate controls execution; a tap observes it</title><defs><marker id="hook-path-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10 Z" fill="#a3e635"/></marker></defs>
<rect width="960" height="340" rx="12" fill="#111a2e"/><text x="32" y="38" fill="#e6edf7" font-size="20" font-weight="700">A gate controls execution; a tap observes it</text>
<rect x="32.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="130.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Request</text>
<text x="130.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Caller and grant</text>
<text x="130.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Permitted input</text>
<path d="M234.0 130 H258.0" stroke="#a3e635" stroke-width="2" marker-end="url(#hook-path-arrow)"/>
<rect x="265.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#a3e635" stroke-width="2"/>
<text x="363.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Gate</text>
<text x="363.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Inspect · restrict</text>
<text x="363.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Order · rewrite</text>
<path d="M467.0 130 H491.0" stroke="#a3e635" stroke-width="2" marker-end="url(#hook-path-arrow)"/>
<rect x="498.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="596.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Dispatch</text>
<text x="596.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Eligible upstream</text>
<text x="596.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Within policy</text>
<path d="M700.0 130 H724.0" stroke="#a3e635" stroke-width="2" marker-end="url(#hook-path-arrow)"/>
<rect x="731.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="829.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Tap</text>
<text x="829.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Observe stage</text>
<text x="829.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">No reply required</text>
<path d="M363.5 184 V226" stroke="#f87171" stroke-width="2"/><rect x="218.5" y="226" width="290" height="54" rx="8" fill="#271e2a" stroke="#f87171"/><text x="363.5" y="259" text-anchor="middle" fill="#fca5a5" font-size="15" font-weight="600">Reject: no upstream dispatch</text>
<text x="32" y="318" fill="#94a3b8" font-size="14">Taps run at their configured stages. The diagram shows a response-stage tap.</text></svg>

## What ships and what connects

| Category | Examples | What to expect |
| --- | --- | --- |
| First-party hook modules | Ordering strategies, forwarding hooks and the [guardrails plugin](#the-guardrails-plugin-160) | Install the matching artifact and configure its documented actions |
| Custom plugin examples | PHI, audit and smart-router examples | Source examples to build and qualify; not shipped PII detectors (packaged PII detection is the guardrails plugin) |
| External policy services | An HTTPS service called through a forwarding hook plugin | Connectivity does not establish detector coverage or policy correctness |
| Provider-native controls | Bedrock guardrail configuration, Gemini safety settings | Provider and protocol specific; not interchangeable gateway hooks |

Use `on_error: reject` for required gates and test rejection, timeout and dependency failure before rollout. LLM rewrite, ordering and restriction actions are not automatically available on MCP/A2A rejection gates. Optional transformations can retain the original content; that is inappropriate for a mandatory redaction policy.

### Preserve required provider protections

Same-protocol routing preserves supported native controls. Cross-protocol translation can drop provider-specific settings with a warning, including Gemini `safetySettings`. If a protection is required, restrict the pool to compatible provider/protocol lanes, include failover lanes in the review, and exercise the protection on the actual route. Do not configure a cross-provider fallback that loses a mandatory control. A warning is not an enforcement policy.

## How a hook attaches

A hook instance is a **module ref** whose `module:` names a loaded `kind: hook` plugin (by its signed-manifest name/alias); `settings:` is the plugin's opaque config. Loading any hook plugin requires `plugins.enabled: true` and the signed tarball in the plugins directory. A `module:` that does not resolve to an installed plugin is a fail-closed boot error.

| Posture | How it runs | Trust anchor |
|---|---|---|
| In-process `kind: hook` plugin | Loaded from a signed tarball at boot or on hot-reload. The hook is a `cdylib` exporting the hook kind's **memory ABI**: one symbol, `busbar_plugin`, exposing typed slots. A hook declares either `on` (synchronous) or `on_io` (host I/O). A plugin built against an earlier SDK is refused at boot. | ed25519 signature over the signed manifest; kind and Statement cross-checked at load |
| Out-of-process via a forwarding hook plugin | A forwarder plugin POSTs each `decide`/`transform`/`notify` call to your service (any language) and returns its reply. Its target URL, egress guard and timeouts are the plugin's own settings; see the plugin's documentation. | The plugin is signed; the service runs in its own process |

**In-process trust is signature-based, not process-based.** A `kind: hook` plugin loads inside Busbar's address space, verified by ed25519 against the signed manifest. For fault isolation of untrusted logic, forward it out-of-process with a forwarding hook plugin (see [The forwarded wire](#the-forwarded-wire) below); the choice is performance and integration in-process vs. process isolation via the forwarder.

**Admin opt-in required.** A `kind: hook` plugin cannot self-wire into a security-critical path. Wiring a hook with `prompt` above `no`, or attaching one at the all-pools `pools.hooks:` key, requires `full` admin scope.

**Grants are core-enforced, never plugin-driven.** A plugin cannot self-grant access. The signed manifest `needs` field (set at pack time with `plugin-pack --needs-prompt rw`) declares intent; the core enforces the actual projection. The plugin sees what the operator's grant allows, whatever it declared.

## Two kinds: tap and gate

Every hook is one of two kinds. That is the only structural distinction: the rest is the same contract for both.

| Kind | Mechanic | Reply |
|---|---|---|
| `tap` | fire-and-forget (watch) | none: it observes, it never answers |
| `gate` | fire-and-wait (decide) | one reply arm: nothing / reject / restrict / order / rewrite |

A **tap** watches: logging, audit, metering, shipping records to a SIEM. It can never delay or change a request. A **gate** decides: it can reject the request or response, restrict which pool members may serve it, re-order the failover walk, or rewrite the payload (`mask`/`strip` with `prompt: rw`). The smart router and a prompt compressor are both gates: same wire, same timing, same fail-safe, different reply arm. A screening plugin can be mounted as either kind: the [guardrails plugin](#the-guardrails-plugin-160) runs audit-only on a `tap` (the default) and executes `audit`, `block`, `mask`, or `strip` inline on a `gate`.

## Named definitions, referenced by name

A hook is **DEFINED once** in the top-level `hooks:` map (`<instance-name>: { module, settings, … }`)
and **REFERENCED by bare name** wherever it should fire. There are no inline hook instances
anywhere. The reserved all-pools `pools.hooks:` attach key fires a hook for every pool. The same `module:` may back **several named hooks**. A
different scope or different settings is simply a new name, and *the name is the instance*.

```yaml
plugins:
  enabled: true
  dir: /etc/busbar/plugins                 # the signed kind:hook tarballs live here

hooks:                                     # THE definition map
  audit:
    module: <audit-hook-plugin>          # your signed audit tap
    kind: tap
    phase: [response]                      # a LIST of stages
    prompt: ro
  pii-eng:
    module: <pii-hook-plugin>
    kind: gate
    prompt: ro
    on_error: reject
  rtr:
    module: <forwarder-hook-plugin>       # out-of-process forwarder
    kind: gate                             # it decides; with no `kind:` it would only observe
    settings: { url: "https://hooks.internal/rtr" }   # settings are the plugin's own
    timeout_ms: 50                         # the default is 5000; a missed deadline is a failure

pools:
  hooks: [audit]                           # RESERVED all-pools attach: fires for EVERY pool
  my-pool:
    hooks: [cheapest, pii-eng, rtr]        # bare NAMES only
    members:
      - model: claude-opus
      - model: claude-opus-bedrock
        tags: ["baa"]
```

The `module` names a loaded `kind: hook` plugin by its signed-manifest name/alias (a
first-party plugin or your own). Resolution is exact: name first,
then alias, with no fuzzy matching. `settings:` is the plugin's opaque config, documented by the plugin. Loading any of these requires
`plugins.enabled: true` and the tarball installed in `plugins.dir`; an unresolved `module:`, or an attach-point name that no `hooks:` entry defines,
refuses to boot.

**Attach a hook** two ways, both bare-name lists: the reserved `pools.hooks:` key (fires for every
pool) or a pool's own `hooks:` list (fires for that pool). The two **combine additively**, deduped by
name. A hook named in both fires exactly ONCE, at its first position. A pool's `hooks:` list also
carries its ordering strategy (`weighted`/`cheapest`/`fastest`/`least_busy`/`usage`, a bare name, at
most one) alongside any number of gates. A definition with no `kind:` defaults to `kind: tap` (audit-only observer); set `kind: gate` explicitly for inline blocking, ordering, restriction, or rewriting (which defaults to `on_error: reject`, fail-closed). A definition that writes `on_error`, `on_empty` or `prompt: rw` but no `kind:` is refused at load, because those are a gate's keys and a tap never blocks.

**Scope on the definition.** `phase:` limits WHICH STAGES a hook fires at; which callers it sees
follows from the pools it is attached to and from `groups:`, a list of group names: a definition that
names groups fires only for a request whose key belongs to one of them, and a request with no group is
outside every scope. A key a definition does not take, or a `phase:` word that names no stage, is
refused at load, and so is a value of the wrong type (`global: "yes"`, `timeout_ms: "50"`).

**Where a gate screens.** A gate is never bound to a place where it would pass traffic unscreened:

| A `kind: gate` definition | Where it runs |
|---|---|
| `prompt: ro` or `rw`, no `phase:` | At `request` on the request document, and at `send` on the bytes that go upstream, on every plane. Output is screened only when `phase:` names `output`. |
| The same, on a plugin that works on the request document alone (it answers a routing word, or for `ro` the request-stage rewrite point, as a forwarding plugin does) | At `request`, once |
| No `prompt:`, no `phase:` | At `request`, on shapes only |
| `phase:` stated | Exactly the stages it states |
| `phase:` naming only `response` | Refused at load: `response` observes and never decides |
| `send` or `output` without `prompt: ro` or `rw` | Refused at start: the gate would never see what it screens |
| A stage its plugin does not answer | Refused at start |

A gate bound to `request` alone does not see the later messages of a WebSocket, realtime or held session; state `phase: [send]` (and `output`) to screen those. A `send` gate is shown each message a caller sends on a WebSocket session whole, however many pieces it came in; one too long to be shown (about 16 MiB) is a failed gate, so its `on_error` decides, and one sent in pieces that passes 32 MiB ends the session.

**Gates run one after another**, in `priority` order (lowest first; equal ones in the document's order), after the pool's ordering strategy. The first **reject** ends the request at that gate's status (its message shown when that gate sets `expose_message: true`), each **restrict** narrows the candidates the ones before it left, and with several **order**s the last one wins over the candidates that are left. Added latency is the sum of the gates, so keep a chain short and its `timeout_ms` tight.

**A hook picks its observation stages** with `phase:`, a **LIST**. A tap with no `phase:` observes `response`; granted the prompt, it is also shown the content as it is sent upstream, on every plane:

| `phase:` member | Observes | Extra payload |
|---|---|---|
| `request` | the effective (post-rewrite) request | prompt text per the `prompt: ro` grant |
| `candidate`, `routing`, `route` | other words for `request`: the same one call | none |
| `send` (`pre_send`) | the bytes that go upstream, at each attempt | the body per the `prompt: ro` grant |
| `output` | the answer, window by window | the output per the `prompt: ro` grant |
| `response` | the outcome | `outcome` + `status`, including the **synthetic rejected completion**, so an audit tap sees denials, not just served traffic |

A request-stage tap is shown each request once, however many members it fails over to, and the
outcome once. `notify`, `tap` and `post` are other words for `response`. Any other word (for example an
older `attempt` or `completion`) is rejected at boot; the error lists the accepted words. On a gate,
`output` makes it an [output gate](#output-gates), and an omitted `phase:` never includes it.

The outcome rides a top-level `stage` object on the (shape-only) per-request projection. A
request-stage tap is sent no `stage` object:

```jsonc
{"op": "notify", "request": {...}, "candidates": [], "context": {},
 "stage": {"at": "response",
           "model": "primary-model",        // the member that was asked last, when there was one
           "outcome": "ok", "status": 200}}
```

The completion `outcome` is `ok`, `failed`, `rejected_by_gate`, `caller_gone`, or the word for why Busbar itself
refused the request (`budget`, `rate_limited`, `denied` or `no_route`, for example); a request refused for its
credential reaches no tap. The vocabulary is **append-only**: treat unknown outcomes as "not ok", never crash on one. The `user:` grant
projects identity on **gate decision payloads only**; tap and transform payloads omit identity
(adding it later is an append-only change; key your parser on field presence).

## Output gates

A request-stage gate decides before anything is sent upstream. An **output gate** screens what the
upstream answered (a model's reply, a tool's result, an agent's artifact) and can block it before
the caller receives it: the place for DLP, PII and content policy on responses. It is a gate that
names `output` in its `phase:`:

```yaml
hooks:
  dlp-out:
    module: <dlp-hook-plugin>
    kind: gate
    phase: [output]          # it may name `request` and `send` too
    prompt: ro               # REQUIRED: the gate is shown the output it screens
    timeout_ms: 300          # a missed deadline blocks the response (default 5000)
    # output_overlap_bytes: 16384  # how much of the last window is shown again with the next
    # on_error: reject       # an output gate always fails closed
```

An output gate **fails closed**, and the rules are enforced at startup and on every admin hook write:

| Rule | Why |
|---|---|
| `kind: gate` | it decides; a `response` tap already observes how a request ended |
| `output_overlap_bytes`, when stated, is 0 to 4194304 (default 16384) | it is held back at the end of each window, so a match split across two is still seen |
| it fails closed whatever `on_error` says, and a fallback hook (`on_error: { hook: .. }`) is refused | a failing, slow or broken screen blocks the response, never waves it through |
| `timeout_ms`, when stated, is a whole number of at least 1 | a missed deadline blocks |
| `prompt: ro` or `prompt: rw` is stated | `ro` lets the gate inspect and block; `rw` also allows inline rewriting (`mask`/`strip` via `VERB_REWRITE`), with HTTP `Content-Length` updated or stripped automatically |
| it is never another gate's `on_error` fallback | a fallback runs at the request stage |

A gate on the wire bytes at the `send` or `output` stage, such as the guardrails plugin's, uses `prompt: ro` for `audit`/`block` and `prompt: rw` for `mask`/`strip`; see [The guardrails plugin](#the-guardrails-plugin-160).

Hooks are plane-independent (`transport <-> hook <-> plane <-> hook <-> transport`). At `send` and `output`, core supplies plane-agnostic origin/destination metadata hints (`plane`, `provider`, `direction`, `origin`, `destination` on `P_FIELD`) and framed message kind (`S_MESSAGE_KIND`: text vs binary) alongside `S_WIRE_FORMAT` and `S_CONTENT_TYPE`. Every hook plugin decides whether it supports a given format or plane and handles unknown formats or binary frames via its own policy.

**Where it can be attached.** Output hooks work uniformly across every plane: Models, MCP (`tools`), A2A (`agents`), Decisions (`decisions`), and Streaming (`streams`, including WebSocket, SSE, and held datagram/media sessions where binary frames are tagged `MESSAGE_BINARY`). Attach them at section level (`<plane>.hooks:`), pool/set level, or member level. How a block or rewrite lands depends on the kind of answer:

- **A request/response answer** is held until it is complete, screened, then released or refused.
  Every output gate the request selects runs at once and sees the stage `output` (`S_STAGE = 4`) with
  the plane's output document as its content (to a gate granted `prompt: ro`); any reject wins, at
  the rejecting gate's status, and a gate that fails, times out or cannot be shown the document it
  was granted blocks. Nothing of a blocked answer reaches the caller; the usage the upstream stated
  is still billed (the upstream cost was incurred), and the response stage reports
  `rejected_by_gate`.
- **A streamed answer** is released in bounded windows, each screened before it is sent: the stream
  holds back its last `output_overlap_bytes` bytes (default 16384; with several output gates the
  largest) until more arrives or the stream ends. The
  window's gates see the output stated for it, led by the last part of the previous window, so text
  split across two windows is still seen whole. A smaller overlap streams sooner and catches only
  shorter matches. A block of the first window (nothing sent yet) is answered as a whole refusal in the
  caller's dialect at the gate's status, reported `rejected_by_gate`, and billed the usage observed
  so far. A block of a later window ends the stream with the dialect's error event; what was released
  before it stays released.
  A window that holds an ask the caller must answer (an MCP `sampling/createMessage` or
  `elicitation/create` its plane relays and marks `F_ASK_PENDING`, plane revision 4) is screened and
  sent at once, as the upstream waits on the answer; the windows after it are held as before.
- **A realtime voice session, a WebSocket session or a held session** is screened message by message
  on what its plane states of each: text, transcripts and tool calls. A message waits for its gates
  before it is sent (a tool call never reaches the caller, and so never runs, unscreened). The 101
  that opens a two-way session is not screened (it is Busbar's framing). A block, a failed gate or
  a gate that times out ends the session **policy blocked**: the blocked message is dropped, a held
  channel or media bridge is closed so no more media flows, and the far end is let go. A plane that
  can say goodbye in the caller's dialect is told why (the end-with-reason signal, reason
  `policy_blocked`); on a voice or held session its goodbye passes the same gates and is dropped if
  they refuse it too, and a WebSocket session is closed without one. Nothing
  the caller sends after the block is relayed. The usage the session stated before the block is
  billed, and the response stage reports `rejected_by_gate`.

**What is screened, and what is refused.** Where an output gate is attached, every piece of content
that would reach the caller passes an output gate first, whatever produced it: the upstream's
answer, an answer the plane gives itself without calling an upstream, a command's answer, the
closing part of the answer, a message a held session (a carrier) delivers later, and a message of a
two-way session (a WebSocket or realtime session). The reply to a second upstream call the plane
makes inside the same answer is screened too, in its own window. Only Busbar's own refusals and the
response's status line, headers and end are not screened: they are Busbar's, not the upstream's.

Content the plane states nothing about for the gates, or says it cannot describe (an image, audio,
a block it does not model), is **refused**, never let through: the gates are not asked, and the
caller gets the output gate's unavailable refusal (`rejected_by_gate`). Before anything was sent the
refusal is the whole answer; after, the answer stops there; a held session or a two-way session
ends. So a plane that has not yet been taught to describe a kind of answer cannot serve it where an
output gate is attached.

## The other two planes: MCP tool calls and A2A submissions (1.6.0)

The full operator reference for each of those planes is its own page: [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md) and
[A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md). This section is the hook-shaped slice of both.

**A hook is a decision about one request, and it does not matter which protocol carried it.** The
same `hooks:` definitions attach to a registered MCP server and to a registered A2A agent, by the
same bare-name lists, with the same additive combine:

```yaml
tools:
  format: 2
  hooks: [pii-screen]                      # RESERVED all-MCP attach: fires for EVERY server
  servers:
    filesystem:
      url: https://mcp.internal/fs
      pin: { mechanism: cert_spki, key: "sha256/…" }   # SPKI SHA-256: `sha256/<base64>` canonical, plain `<base64>` accepted
      hooks: [fs-policy]                     # this server only; ADDS to the section list

agents:
  format: 2
  hooks: [pii-screen]                      # RESERVED all-agent attach
  agents:
    planner:
      url: https://planner.agent.internal/a2a
      pin: { mechanism: unpinned }
      hooks: [plan-policy]
```

A server's or agent's own `hooks:` list runs after the section's, for a call routed to that server or
agent only; a server or agent with no list of its own runs the section's alone. A name already in the
section list fires once, at its first position. The list must be a list of names defined under
top-level `hooks:`, each named once; any other shape is refused at start (BUSBAR-3112).

**It fails closed.** Once any server (or agent) of a section carries its own list, every call on that
section must name the server or agent it is for, and the list is chosen by that name. A call that names
none, or names one that its route cannot reach, is refused when its hooks are chosen. It is never
given the section list alone. For the same reason, a server or agent may not then be named like the
section's plane instance itself (BUSBAR-3112 at start): a call naming the whole section could not be
told from a call to that one server.

**A pool's members share one list.** A pool's hooks are decided before the walk picks which member
serves the call (and a failover can move it to a twin), so every member of a `tools.pools` or
`agents.pools` pool, and of any pool it falls back to, must carry the same own `hooks:` list. A pool
whose members' lists differ is refused at start and on every apply with BUSBAR-3112, naming the pool,
the two members and their lists. Give the twins the same list, in the same order, or take the odd one
out of the pool.

A `cert_spki` pin is checked on top of certificate chain validation, not instead of it; to pin a
self-signed tool server, follow [A self-signed upstream](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md#a-self-signed-upstream).

**Where they fire.** On the DISPATCH path, never the catalogue: what a caller may SEE is decided by
its key grants and nothing else, and a hook decides what a caller may DO. On MCP that is inside
`tools/call`, after the tool has been resolved and re-validated and **after any `ask_caller` answers
have been merged** — so the gate screens the arguments that would actually go upstream — and before
the outbound credential is leased. On A2A it is after the submission has been admitted to an agent
and before the meter, the egress gate and the task row. A rejection therefore costs no token
exchange, no durable state and no hop.

**What the hook receives** is the ordinary hook wire, built from the request's IR:

```jsonc
{"op": "decide",
 "request": {"request_id": 7,
             "pool": "filesystem",          // the CONTAINER: pool | MCP server | A2A agent
             "total_chars": 21, "stream": false,   // plus any field the plane states by its own name
             // behind the `prompt: ro|rw` grant — the tool call's arguments (MCP) or the
             // submission's params, including a message's `parts` (A2A):
             "messages": [{"role": "user", "text": "{\"path\":\"/etc/hosts\"}"}],
             "user": {"key_id": "k-1", "key_name": "reporting"}},   // behind `user: ro`
 "candidates": [], "context": {}}
```

**`candidates` is empty for a gate on the section's list (or `global: true`):** it is asked before the
caller's grant on the call is checked, so nothing is chosen yet. Its **reject** ends the call there. Its
`order` is not applied; a strategy word on the section's list, such as `least_busy`, does rank a pool.
When it answers `restrict` and its `on_empty` is the default `reject`, it is asked again once the route is
known, over the one registered upstream the grant selected, which carries no tags, or over the healthy
members of the `tools.pools` or `agents.pools` pool the call names. Only members that carry one of its tags
may serve, and where none does, which is always so for one upstream, the call is refused with a 503. With
`on_empty: weighted` it is not asked again, and its restriction is applied to no tool or agent pool, tagged
members or not. So a restricting gate shared with the models plane needs `on_empty: weighted` to let calls to
a single upstream pass, and the default wherever its restriction must hold. A gate that
fails applies its own `on_error` exactly as on the pool plane — `on_error: reject` means a control
an operator declared load-bearing cannot be skipped by being broken.

The order is the pool plane's on every plane: each `prompt: rw` rewrite runs first, then the gates,
so a gate screens the rewritten request (what would go upstream), never the caller's original. A
rewrite the plane cannot apply to a tool call or an A2A message follows the rewriting hook's
`on_error`, as above.

A refusal is answered in the plane's own error vocabulary — MCP `-32000` with the hook's status and
message, A2A a `-32004` ProtoJSON error body — and is recorded: the MCP per-call log carries the
reason token `hook_rejected`, distinct from `not_granted`, because "your key does not reach this
tool" and "a policy your operator attached said no" send an operator to different places.

## Access grants: what a hook is trusted to see

By default a hook sees **shapes, not content**: sizes, counts, flags, live lane signals, never prompt text, never caller identity. Two per-hook grants, both default off, opt a trusted hook into more:

| Grant | Levels | Adds |
|---|---|---|
| `prompt:` | `no` (default) · `ro` · `rw` | `ro` sends the flattened system + messages text (for PII screening, guardrails, audit). This **includes reasoning/thinking text** (Anthropic `thinking`, Bedrock `reasoningText`, Responses `reasoning`) when a client replays it into a multi-turn body, since a screening hook must see everything the provider receives (see "What a gate receives" below for the redacted-reasoning exception). `rw` additionally lets a **gate** return the `rewrite` arm. On the 1.6.0 `send` and `output` stages a hook is shown the wire bytes instead of this projection, and an `rw` gate's rewrite replaces those bytes (see [The guardrails plugin](#the-guardrails-plugin-160)). |
| `user:` | `no` (default) · `ro` | `ro` sends caller identity, to a request-stage gate: the governance key's `id`/`name` and the body's end-user field. Never the secret/token, under any configuration. |

Grants are a monotonic trust ladder (`no ⊂ ro ⊂ rw`) and are **immutable after registration**: you cannot register a hook with `prompt: no`, wire it in, then quietly raise it to `rw`. `rw` on a `tap` is a boot error (a tap never replies, so it can never rewrite).

For `kind: hook` plugins, the manifest `needs` field (set with `--needs-prompt rw` at pack time) declares the maximum grant the plugin may receive. The core enforces the actual projection: the plugin only sees what both its declared needs and the operator's instance grant allow.

### What a gate receives

> **The projection is built from the normalized IR** — the same representation the request that
> goes upstream is built from. There is exactly one answer to "what is the text in this request",
> and your hook and the provider are given the same one. That is what makes a hook behave
> identically whichever dialect the client speaks, and it is why the list below is short.
>
> - **An in-band system turn is a turn.** `system` carries the dialect's own system
>   field (Anthropic/Bedrock `system`, Gemini `systemInstruction`, Responses `instructions`). A
>   `{role: "system"}` or `{role: "developer"}` entry inside the client's turn array reaches your
>   hook in `messages`, at its position and under its own role, and counts in `message_count`. A
>   `rewrite` replaces the whole turn array, so return that turn if you want it kept: a compressor
>   keeps it verbatim.
> - Media-only turns keep their entry, with empty text, so you never see fewer turns than the
>   provider does.
> - **An OpenAI `refusal` content part is projected** and counts toward `total_chars`.
> - **Tool-call arguments are projected**, attributed to the turn that made the call, alongside tool
>   results.
> - **A body busbar cannot read is rejected with a 400**, not forwarded with a best-effort
>   projection. A turn with a role no protocol recognises is a client error, and screening it as
>   `role: ""` while it went upstream anyway was a fail-open shape.
> - **Content is sent whole.** A content-granted hook sees the entire projection; there is no size
>   ceiling and nothing is omitted.
>
> None of these are grant questions. They apply at `prompt: ro` and `prompt: rw` alike.

- **The request projection**: core names only the kind-level keys: `pool`, `total_chars` (a size signal; unit counts do not exist pre-dispatch), `stream`, and behind the grants `end_user` and `request_text_complete`. Every other field is one the serving plane states by its own name (a projection field it declares): the models plane states `message_count`, `system_chars`, `tool_count` and `max_tokens` that way, and a plane without turns states none of them. With `prompt: ro`/`rw`, also the flattened `system` + `messages` text. With `user: ro`, also caller identity.
  - **Reasoning/thinking text is included.** No content block that reaches the provider is silently omitted: Anthropic `thinking`, Bedrock `reasoningContent.reasoningText`, and Responses `reasoning` text project like any other text block. This is a widened scope for the `prompt` grant as of this release. An operator who wired `prompt: ro` for PII screening before now also sees replayed chain-of-thought, which is the correct behavior for a screening gate (content the provider sees that the gate does not is a bypass, not a feature) but is worth knowing if your hook logs or forwards the projection verbatim.
  - **Redacted reasoning (Anthropic `redacted_thinking`, Bedrock `redactedContent`, a Responses `reasoning` item carrying only an opaque `encrypted_content` blob with no `content[]`/`summary[]` text) projects as a fixed marker, `[busbar:redacted_reasoning]`, never the ciphertext.** Busbar cannot decrypt it, so there is nothing to screen and handing a hook the raw bytes would be a new disclosure (they would reach your `prompt`-forwarder service, which never received provider ciphertext before). Treat the marker as a **presence signal only, not a trust signal**: a client can also send ordinary text that happens to equal this string, so do not gate a decision on the marker's presence/absence alone. Also note `rewrite` (`prompt: rw`) is not index-aligned (see the `rewrite` arm below). A hook that echoes the marker back writes it into a real, visible content block on the outgoing request.
- **The candidate projection**: one entry per healthy member (busbar states no context window and no per-token price of a member: a member's price reaches the hook only as its cost terms, and each capacity the member states, such as a context window its plane names, as one named attribute `capacity.<name>` = the amount), `latency_ms` (rolling EWMA), `available_concurrency` (free slots now), and your `tier`/`tags` labels. The native record also has places for `budget_remaining` (the REQUESTS left of the member's lifetime request budget, named `budget_remaining_micros` there) and `rate_headroom`; Busbar does not fill them in yet, and their presence bits are clear, so the `usage` strategy, which needs that headroom, makes no choice.
- **The budget-chain state** is defined on the wire but not sent yet: Busbar leaves its list empty, which does not mean that no cap applies. For a request that carries a virtual key it is meant to hold the whole enforcement chain the request must clear, one entry per bucket from the key's own attribution bucket out through every ancestor group's budget-window buckets (`bucket_id` = `group:<name>@<window>`), each `{bucket_id, budget_group?, member_set?, spend_micros_at_current_rate, remaining_micros, window_start, budget_period}` (`member_set`: the member set a set-qualified limit's bucket accounts; absent on a group-wide bucket; 1.5.5 named it `pool`). `spend_micros_at_current_rate` is derived at hook-call time from the token ledger times the current top-level `rate_card` (micro-units, 10,000 per cent). It is reserved as the read surface for budget-aware routing; until it is sent, a gate cannot see how close a key or its team is to a cap.

## The gate reply arms

A gate answers with exactly one of:

- **nothing / abstain**: no opinion; Busbar proceeds as it normally would.
- **reject** (`{"reject": {"status": 451, "message": "..."}}`): no upstream is dispatched; the caller gets a dialect-native error. Status clamped to 400 to 499 (default 403) so the caller's SDK catches the right typed class (429 → rate-limit, 401 → auth, …). The error text is Busbar's own (`the request was refused by policy`); the hook's message is appended (`the request was refused by policy: <message>`), put on one line and capped at 300 characters, only when the hook definition sets `expose_message: true`, so nothing a hook says reaches a caller unless the operator chose to show it. Fail-closed: a malformed reject degrades to the defaults, never to silently routing the request. With `prompt: ro`, this is the PII-screen primitive: see content, say no, before it leaves your network.
- **restrict** (`{"restrict": {"tags_any": ["baa"]}}`): only members carrying one of those `tags` (the ones their member entry states; a member's name is never a tag) may serve. The restriction **persists across failover** (every hop stays inside the surviving set); an empty intersection follows the gate's `on_empty` (default `reject`, fail-closed).
- **order** (`{"order": [idx, ...]}`): rank the surviving candidates, most-preferred first (omitted members are demoted, not excluded). That order becomes the failover walk: Busbar tries your first choice, and on a pre-first-byte failure walks to your second. You choose the order; the breaker, concurrency caps, and failover budget still apply.
- **rewrite** (`{"rewrite": {"messages": [...], "tools": [...]}}`): replace the request body (compression, redaction). Requires `prompt: rw`. Note the asymmetry: a hook *receives* messages as `{role, text}` (the flattened projection) but *replies* in body form (`{role, content}`); the system prompt is not rewritable; and a forwarded reply is capped (the plugin documents the cap, 64 KiB for the first-party forwarder), which bounds very large rewrites through the forwarder. Body-only: a rewrite never changes routing, the principal, or the target dialect. It fires **before dispatch and before the routing decision**, so both the decision and every upstream see the rewritten body, and it persists across failover. Token accounting (budgets, metrics) is on the provider-reported usage of the rewritten body: the savings are real and measured. A malformed/oversized rewrite, or one the plane answers it cannot apply to this request (`R_INVALID`: the plane keeps the original), is the hook's failure and follows `on_error`. A `prompt: rw` hook that names no `on_error` fails closed (`reject`: a 503, and the unmodified body goes nowhere); an optional transformation such as a compressor sets `on_error: nothing` to proceed with the body **unmodified** instead. Either way a broken rewrite never corrupts a request, and the hook's audit record says `modify` only for a rewrite the plane applied (one it could not apply is recorded `pass`, failed). Pre-existing hazard, not introduced by reasoning-text projection but now more visible because of it: the write-back is **not index-aligned**. A hook that echoes what it was projected as literal `{role, content}` text loses every image/`tool_use`/`tool_result`/`signature`/cache-control block in that turn (only its text survives), and now also promotes any projected reasoning text (or the redacted-reasoning marker) into a real, visible content block shipped upstream. If your `rw` hook only inspects and passes through, prefer returning no `rewrite` (abstain) over echoing the projection verbatim.

## Ordering

- **`priority: <n>`** is the one ordering knob: gates run lowest first, so it decides which reject is reached, which rewrite sees the other's output, and which `order` is the last. Ties keep the document's order.
- A pool that names no strategy gets the zero-cost inline `weighted` backstop.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 340" role="img" aria-label="Choose what a failed check means. Required security checks: on_error: reject. Optional checks may continue or use a fallback." style="width:100%;height:auto;font-family:ui-sans-serif,system-ui,sans-serif">
<title>Choose what a failed check means</title><defs><marker id="hook-failure-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10 Z" fill="#a3e635"/></marker></defs>
<rect width="960" height="340" rx="12" fill="#111a2e"/><text x="32" y="38" fill="#e6edf7" font-size="20" font-weight="700">Choose what a failed check means</text>
<rect x="32.0" y="76" width="274.6666666666667" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="169.33333333333334" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Gate call</text>
<text x="169.33333333333334" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Bounded timeout</text>
<text x="169.33333333333334" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Permitted projection</text>
<path d="M311.6666666666667 130 H335.6666666666667" stroke="#a3e635" stroke-width="2" marker-end="url(#hook-failure-arrow)"/>
<rect x="342.6666666666667" y="76" width="274.6666666666667" height="108" rx="10" fill="#1a2740" stroke="#a3e635" stroke-width="2"/>
<text x="480.0" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Failure policy</text>
<text x="480.0" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Apply on_error</text>
<text x="480.0" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">No implicit bypass</text>
<path d="M622.3333333333334 130 H646.3333333333334" stroke="#a3e635" stroke-width="2" marker-end="url(#hook-failure-arrow)"/>
<rect x="653.3333333333334" y="76" width="274.6666666666667" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="790.6666666666667" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Continue or fallback</text>
<text x="790.6666666666667" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Optional policy only</text>
<text x="790.6666666666667" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Configured behavior</text>
<path d="M480.0 184 V226" stroke="#f87171" stroke-width="2"/><rect x="335.0" y="226" width="290" height="54" rx="8" fill="#271e2a" stroke="#f87171"/><text x="480.0" y="259" text-anchor="middle" fill="#fca5a5" font-size="15" font-weight="600">Required check: refuse with 503</text>
<text x="32" y="318" fill="#94a3b8" font-size="14">Required security checks: on_error: reject. Optional checks may continue or use a fallback.</text></svg>

## What Busbar guarantees when a hook misbehaves

| Failure | What happens |
|---|---|
| Hook is slow | Cut off at `timeout_ms` (default 5000; it applies to a plugin that does I/O), decision coerced to `on_error` |
| Hook errors, returns garbage, or is saturated | Same: `on_error` |
| A rewrite the plane cannot apply to the request | The plane keeps the original; the rewriting hook has failed, so its `on_error` applies (`reject` refuses the request; any other keeps the original) |
| No `on_error` named | `reject` (fail closed) for every `kind: gate`; omitted `kind:` defaults to `kind: tap` (observer-only, never fails a request) |
| `on_error: nothing` / `pass` / `fail_open` | **Does not participate**: the failing non-output gate drops out of the decision entirely and can never displace another gate's verdict. Output gates always fail closed. |
| `on_error: weighted` | Falls back to the weighted floor: a broken hook is indistinguishable from no hook. Behaviorally identical to `nothing`; the two names exist so a config reads correctly: `weighted` for ordering gates, `nothing` for everything else. |
| `on_error: first` | The candidates left go back to config order, deterministic |
| `on_error: reject` | Fail closed with a 503, for security gates, where an unscreened request is worse than none. The caller is told only `a required policy check could not be completed`; the reason is logged with the hook's name. |
| `on_error: { hook: <name> }` | **A named fallback** (structured ref): when this gate fails, that hook fires in its place (its decision is honored exactly as a primary's, projected per **its own** grants). Its own `on_error` chains further; Busbar proves at boot that every chain terminates: an unknown name, a tap, or a cycle is a startup error. `weighted`/`reject`/`first` are the reserved chain terminals; a ranking strategy name (`cheapest`, …) is also a valid, infallible fallback. |

A `tap`, being fire-and-forget, has no `on_error` to speak of: its reply is discarded, its errors swallowed, its delivery bounded and dropped under pressure. Each tap has its own queue and worker (4,096 notifications and 64 MiB of content), so a slow tap delays or drops only its own; every drop is counted in `busbar_tap_notifications_dropped_total`. It can never delay, reorder, or fail a request.

## The wire, precisely

### `kind: hook` plugin ABI

The plugin exports `busbar_plugin` through the **memory ABI**. A native hook declares one opinion
slot, `on` for synchronous decisions or `on_io` for decisions that need host I/O. Core passes the
decision point and its view to that slot. At the notification point core reads only metric records
from the reply. See [Rebuilding a plugin against the 1.6.0 SDK](migration-1.6.md#plugin-authors-rebuild-against-the-160-sdk)
for stamp compatibility.

### The forwarded wire

When a hook plugin forwards out-of-process, it POSTs each **per-request** call to your service: the projection JSON with an `op`
discriminator (`decide`, `transform` or `notify`), one POST per call. `configure`, `describe` and
`status` are answered by the forwarder itself and never reach your service. The rules the author
of the receiving service must know:

- **Answer `decide` and `transform`; never rely on a `notify` reply.** A `notify` reply is not read
  and a `notify` failure is dropped: a tap can never delay or fail a request.
- **Evolvability.** The wire is **append-only**: Busbar may add fields and `op` values at any
  time. The service MUST ignore unknown fields, MUST treat an unknown `op` as "not for me" (reply
  `{}`), and may attach extra fields to its own replies (they are ignored).
- **Optional fields are absent, not `null`.** Key your parser on field **presence** (e.g.
  `"tier" in candidate`), never on null-ness, and never on key order.
- **Abstain is `{}`.** A valid deliberate abstain is distinct from a failed forwarded call. A
  transport error, timeout, non-2xx status, empty reply (including a `204`), reply over 64 KiB,
  excessive nesting, or invalid JSON fails `decide` or `transform`, so the hook's `on_error`
  applies. A reject or rewrite
  must ride a 2xx response body. Redirects are never followed and a 3xx body is not a verdict.
  A `notify` acknowledges a 2xx/3xx response head without interpreting its body; any other final
  status logs a dropped notification and never fails the served request.
- **Deadlines.** The gate's `timeout_ms` deadline (default 5000 ms)
  caps the call. A forwarder may apply its own per-call timeout as well (see the plugin's
  documentation). Either timeout is a failed call handled by `on_error`.
- **Transform precedence.** A `transform` reply is read as **reject > rewrite > abstain**: a
  rewrite gate that also screens (a compressor with a PII check) returns `{"reject": ...}` and the
  request stops, exactly as on the decide path. `restrict`/`order` are decide-path verbs and are
  ignored on a transform reply.

The payload a forwarded service receives is the same projection an in-process plugin's SDK presents, so a
hook's decision logic is the same on either path.

## Management calls: `configure`, `describe`, `status`

- **Settings and admin writes**: a hook plugin receives its `settings:` map when it is opened.
  Every admin write to the hooks (`POST /api/v1/admin/hooks`, `PUT` and `DELETE
  /api/v1/admin/hooks/{name}`, `PATCH /api/v1/admin/hooks/{name}/settings`) builds a new
  configuration generation the way a reload does: every hook it leaves is opened afresh with its
  settings, the edited overlay is persisted, and only then is the new generation published. The
  next call runs on the reopened hook; a deleted hook is closed and no longer called. Nothing is
  committed on a refusal, and the running generation keeps serving with the old settings:
  - the edited hook's own open refused, failed or timed out: `400` with reason `hook_no_ack`, the
    hook's own words in `details.text`;
  - any other refusal of the candidate: `400` with reason `config_candidate_refused` and
    `details: {cause, detail}`, where `cause` is `instance_open_failed` (another instance did not
    open; `detail` names it) or `candidate_invalid` (the candidate failed its build or validation).

  A write serializes with other configuration changes for the length of one full reopen. Metric
  series of the hook whose name and declaration are unchanged carry on across the write; a refused
  write never touches them.
- **Schema (`D_SCHEMA`)**: a hook image states its settings JSON Schema in its describe (`D_SCHEMA`),
  which admission holds to the authoritative-schema rules. Busbar serves that admitted schema at
  `GET /api/v1/admin/hooks/{name}/schema`; the schema a package's Statement carries is served only
  for a package no admission described. No `D_SCHEMA` and the API reports `schema: null`.
- **Metrics (`D_METRIC` / `METRIC`)**: a hook image declares its metrics in its describe, one
  `D_METRIC` each (an id, `counter`, `gauge` or `summary`, a name matching `[a-z_][a-z0-9_]{0,63}`
  and at most 8 label keys; `kind` and `instance` are core's). Any OK answer may then carry `METRIC`
  records (`id`, `add` for a counter, `set` for a gauge, `observe` for a summary, a finite value and
  the label values in declared order). Busbar records them under the hook's configured name, labelled
  `kind="hook"` and `instance="<name>"`, at most 256 label sets per metric per instance (the excess is
  dropped and logged once). An observation of an undeclared id, or one that does not fit its
  declaration, is dropped and logged once per instance and id; a malformed `METRIC`
  record is a fault of that call. A series survives a reload that keeps the hook's name and its
  declaration. The admin `GET /metrics/hooks` and an exporter's hooks scope serve them for every
  hook the running configuration defines; a summary is served as `<name>_sum` and `<name>_count`
  counters and `<name>_min` and `<name>_max` gauges. A hook that declares no metric costs nothing
  per call.
- **Status**: `GET /api/v1/admin/hooks/{name}/status` serves the desired settings **key names**
  (`settings_keys`, never the values) and the configuration version, and `metrics`: that hook's own
  samples from the hooks scope as `{name, type, value, labels}` (labels without `kind` and
  `instance`). A native hook echoes no running settings, so `reported` and `drift` are `null` and
  `drift_keys` is empty.
- **Reserved:** the reply field name **`report`** is reserved on per-request replies for per-request
  hook data; do not use it for anything else.

`D_SCHEMA` and `D_METRIC` are optional: a hook that declares neither keeps working. Reading a
hook's schema, status or metrics never calls the hook, so it cannot delay or fail request traffic.

## Shipped hook plugins

The ordering strategies (`cheapest`, `fastest`, `least_busy`, `usage`) are carried by a hook plugin
the default build links, which is what makes those bare names work in a pool's `hooks:` list with no
plugin installed. Forwarding and other hook plugins are installed from their signed release
tarballs and enabled under `plugins:` in the normal way; their settings and behaviour are in each
plugin's own documentation. See [plugins.md](./plugins.md) for the artifact and trust model.

### The guardrails plugin (1.6.0)

`busbar-hook-guardrails` (module `guardrails`, Apache-2.0) is Busbar's packaged guardrails plugin,
dropped in from its signed release tarball like any other hook plugin. It runs **45 deterministic
guardrails in 7 packs**, covering personal data, secrets, prompt injection, agent safety and content.
Every guardrail is a pattern, a checksum, a parser or a list: there is no ML model and no LLM judge.
The catalogue, the packs and what each does not cover are at
[forge.example/guardrails](https://forge.example/guardrails/).

It screens at the `send` and `output` stages across all planes. `send` sees the upstream-bound bytes just before core sends them; `output` sees the caller-bound bytes before core releases them. Core supplies plane-agnostic metadata hints (`plane`, `provider`, `direction`, `origin`, `destination`) and `S_MESSAGE_KIND` (text vs binary) on every call. The plugin reads native LLM formats (OpenAI Chat and Responses, Anthropic Messages, Gemini, Bedrock Converse and event streams, Cohere), MCP, A2A, generic JSON/SSE (`decisions`, `streams`), and plain text, and handles binary frames (`opaque: pass | reject`) and unknown formats (`unsupported_format: reject | pass | text`) via explicit policy.

Guardrails uses **four clear actions** (`audit`, `block`, `mask`, `strip`, plus `off` to disable) and **two host hook kinds** (`tap` vs `gate`); there is no `monitor`/`enforce` mode setting:

| Host kind | Default? | What it does | When it cannot screen |
|---|---|---|---|
| `kind: tap` | **Yes (default)** | Audit-only observer off-path: counts `detected`, `audited`, `would_mask`, `would_strip`, `would_block`, and `unscreened`. Never blocks, rewrites, or delays traffic. | Drops its copy and counts `unscreened` |
| `kind: gate` | Explicit | Inline policy execution before bytes move on: `audit` observes, `block` refuses, `mask` replaces matched spans with placeholders (requires `prompt: rw`), `strip` removes matched spans (requires `prompt: rw`). Defaults to `on_error: reject` (fail closed). | Fails closed: the call is refused |

When `module:` is omitted on a named hook (for example `hooks: { guardrails: { ... } }`), it defaults to the instance key; specify `module: guardrails` to mount multiple named instances (for example a `tap` for audit-only telemetry and a `gate` for inline enforcement).

**Grants and FIPS.** On `send` and `output`, a `tap` or an `audit`/`block`-only `gate` requires `prompt: ro`; a `gate` using `mask` or `strip` requires `prompt: rw` (under `prompt: ro`, an edit rule fails closed rather than silently downgrading). Both Standard and FIPS builds link or load guardrails using host-delegated FIPS SHA-256 (`crypto = "host"`, zero embedded crypto crates).

## Managing hooks over the API

Hooks are also lifecycle-managed over the frozen admin API: register, inspect, health-check, and remove at runtime, with a tamper-evident audit trail, and (by default) persistence across restart. See the [Admin API guide](./admin-api.md).

---

*Hooks fire before dispatch, on every protocol Busbar speaks, which is what makes Busbar the place your middleware runs. They fire on the **normalized IR** — the same representation the request that goes upstream is built from — so one hook is one hook on every protocol, and a screening gate is never handed a different payload than the provider receives.*
