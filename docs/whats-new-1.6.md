# What's new in 1.6: five planes at one gateway

This guide covers the 1.6 integration build. Use the [changelog](../CHANGELOG.md) for release status and the [migration guide](migration-1.6.md) when upgrading an existing gateway.

## Choose the service and the plane

A support application can send a chat to a model, look up a manual over MCP, delegate a refund investigation over A2A, answer a phone call, and classify a ticket. Each destination belongs in the same [connection catalog](providers.md). The protocol word selects the plane. Register the destination in that plane and grant the caller the specific member it needs.

| Plane | Connection protocol example | Where the operator selects it |
| --- | --- | --- |
| Models | `openai` | `pools.models` |
| Tools | `mcp` | A server under `tools.servers` |
| Agents | `a2a` | An agent under `agents.agents` |
| Streams | `openai_realtime` | A `streams.models` member used by the locked session |
| Decisions | `jev` | A classifier under `decisions.models` |

The dialect contract for every plane is a plane-owned intermediate representation (IR). Readers and writers map wire messages to the facts the plane understands. A same-dialect relay can preserve the original bytes. A bridge translates what the destination can express, records a degraded translation when a supported mapping drops an optional fact, and refuses a combination that cannot preserve the operation. Each plane's protocol table defines the actual combinations. For realtime sockets, Twilio Media Streams bridges to OpenAI Realtime. The OpenAI Realtime and Gemini Live doors each require their own upstream dialect.

## Give each caller only the authority it needs

An application backend can issue a short-lived delegate for a browser, a partner or one agent run. The backend keeps the parent key, selects the exact scopes and can assign a dedicated root key to a budget group for the run. Revoking the parent invalidates its descendants. See [delegated credentials](delegated-credentials.md) for a worked example and the refusal returned for a token-level spend ceiling.

For a browser UI, an installed CORS responder can allow the application's origin on a plane route while `keys` verifies its delegate. JavaScript can then read a 401 and prompt for sign-in, or read a 429 and back off. The integration distribution includes the responder interface only. Without an installed responder, proxy calls through a same-origin application backend. MCP also checks the origin on its own endpoint. [Browser origins and auth responders](configuration.md#browser-origins-and-auth-responders)

A nested call is confined to routes claimed by the asking plane instance. Crossing to another instance requires a matching operator grant. For example, a routing hook may call a specific decisions classifier if its `child_dispatch` grants that route and binding. An ordinary nested call to another plane is refused before dispatch or reservation and recorded as `nest_refused` under the parent's principal.

## Control the answer and the session

An [output gate](hooks.md#output-gates) lets a policy inspect a projected response before release. Only an explicit abstention passes. A timeout, unreadable content or attempted output rewrite blocks the answer. The serving plane must advertise output projection for the attachment to load. The standard plane instances in this build do not advertise it. Request rewrites and response taps remain separate hook operations.

An admitted request finishes under its budget, including a streamed model completion. A session or stream unit can be cut when a priced usage report exhausts a limit. A per-limit `on_exhaustion: finish` permits a live unit to continue under its duration ceiling and records its overshoot. Other limits still apply. See [budget limits](configuration.md#groups) and [readiness and shutdown](operations.md#readiness-propagation-before-shutdown) for rolling deploys.

## Transport capabilities for plugin authors

An outbound auth style can declare Frame support and wrap each message with authentication data, carrying signing state from one message to the next and finalizing on an orderly end. Separately, a plane can open an HTTP/2 request body, keep writing to it and consume upstream responses before ending its upload. This requires a multiplexed upstream connection. A style that requires a signature over the complete body cannot sign that open body. These capabilities apply across protocols and do not establish support for a particular vendor dialect.
