# Call Busbar from a browser

A page at `https://app.example.com` can call the MCP endpoint at `https://gateway.example.com/mcp` with a short-lived bearer token. The application backend authenticates the user and mints the token. Busbar checks whether the page's origin may read the response and whether the token grants access to the requested tool.

## Configure the gateway

Use a gateway with the tools plane, the `keys` verifier, and the `busbar-auth-cors` inbound auth plugin. If your distribution needs the signed CORS archive, install it in the configured plugins directory and check its status with `busbar --list-plugins`. [Enabling plugins](plugins.md#enabling-plugins)

Merge these settings into your existing `config.yaml`. Keep your deployment's admin provider, signing key, and tool registrations. The example uses the standard `admin-tokens` provider and assumes the gateway is served over HTTPS.

```yaml
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: { sha256: "${BUSBAR_ADMIN_TOKEN_SHA256}" }
  cors:
    module: busbar-auth-cors
    settings:
      allowed_origins: ["https://app.example.com"]
      allow_methods: [GET, POST, DELETE]
      allow_headers: [authorization, content-type, mcp-session-id, mcp-protocol-version, last-event-id]
      expose_headers: [mcp-session-id, www-authenticate, retry-after]
      max_age_secs: 600
      credentials: false

auth:
  chain: [cors, keys]
  admin_auth: [admin-tokens]
  signing_key: { env: BUSBAR_SIGNING_KEY }
  policy:
    delegated_mint:
      enabled: true
      principals: { labels: { delegator: web-app } }
      max_ttl: 5m

tools:
  format: 2
  canonical_uri: "https://gateway.example.com/mcp"
  resource:
    allowed_origins: ["https://app.example.com"]
```

**List the page's origin in both places.** The CORS responder checks `identity-providers.cors.settings.allowed_origins` before answering a preflight. The tools plane independently checks `mcp.allowed_origins`, written as `tools.resource.allowed_origins` in format 2. Use the origin as the browser sends it, with the lower-case scheme and host and any non-default port. Paths, trailing slashes, `*`, and `null` are invalid CORS origins. List a development origin explicitly, including its port. [MCP endpoint configuration](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md)

`allow_methods` lists the methods the page will use after preflight. `allow_headers` lets the client send its bearer, JSON content type, and MCP session or resumption headers. `expose_headers` lets JavaScript read the session ID, bearer challenge, and retry delay. Both header lists default to empty.

`max_age_secs` controls how long the browser may cache a successful preflight (up to 7200 seconds). `credentials` defaults to `false`. Leave it there for an explicit bearer and use `credentials: "omit"` to keep cookies off gateway requests. Run `busbar --validate` with the deployment's plugin inventory and configuration before rollout.

## Mint on the application backend

Provision a data key for the backend with the label `delegator: web-app`. For an MCP server registered as `docs` with a published tool named `docs_search`, grant the key `allowed_tools: [docs, docs_search]`. Bind the key to the MCP audience `https://gateway.example.com/mcp`. The mint accepts a key bound to that audience when the deployment's issuer recognizes it as a protected resource. A delegate inherits its parent's audience.

After authenticating the application session and authorizing the user for that tool, the backend sends `POST /auth/delegate` to the gateway with its own `Authorization: Bearer <backend-key>`, `Content-Type: application/json`, and this body.

```json
{
  "scopes": { "mcp_server": ["docs"], "mcp_tool": ["docs_search"] },
  "ttl_secs": 300
}
```

The backend selects the scopes and lifetime. On success, Busbar returns `200` with `token`, `id`, and `exp`. Return the short-lived `bbd_…` token to the page over its authenticated application connection with `Cache-Control: no-store`. Keep the parent key on the backend. Retain the `id` there if the application needs to revoke access before expiry with `DELETE /auth/delegate/{id}`. [Delegated credentials](delegated-credentials.md)

## Open the MCP session from the page

Here `token` is the delegate the page received from its backend. The page initializes MCP and reads the session ID from the response.

```js
const response = await fetch("https://gateway.example.com/mcp", {
  method: "POST",
  credentials: "omit",
  headers: {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "docs-app", version: "1.0" },
    },
  }),
});
if (!response.ok) throw new Error(`MCP initialize returned ${response.status}`);
const sessionId = response.headers.get("mcp-session-id");
```

The browser sends the unauthenticated `OPTIONS /mcp` preflight automatically. When the origin, requested method, and all requested headers match, `cors` returns an empty `204` with `Access-Control-Allow-Origin: https://app.example.com`. The browser can then send the POST, where `keys` verifies the bearer. Use the returned session ID, negotiated protocol version, and bearer on subsequent MCP requests.

| What the browser sees | What to check |
| --- | --- |
| Preflight fails and the POST is absent in the Network panel | Compare the preflight's `Origin`, `Access-Control-Request-Method`, and `Access-Control-Request-Headers` with the responder settings. |
| Preflight succeeds, then MCP returns `403 invalid_origin` | Add the page's exact origin to the tools plane's allowlist as well. |
| The POST returns `401` | Inspect `WWW-Authenticate` and check the delegate's expiry and audience. Obtain a fresh delegate from the backend when it expires. |
| The POST returns `429` | Read `Retry-After` when present and wait before retrying. |

For an agents deployment that serves AG-UI or useChat, those browser routes also check the target agent's `browser_origins`. Configure the page's origin on the agent registration as well as on the CORS responder. See the agents plane's guide for supported routes and dialects. [A2A and agent browser routes](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md)
