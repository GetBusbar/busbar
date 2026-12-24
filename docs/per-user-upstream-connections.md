# Per-User Upstream Connections

Per-User Upstream Connections is a plane-agnostic Core Concept in Busbar. It allows any configured upstream member on any plane (`tools`, `agents`, `pools`, `decisions`, `streams`, or custom planes) to authenticate outbound calls using a per-caller OAuth grant managed by Core rather than a shared operator API key.

## Configuration

Attach an `auth.connection` block (or a named `identity-providers` instance) to any member under a plane's `D_UPSTREAM_PATH`:

```yaml
agents:
  billing:
    url: https://billing.internal.example
    auth:
      connection:
        authorization_endpoint: https://idp.example/oauth/authorize
        token_endpoint: https://idp.example/oauth/token
        client_id: busbar-billing
        credential: { env: BILLING_CLIENT_SECRET }
        redirect_uri: https://gateway.example/auth/connect/callback
        scopes: [billing.read]
```

Core owns grant storage, token refresh, challenge settlement (`STYLE_CHALLENGE`), and consent URL minting (`/auth/connect`). Upstream tokens are injected by Core onto outbound requests and are never exposed to plane plugins.

## Consent Flow and Neutral `RF_CONNECT_URL` Rendering

When a caller does not yet hold a valid grant for an upstream member (or when an upstream rejects a stale grant and triggers re-authorization):

1. Core mints a short-lived, caller-bound consent URL (`RF_CONNECT_URL`) and emits a `REFUSAL` record with status `403` and code `R_CONNECT_REQUIRED`.
2. Core delivers the refusal to the active plane via `P_ERROR` (on exchange 0) or `P_EXHAUSTED` (when the walk ends).
3. **Protocol-specific rendering:** A plane that understands `RF_CONNECT_URL` (for example, MCP's JSON-RPC `-32042` error response) may render the refusal in its native wire envelope.
4. **Core neutral HTTP 403 JSON envelope:** If the plane does not render a response for `R_CONNECT_REQUIRED`, Core automatically renders a neutral HTTP `403 Forbidden` JSON response containing `connect_url`:

```json
{
  "error": {
    "code": "connect_required",
    "message": "upstream connection required",
    "connect_url": "https://gateway.example/auth/connect?state=..."
  }
}
```

If no consent URL could be minted (for example, no redirect URI is configured), `connect_url` is omitted from the JSON body. This ensures per-user upstream OAuth works consistently across every plane without requiring per-plane boilerplate.
