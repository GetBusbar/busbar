# Token exchange (self-serve keys)

A developer can exchange an existing identity provider (IdP) bearer token for a personal,
budgeted Busbar API key. The developer points their AI tool at Busbar and uses that key in
the tool's API key field.

## POST /auth/token

Obtain a token from your IdP for the audience configured in Busbar. Send it to
`POST /auth/token` as a bearer token. Busbar verifies it through the configured data-plane
auth chain, maps the verified roles to a team and allowed resources, and issues a key
from that identity.

A developer without a token can sign in on the `GET /auth/token` browser page instead. It shows
a button for each provider with a `browser_login` block whose native auth plugin declares login:
a redirect sign-in (GitHub, OIDC) or a username and password form (LDAP). The page
then issues the key the same way. Hosted sign-in needs `public_url` set to an `https` URL (`http` only for a
loopback host). [Login-capable auth plugins](plugins.md#login-capable-auth-plugins)

```bash
curl -X POST https://busbar.example.com/auth/token \
  -H "Authorization: Bearer $IDP_TOKEN"
# → {
#     "api_key":  "bbk_…",      # the personal key: use as your tool's API key
#     "base_url": "https://busbar.example.com",  # your configured public_url (empty if unset)
#     "key_id":  "vk_…",        # its stable id
#     "group":   "user:<sub>",  # the personal budget bucket it charges through
#     "exp":     1754006400     # expiry, Unix seconds (now + key_ttl)
#   }
```

The verified token supplies the caller's identity and limits the exchange to their own key.
A repeat exchange issues a token for the same key ID with expiry based on the exchange
time. To rotate its credential, use the admin API. [Key operations](admin-api.md#keys)

## Enable it

1. Install a native auth plugin that verifies bearer tokens (`M_VERIFY`), such as `oidc`.
   [Auth plugins](plugins.md#auth-plugins-kind-auth)
2. Define the provider under `identity-providers:` with the plugin's verification settings and
   add its name to `auth.chain`. Add a `browser_login` block only to also serve hosted sign-in.
3. Configure a Store and `auth.signing_key` for minting. Include `keys` in the chain so Busbar
   accepts the issued keys. Busbar requires an admin mint credential when `auth.chain` includes
   `keys`. The example uses the `admin-tokens` plugin, included in the default distribution.
   Install its signed tarball if your build omits it. Set `ADMIN_TOKEN_SHA256` to the SHA-256
   digest of the admin token in 64 lowercase hex digits. [Getting started](getting-started.md#install-and-run)
4. Bind a role the verifier asserts to a group and the resources it can use. Set `public_url`
   to include the client-facing base URL in the response.

```yaml
public_url: "https://busbar.example.com"
plugins: { enabled: true }                  # install the signed auth plugin in plugins.dir
store: { module: memory }                   # example Store; keys reset on restart
identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "${ADMIN_TOKEN_SHA256}" } }
  corp-sso:
    module: oidc
    settings:
      issuer: "https://login.example.com/<tenant>/v2.0"
      audience: "<audience>"
auth:
  signing_key: { file: /run/secrets/busbar-signing.key }
  key_ttl: 90d
  chain: [keys, corp-sso]
  admin_auth: [admin-tokens]
  role_bindings:
    corp-sso:                               # keyed by provider name
      "<sso-group>": { allowed_pools: [fast], group: engineering }
groups:
  engineering:
    child_default: { limits: [{ budget: 2000, per: month }] }
```

This example grants access to an existing pool named `fast`. Generate the signing key with
`busbar --generate-signing-key`. See the auth plugin's documentation for issuer, audience,
claim mapping and IdP setup.

> `"<sso-group>"` above is whatever your identity provider asserts as the role or group (for
> example, an app role value versus a group object ID, depending on the provider and the plugin's
> claim setting). See
> [the role-bindings note](configuration.md#authrole_bindings-provider-scoped-role-policy) and the
> auth plugin's own documentation before you bind a role.

## Admin actions and self-service

Exchange honors administrative actions on the caller's key. It can reissue a token and
update the key's scopes in place, or mint a new key if the caller has no existing key.

| Admin action on the key | The user's next exchange | How the admin lets the user back in |
|---|---|---|
| `PATCH /keys/{id} {"enabled": false}` (disable) | Refused, 403 `BUSBAR-4043`: "an administrator disabled it". Earlier tokens stay dead | `PATCH {"enabled": true}`: the same key comes back and its earlier tokens work again. Or `DELETE` |
| `POST /keys/{id}/revoke` | Refused, 403 `BUSBAR-4043`: "an administrator revoked it". **Revoked is permanent**. `PATCH {"enabled": true}` is refused with 409 `BUSBAR-4044` | `DELETE` lets the next exchange mint a new key with a new ID |
| `POST /keys/{id}/rotate` | Exchange issues a token for the rotated key. The pre-rotation token stays invalid | Nothing to clear |
| `PATCH /keys/{id} {"group": ...}` (regroup) | The key stays in the admin's group | Nothing to clear |
| `DELETE /keys/{id}` | The reset: a new key with a new id. Every token of the deleted key stays dead | Nothing to clear |

A second identity provider that asserts the same subject is refused (403 `BUSBAR-4043`, "it was
issued through a different sign-in provider"). To move a user to a new provider, delete the
old key so they can exchange a token from the new provider. While a principal transition
holds a subject, Busbar refuses its exchanges and its existing self-serve keys.

A refusal of a key on hold is recorded in the admin audit log as `self_serve.mint` / `rejected` on
`key:<id>#<reason>` (`disabled`, `revoked`, `expired`, `other_provider`). The response has the form
`{"error": "BUSBAR-4043: your self-serve key is on hold: ...
See https://getbusbar.com/docs/1.6/errors/BUSBAR-4043"}`. A refusal by policy is recorded on
`exchange:<provider>#<reason>` (`self_mint_disabled`, `unbound`, `over_ceiling`, `replay_lost`),
where `<provider>` is the name you gave the provider under `identity-providers:`. A key
that an exchange (`POST /auth/token`) issues is recorded as `self_serve.mint` / `applied` on
`key:<id>`, under `<provider>:<subject>`. A key that a hosted sign-in (`GET /auth/token`) issues or
rotates is recorded on `subject:<subject>`, under that subject. No row carries the key.

## Key facts

- **`auth.key_ttl`.** The default token lifetime is **90d**.
- **Budget auto-provisioning.** On first exchange, Busbar creates the `user:<sub>` group under
  the mapped team and copies limits from the nearest ancestor's `child_default`, if configured.
- **Direct IdP verification.** To accept IdP tokens directly while disabling self-serve minting,
  keep the provider in `auth.chain` and set `auth.policy.self_mint: false`.
  [Configuration](configuration.md#auth)
