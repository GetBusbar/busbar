# Inbound TLS and mutual TLS

TLS and mTLS for the client to Busbar hop: the `tls` block, certificate formats, client-certificate
authentication, certificate rotation and connection-level hardening. Every key is listed in
[Configuration: `tls`](configuration.md#tls).

## Native TLS termination

Busbar terminates TLS natively for the client↔Busbar hop. Add an optional `tls`
block to `config.yaml`; when it is **absent**, Busbar serves plain HTTP exactly as
before (no behavior change). When present, Busbar handles the TLS handshake itself,
no sidecar required.

```yaml
listen: "0.0.0.0:8443"
tls:
  cert: { file: /etc/busbar/tls/fullchain.pem }  # PEM cert chain, leaf first (secret reference)
  key:  { file: /etc/busbar/tls/privkey.pem }    # PEM private key (PKCS#8 / PKCS#1 / SEC1)
  # client_ca: { file: /etc/busbar/tls/ca.pem }  # OPTIONAL: see "Mutual TLS" below
```

Each of `cert`, `key`, and `client_ca` is a **secret reference**, not a bare path: the
`{ file: /path }` form above reads PEM bytes from disk, and `{ env: VAR }` reads them from an
environment variable (or `{ module: <secret-plugin>, settings: {…} }` from a secret backend). Bare
path keys (`cert_file`, `key_file`, `client_ca_file`) are not accepted.

**Certificate & key formats.** `cert` resolves to a PEM certificate chain with the leaf
(server) certificate first, followed by any intermediates: exactly what most CAs
ship as `fullchain.pem`. `key` resolves to the matching PEM private key in PKCS#8
(`BEGIN PRIVATE KEY`), PKCS#1 (`BEGIN RSA PRIVATE KEY`), or SEC1
(`BEGIN EC PRIVATE KEY`) encoding. Busbar offers **h2, http/1.1** over ALPN: an h2-capable client speaks HTTP/2, an http/1.1-only client is served as before.

**Fail-fast.** Any missing, unreadable, or unparseable cert/key/CA file stops the
process at startup with a message naming the offending file: a misconfigured
certificate can never silently downgrade or half-start the listener. Key bytes are
never logged.

## Mutual TLS (client-cert auth)

Set `client_ca` (a secret reference resolving to a PEM CA bundle) to require **mutual TLS**: every client must
present a certificate that chains to that CA, or the TLS handshake is rejected before
any request is processed. This is transport-level zero-trust: only holders of a
cert your CA signed can establish a connection at all, with no service mesh or
external proxy. It composes with (and runs before) the normal `auth` token / virtual-key
check. A client with a missing or wrong certificate is dropped at handshake; the
rejection is contained to that one connection and never affects the server or other
clients.

## Certificate rotation

Certs are loaded once at startup, so rotation always needs a restart. It does not, however, need a
shell. Push the new cert/key/CA through the admin API, then restart in-product:

```bash
curl -X PUT http://localhost:8081/api/v1/admin/config/settings \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
  --data '{"tls": {"cert": {"file": "..."}, "key": {"file": "..."}, "client_ca": {"file": "..."}}}'
# -> {"reload_to_apply": ["tls"], "note": "... takes effect on the next restart ..."}

curl -X POST http://localhost:8081/api/v1/admin/restart \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

The `PUT` stores the new material durably (overlay-persisted) and reports `tls` under
`reload_to_apply`, which is restart-scoped, per the [`PUT /config/settings`](/docs/admin-api/#the-config-plane)
table. `POST /restart` then applies it: it drains through the same graceful-shutdown path a signal
takes (in-flight requests finish first), which is exactly why a restart on rotation is safe under
live traffic. That is the same guarantee this section always relied on, now reachable without
shelling in.
If no process supervisor is detected, the endpoint refuses with `409 conflict` unless the request
sets `confirm: true` (an unsupervised exit would leave Busbar down).

Without admin API access (or without a config overlay configured), the file-level fallback still
works: replace the PEM files on disk and restart Busbar directly (e.g. `systemctl restart busbar`).

**Reverse proxy alternative.** A TLS-terminating reverse proxy (nginx, Caddy,
Envoy) in front of a plain-HTTP Busbar still works if you prefer to manage certs
there: simply omit the `tls` block.

## Connection-level hardening (slow-loris)

The native listeners, with or without a `tls` block, bound the request **header-read**
phase (30 s) (and, with a `tls` block, the TLS handshake), so a client that completes the handshake
and then trickles request headers one byte at a time cannot pin a connection open
indefinitely. This applies to each of the N data-plane listeners alike. The bound applies
only to reading the request headers: it never limits a streaming response, so long model
completions are unaffected.

The same 30 s header-read bound applies to the plain-HTTP listeners (no `tls` block). For an
**edge-facing** deployment, still prefer the `tls` block, or front Busbar with a reverse proxy /
load balancer (nginx, Caddy, Envoy, an ALB), which terminates client connections and provides its
own slow-client protection. A plain-HTTP Busbar directly exposed to untrusted networks is not
recommended.
