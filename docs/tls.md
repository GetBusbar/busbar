# Inbound TLS and mutual TLS

TLS and mTLS for the client to Busbar hop: the `tls` block, certificate formats, client-certificate
authentication, certificate rotation and connection hardening. Every key is listed in
[Configuration: `tls`](configuration.md#tls).

## Native TLS termination

Busbar terminates TLS itself for the client to Busbar hop. Add a `tls` block to `config.yaml`:

```yaml
listen: "0.0.0.0:8443"
tls:
  cert: { file: /etc/busbar/tls/fullchain.pem }  # PEM cert chain, leaf first (secret reference)
  key:  { file: /etc/busbar/tls/privkey.pem }    # PEM private key (PKCS#8 / PKCS#1 / SEC1)
  # client_ca: { file: /etc/busbar/tls/ca.pem }  # OPTIONAL: see "Mutual TLS" below
```

Each of `cert`, `key` and `client_ca` is a **secret reference**: `{ file: /path }`, `{ env: VAR }`,
or `{ module: <secret-plugin>, settings: {…} }`. Bare path keys (`cert_file`, `key_file`,
`client_ca_file`) are not accepted. `cert` is a PEM chain with the leaf first (a CA's
`fullchain.pem`); `key` is PKCS#8 (`BEGIN PRIVATE KEY`), PKCS#1 (`BEGIN RSA PRIVATE KEY`) or SEC1
(`BEGIN EC PRIVATE KEY`). ALPN offers `h2, http/1.1`. A missing, unreadable or unparseable
cert/key/CA stops the process at startup naming the file; key bytes are never logged.

A listener without a `tls` block boots on a loopback address only; any other address is refused
unless its plaintext acceptance (`listen_insecure_transport`) is written with a reason, for example
when TLS ends at a load balancer. See
[Listeners without TLS](configuration.md#listeners-without-tls).

## Mutual TLS (client-cert auth)

Set `client_ca` (a secret reference resolving to a PEM CA bundle) to require **mutual TLS**: every
client must present a certificate that chains to that CA, or the handshake is rejected before any
request is processed. It runs before, and composes with, the `auth` chain. A rejected handshake
affects that one connection only.

Mutual TLS is mandatory by default. To let clients without a certificate through, set
`client_auth: optional` beside `client_ca`: a client that presents no certificate completes the
handshake, while one that presents a certificate is still verified against `client_ca` and refused
if it does not chain to it. `client_auth` is `required` unless you write `optional`, and `optional`
without `client_ca` is refused at config validation. An `optional` listener is not mTLS for the
admin plane: a network-exposed `admin_listen` whose `admin_tls` is `optional` is refused as
BUSBAR-3130 unless `admin_require_mtls: false` is set deliberately.

## Certificate rotation

Certificates are loaded once at startup, so rotation needs a restart, but not a shell. Push the
new material through the admin API, then restart in-product:

```bash
curl -X PUT http://localhost:8081/api/v1/admin/config/settings \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
  --data '{"tls": {"cert": {"file": "..."}, "key": {"file": "..."}, "client_ca": {"file": "..."}}}'
# -> {"reload_to_apply": ["tls"], ...}

curl -X POST http://localhost:8081/api/v1/admin/restart \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

The `PUT` stores the new material in the Store and reports `tls` under `reload_to_apply`
(restart-scoped, see [`PUT /config/settings`](admin-api.md#the-config-plane)). `POST /restart`
drains through the same graceful-shutdown path a signal takes, then exits for the supervisor to
restart it. If no process supervisor is detected, it refuses with `409` unless the request sets
`confirm: true`. With `config.locked: true`, or without admin access, replace the PEM files and
restart the service (e.g. `systemctl restart busbar`).

A TLS-terminating reverse proxy (nginx, Caddy, Envoy) in front of Busbar also works; the Busbar
listener behind it then needs its plaintext acceptance, as above.

## Connection-level hardening (slow-loris)

Every native listener bounds the request-read phase (`limits.request_body_read_timeout_secs`,
default 30 s) and, with a `tls` block, the TLS handshake (`limits.tls_handshake_timeout_secs`,
default 10 s), so a client that trickles bytes cannot pin a connection open. The bound covers
reading the request, not the response, so long streaming completions are unaffected. For an
edge-facing deployment, prefer the `tls` block or a reverse proxy / load balancer with its own
slow-client protection.

## Accepted handshakes and client compatibility

The listener negotiates TLS 1.2 and TLS 1.3 with AEAD cipher suites only. It refuses, with a
`handshake_failure` alert: TLS 1.0 and 1.1, every CBC suite, every RSA key-exchange suite,
SHA-1 and SHA-224 ECDSA signature schemes, and ed448. TLS 1.3 obsolete curves are strictly
refused: a client whose only offered group is x448 is refused with
`handshake_failure` and is never retried on another group. This affects Java 11 to 13 clients that
prefer obsolete groups; run them on Java 17 or later, or restrict their groups to x25519, secp256r1,
secp384r1 or secp521r1. An empty `ticket_request` extension is refused as `decode_error`.

## Post-quantum key exchange

Outbound connections offer the ML-KEM hybrid groups first. The listener accepts them and follows the
client's group order, so a client that lists a classical group first gets that group. The standard
build offers, in order: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1,
secp384r1, secp521r1. The Enterprise FIPS build negotiates TLS 1.3 only and offers SecP256r1MLKEM768,
SecP384r1MLKEM1024, X25519MLKEM768, secp384r1, secp256r1. The hybrid key shares make the first
ClientHello about 1.2 KB larger, so a middlebox on the outbound path must handle a ClientHello that
spans TCP segments.
