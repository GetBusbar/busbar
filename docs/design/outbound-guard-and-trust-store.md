# Outbound destination guard and TLS trust store: one place for each

busbar 1.6.0 decides every outbound connection in core, in three places that every dialler goes
through: the **destination guard** (where a connection may go), the **transport-security gate**
(whether it may go without verified TLS), and the **outbound TLS trust store** (which CAs, pins and
client identity verify it). No plugin and no transport dials on its own: a plugin declares a need
(a transport and an egress class), and core's connector resolves, judges and dials. The operator
surface is in [the configuration reference](../configuration.md#outbound) and the codes in
[the diagnostics catalog](../diagnostics.md).

Code: `crates/busbar-core-connector/src/guard.rs` (the guard), `src/need/policy.rs` and
`busbar-plugin-abi` `host_side::caller::transport_verdict` (the gate), `src/tls/store.rs` and
`src/off_path/tls.rs` (the trust store), `crates/busbar-kernel/src/config/tls.rs` and
`config/sections.rs` (`outbound:`).

## 1. The destination guard

```yaml
outbound:
  block_private_addresses: true   # default
  proxy_resolution: local         # local (default) | proxy
security:
  blocked_metadata_hosts: []      # extends the metadata denylist
```

* **One guard, one resolution.** The guard judges the name, resolves it once, judges every
  answered address, and the dial goes only to an address it judged. An IP written in a URL is
  judged as that address; an alternate IPv4 encoding (hex, octal or a bare integer) is refused
  (`DEST_OBFUSCATED`) outside the loopback-allowed class.
* **Cloud metadata is refused unconditionally**, in every egress class, for every plugin and core
  caller: the built-in metadata names and addresses, IPv4 link-local, IPv6 link-local
  (`fe80::/10`) and `security.blocked_metadata_hosts`. Nothing admits it. The 1.5.5 carve-outs
  `security.allow_metadata_hosts`, `security.allow_all_metadata` and
  `providers.<p>.allow_metadata_hosts` are refused at validation (BUSBAR-3136); the first-boot
  upgrade removes them and names each removed entry (BUSBAR-3411).
* **Private addresses** (RFC 1918, loopback, CGNAT, `fc00::/7`, `fec0::/10` and the rest of the
  shared `ip_is_internal` predicate) are refused under `block_private_addresses: true` in the
  `default`, `provider` and `open-web` classes. The `loopback-allowed` class admits loopback and
  refuses other private addresses. The `operator-infrastructure` class (a database, secret service
  or directory the operator configured) is not held by the private refusal. A default-class need
  whose target comes from configuration is judged as operator infrastructure (`judged_class`).
* **Private reach is per registration.** There is no global hostname allowlist:
  `advanced.allow_destinations` was removed, and a configuration that still carries it loads with
  the key ignored and one warning line. A registration under `upstreams.<name>` that must reach a
  private target sets its own `allow_private: true`; the grant applies to that registration's
  selected route alone, never to another registration, a request-supplied URL or a callback. A
  non-boolean value, or `allow_private` on a stdio (`command:`) upstream, is refused naming the
  registration. A configured provider keeps private reach to its own base and token origins only.
  Private reach never admits metadata and never applies in `open-web`.
* **The node's own front door** is not told apart from another private or loopback address: it is
  refused unless the operator consented to that reach, and the admin API authenticates its callers.
* **Proxies.** With `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` set, `proxy_resolution: local`
  resolves the target, judges every answered address, and sends `CONNECT` to the judged address (a
  name that does not resolve locally is refused). `proxy` sends `CONNECT` by name: a name that
  resolves locally is still judged by address; one that does not is left to the proxy. BUSBAR-3149
  states the posture once at boot (redacted proxy endpoint, `NO_PROXY`, the mode) with a
  `config.egress_proxy` audit record.
* **Refusals.** A refused dial reaches the plugin as a refusal with no text. Core logs one
  rate-limited BUSBAR-5051 line (host, verdict and the repeats held) and writes one
  `egress.dial_refused` audit record.
* **Boot-time.** Every `outbound` key is read once at boot (restart to apply).
  `security.blocked_metadata_hosts` is re-published at each configuration commit.

## 2. Plugin ABI rules on egress

* **The operator-infrastructure class is a property of a configured target**, never a plugin's
  choice:
  * A plane JUDGE under `EGRESS_OPERATOR_INFRASTRUCTURE` is refused where the session reads it
    (the SDK's answer decoder, beside the check that the class is one of the five): the session is cut as
    the plane's fault, before the guard is asked (BUSBAR-6014). Content-named hosts are judged in the
    default or open-web class. `JUDGE_REFUSE_PRIVATE` lets a plane ask for a judgement stricter than the deployment's.
    JUDGE only answers a verdict; nothing dials because of it. The guard that answers it also judges
    every dial.
  * A plane instance's JUDGE name lookups are rate limited (64 a second, bursts of 128; BUSBAR-7114),
    on top of the resolver's bound of 64 lookups in flight, so a plane cannot use JUDGE as a DNS side
    channel.
  * An operator-infrastructure need over a framed transport (`http`, `grpc`) with no `target_from`
    is refused at declaration (BUSBAR-6017).
  * A carrier need (`tcp`, `unix`) in this class without `target_from` is still honoured in 1.6.x;
    the ABI states it is refused from 1.7.0.
* **The plane trust role `TRUST_PRIVATE_REACH` (4) is retired.** No trust key a plane declares
  grants private reach; private reach is core's own `allow_private` (section 1).
* **Offered names.** A TLS name a plugin offers (SNI and the name verified) must be the dialled
  host when the dial names a host, compared case-insensitively after IDNA; a dial to an IP literal
  may offer any valid host name (libpq `hostaddr` with `host`). Otherwise the open is refused
  before DNS and audited (`offered-name`). Trust anchors are always selected by the dialled host,
  never by the offered name.
* **No plugin can turn off verification.** There is no plugin-requested unverified path in the
  connector; the only waiver is the operator's `insecure_transport` (section 3).
* **CA via `trust_from`.** A settings-path `trust_from` holding a CA PEM is still accepted in 1.6.x
  and is deprecated: the ABI states it is refused from 1.7.0, and `outbound.tls` replaces it.

## 3. The transport-security gate

Every OPEN, STARTTLS and FETCH a plugin makes is judged, before the pool and before DNS, by
`transport_verdict` with the instance's core-held acceptance. busbar 1.6.0 connects only over
verified TLS; nothing is exempt, not loopback and not unix sockets.

```yaml
store:
  module: store-postgres
  settings: { ... }
  insecure_transport: { accept: plaintext, reason: "local socket on a single-tenant host" }
```

* `insecure_transport` sits beside `module` in an instance block (`store`, `secrets.<name>`,
  `identity-providers.<name>`, `hooks.<name>`, `export.<name>`), or in a plane's own top-level
  section. `accept` takes `plaintext`, `unverified_tls` or both, once each, with a `reason`.
  A malformed block, or one that covers nothing the instance declares, is refused (BUSBAR-3163).
* A TLS mode is always verified: an accepted `unverified_tls` waives nothing in 1.6.0 (trust the far end's
  key with `verify: pin`, or its CA, under `outbound.tls`). A destination without TLS
  (`http://`, `unix:`, a TCP need with no TLS mode) is refused unless it accepted `plaintext`. Each
  value admits exactly what it names.
* A `unix:` destination names an absolute socket path of at most 107 bytes (Linux's `sun_path` holds 108
  bytes with its NUL; the check is the same on every platform, so on macOS, whose `sun_path` holds 104, a
  path of 104 to 107 bytes passes it and fails when dialled): a 107-byte path passes this check, a 108-byte path, or one containing a NUL,
  is refused as an invalid open before anything is dialled.
* At `check`, an instance that declares an endpoint busbar would dial without TLS, with no
  acceptance, is refused before any connection opens (BUSBAR-3160); the message names the line to
  add.
* An instance running with an acceptance logs BUSBAR-3162 and writes a
  `config.insecure_transport_accepted` audit record at every boot. Each refused open writes an
  `egress.insecure_transport_refused` record, and admissions are counted in
  `busbar_insecure_transport_admitted_total{kind, instance, accept}`.
* A provider token endpoint takes `providers.<name>.insecure_transport`, admitted for a loopback
  `token_url` only.
* `plaintext: true` on an `outbound.tls.destinations` entry is refused at parse, naming
  `insecure_transport` as the replacement.

## 4. The outbound TLS trust store

```yaml
outbound:
  tls:
    roots: bundled                  # bundled (default) | system | none
    trust_anchors:                  # trusted for every destination, on top of roots
      - { file: /etc/busbar/ca/corp-root.pem }
    destinations:
      - match: ldap.corp.internal   # exact host, *.domain, IP or CIDR
        trust_anchors: [ { env: LDAP_CA_PEM } ]
        include_roots: false        # default: these anchors REPLACE roots + trust_anchors
      - match: ccp.corp.example.com
        pin_spki_sha256: sha256/<base64>
        client_identity: { cert: { file: /etc/busbar/ccp.crt }, key: { file: /etc/busbar/ccp.key } }
```

* **Base set.** `bundled` is the Mozilla set busbar ships (`webpki-roots`, 1.5.5 parity).
  `system` reads the OS bundle once at boot (`SSL_CERT_FILE` / `SSL_CERT_DIR` when set, else the
  distribution's bundle file); expired, non-CA and unparsable entries are dropped with one
  BUSBAR-3147 warning, and an empty bundle refuses the boot (BUSBAR-3140). `none` trusts only
  listed anchors; a TLS dial no anchor covers is refused (BUSBAR-3140).
* **Selection** is by the host the guard judged for the dial: never by a plugin-offered name,
  never by a proxy hop. Name entries match name dials; IP and CIDR entries match only IP-literal
  dials. `*.domain` matches names under the domain, never the apex; a wildcard over a single label
  (`*.internal`) is refused (BUSBAR-3145; public-suffix wildcards such as `*.co.uk` are not
  detected). A dial matching several entries trusts the union of their anchors. A matching entry
  that lists anchors replaces the base set and `trust_anchors` unless `include_roots: true`.
* **Pins and identity.** `pin_spki_sha256` (`sha256/<base64>`, one or a list) is checked on top of
  chain and name verification. `verify: pin` trusts the far end by its pinned key alone and
  requires at least one pin. `client_identity` is presented when the server asks; its key is read
  by core and never handed to a plugin.
* **Sources** are `{ file: <path> }`, `{ env: <NAME> }` or inline PEM. A secret-store reference is
  refused: the store is built before any secret plugin is reachable.
* **Validation at boot.** Every operator anchor must parse, hold only certificates, be an X.509 v3
  CA (`basicConstraints CA:TRUE`, and `keyCertSign` when `keyUsage` is present), be within its
  validity window (`notBefore` with five minutes' tolerance) and be accepted by rustls; otherwise
  the boot is refused (BUSBAR-3137). A malformed entry is BUSBAR-3148.
* **Fingerprints, audit and runtime sweep.** Anchor fingerprint logging (BUSBAR-3138), the hourly
  expiry sweep (BUSBAR-5048, BUSBAR-3139) and changed-file warnings (BUSBAR-5049) are specified in
  [the configuration reference](../configuration.md#outboundtls).
* **Failures.** A verification failure logs BUSBAR-5047 and writes an
  `egress.tls_verification_failed` record naming the host, the matching entries and the anchor
  fingerprints, never certificate bodies.
* **Revocation.** No CRL or OCSP checking in 1.6.x.
* TLS verifies the certificate and host name; `verify: pin` verifies the pinned key instead. An accepted `unverified_tls` waives neither in 1.6.0.

## 5. Codes

| Code | Slug | Meaning |
|---|---|---|
| 3136 | config-metadata-carve-out-retired | A retired 1.5.5 metadata carve-out key is set (Fatal) |
| 3137 | config-tls-anchor-invalid | An operator anchor failed boot validation (Fatal) |
| 3138 | config-tls-anchor-accepted | An anchor, or the base set, was accepted (info) |
| 3139 | config-tls-anchor-expiring | An anchor expires within 30 days |
| 3140 | config-tls-trust-empty | No usable trust anchor applies (Fatal at boot for `system`; dial refused for `none`) |
| 3145 | config-wildcard-over-public-suffix | A single-label wildcard (Fatal) |
| 3147 | config-tls-base-roots-dropped | OS bundle entries not used |
| 3148 | config-tls-destination-invalid | A malformed `outbound.tls.destinations` entry (Fatal) |
| 3149 | config-proxy-delegates-address-check | Outbound connections go through a proxy (info) |
| 3160 | config-plaintext-endpoint-refused | An instance would connect without TLS and has no acceptance (Fatal) |
| 3162 | config-insecure-transport-accepted | An instance runs with `insecure_transport` |
| 3163 | config-insecure-transport-invalid | A malformed `insecure_transport` block (Fatal) |
| 3411 | migrate-metadata-carve-out-removed | The upgrade removed a metadata carve-out key |
| 5047 | egress-tls-verification-failed | An outbound TLS handshake failed verification |
| 5048 | egress-tls-anchor-expired-withdrawn | The sweep withdrew an expired anchor |
| 5049 | egress-tls-anchor-file-changed | An anchor file changed; restart to apply |
| 5051 | egress-dial-refused | An outbound dial was refused |
| 6014 | plugin-call-refused-abi-rule | Plane JUDGE under operator-infrastructure |
| 6017 | plugin-declares-retired-abi-value | An untargeted framed operator-infrastructure need (Fatal) |
| 7114 | plane-judge-rate-limited | A plane instance past its JUDGE lookup rate |

Retired in 1.6.0, emitted by nothing: 3025, 3134, 3135, 3410 (the global allowlist and its
migration), and 5045.
