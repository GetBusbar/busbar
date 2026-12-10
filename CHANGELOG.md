# Changelog

All notable changes to Busbar are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [1.6.0], 2026-12-06

### 1.6.0 release notes

- **Compatibility: the inbound TLS listener is AEAD-only and refuses obsolete TLS 1.3 curves; Java 11 to 13 clients are affected.**
  1.6.0 Changed: the TLS listener negotiates TLS 1.2 and TLS 1.3 only, with AEAD cipher suites only. It refuses (as `handshake_failure`): TLS 1.0 and 1.1; every CBC suite and every RSA key-exchange suite (so a client offering only CBC, or only static RSA key exchange, such as a TLSFuzzer fallback-SCSV or 0-RTT CBC-only probe, is refused); SHA-1 and SHA-224 ECDSA signature schemes; and ed448. A TLS 1.3-only ClientHello that lists an obsolete group (an RFC 8446 4.2.7 obsolete_RESERVED code point) is refused with an `illegal_parameter` alert, and a hello that also offers TLS 1.2 skips such groups. `secp521r1` (ECDH P-521) is accepted; x448 is not offered, so a hello whose only group is x448 (or any other group the listener lacks) gets `handshake_failure` for want of a common group. Java 11 to 13 clients that pin or prefer obsolete groups, or that cannot offer a modern group, cannot connect: run them on Java 17 or later, or restrict their groups to x25519, secp256r1 or secp384r1 (`-Djdk.tls.namedGroups=x25519,secp256r1,secp384r1` where the JDK supports the property). An empty `ticket_request` extension is refused as `decode_error`. Check a client with `openssl s_client -connect host:443 -groups X25519:P-256` before an upgrade. Key exchange is post-quantum first: every outbound connection offers the ML-KEM hybrids first, and the listener accepts them and follows the client's group order (rustls takes the client's preference), so a client that prefers a hybrid gets it and a client that lists a classical group first gets that group. The standard build offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, then x25519, secp256r1, secp384r1 and secp521r1, and its first ClientHello carries X25519MLKEM768 and x25519 key shares, so a peer with either needs no HelloRetryRequest and any other peer is asked for a group it has (`crates/busbar-crypto/tests/tls_pq_groups.rs`). The Enterprise FIPS build negotiates TLS 1.3 only (a TLS 1.2-only peer is refused with `protocol_version`) with TLS_AES_256_GCM_SHA384 and TLS_AES_128_GCM_SHA256 and offers SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519MLKEM768, secp384r1 and secp256r1 (busbar-lib-crypto-fips `fips-tls-policy.txt`, `tests/tls_groups.rs`, `tests/fips_tls_policy.rs`). The hybrid key shares make the first ClientHello about 1.2 KB larger (it spans more than one TCP segment); a middlebox that cannot reassemble a ClientHello across segments breaks outbound connections, as it does for current browsers.

- **TLS alerts and record handling follow the standard rows.** 1.6.0 Fixed: the listener answers each TLSFuzzer wrong-alert row with the alert the RFC names (a rustls fork repin to 5c5fe531 and later), including the plaintext `record_overflow` and 0-RTT `bad_record_mac` rows, the KeyUpdate ordering row, and what rustls queued while reading is now sent before the connection waits. A ClientHello is capped on its own size (not its record headers) and an oversized hello or record gets an alert, not a bare close. TLS 1.2 session tickets are issued and resumed by each listener. A cleartext HTTP/2 (prior-knowledge) connection whose only request the client resets stays open and answers its PING.

- **A refused TLS handshake ends with its alert and a clean close.** 1.6.0 Fixed: when the listener refuses a handshake while the client is still sending (for example a Finished padded past the handshake size cap, sent in many records), it sends its one alert, closes its sending side, and reads and discards the client's remaining bytes until the client closes. It no longer drops the socket and answers those bytes with a TCP reset that could reach the client before the alert (TLSFuzzer test-tls13-finished padding rows). The drain ends at the listener's existing handshake timeout at the latest, nothing read is kept, and the connection keeps its connection permit and count until it ends.

- **Plugin and upstream carriers.** 1.6.0 Fixed: the engine's installed carriers include `busbar-transport-ws` (framed-duplex, so WebSocket upstreams are dialled instead of refused `503` after 0 attempts) and `busbar-transport-grpc` (framed-messages, so gRPC-only A2A agents are dialled). An HTTP/2 dial no longer sends a sealed query value as filler in a Huffman-coded `:path` (the transport-http pin moves to 029438ab2d).

- **Configuration write-back is safe and keeps what you wrote.** 1.6.0 Fixed: a stamped boot's write-back no longer drops each registration's `hooks:` list, no longer replaces `${VAR}` slots with their resolved secrets, and writes lifted credentials atomically as authenticated `.busbar-sealed` files. The runtime opens these files with the deployment recovery key. A plugin's settled answer that names a host, port or origin the operator did not write is refused (BUSBAR-6020), the settle refusal never prints a resolved value, and every settings bag on the check and open path is held in one self-wiping tree.

- **Sign-in and conformance.** 1.6.0 Changed: the OAuth authorization server is oauth-as 1.2, which answers FAPI2 refusals to a validated client with a redirect (`error=invalid_request`, with `state` and `iss`) and a page only for an unregistered redirect URI or another client's handle; a replayed `request_uri` is refused twice without a second consent screen. Plugin authors: the store conformance suite adds an `{instance_index}` placeholder beside `{instance}`; the SDK has a `billing` feature (still under `count` in 1.6.0).

- **Plugin ABI.** 1.6.0 Changed: the plugin ABI is revision 4, stable and additive from here (additions are optional and plugin-declared; breaking changes only at 2.0). Revision 4 adds MCP outbound authorization (F6), HTTP holds with a per-caller stored opener (F2) and hook revision 2 for guardrails. The MCP plane adds `ask-pending` (F4): an ask on an output-gated route (stdio and HTTP) is held for its answer instead of refused.

- **Plugins and Console.** 1.6.0 Changed: Console's deploy chain gains a no-touch dev Create that ends with Setup complete, a first admin and a hosted licence, and refuses a dev Create that names a browser Setup key. Every plugin in 1.6.0 is built against the 1.6.0 engine pin and conformance-checked per plugin record.

- **A WebRTC call keeps its data channels when the browser changes ICE candidate pair.** 1.6.0 Fixed: core keeps one DTLS association per datagram session across its verified ICE candidate pairs (RFC 8842 §6): a record the far end sends on a newly selected pair is opened, and after a path rebind secured sends are sealed by the same association on the new pair instead of dropped. Chromium, which migrates the selected pair after DTLS, no longer loses a data channel close or messages sent after the switch. No wire or configuration change.

- **The plugin watchdog sets up its state when it starts.** 1.6.0 Fixed: the process plugin watchdog creates its process-lifetime state and runs its first tick before its start returns, so none of that state is allocated while a plugin's settings are open. No wire or configuration change.

- **Guardrails plugin.** 1.6.0 Added: the packaged guardrails plugin `busbar-hook-guardrails` (45 deterministic guardrails, 359 detection rules, 7 packs; monitor as a tap, enforce as a gate that masks, strips or blocks and fails closed; OpenAI, Anthropic, Gemini, Bedrock, Cohere, MCP and A2A formats, plain and streamed), configured from Console.

- **Oracle is available in the standard edition, with its password login on the Engine's crypto.** 1.6.0 Added: the packaged `busbar-store-oracle` store ships in the standard edition, and its Oracle O5LOGON login (PBKDF2-HMAC-SHA512 and AES-256-CBC) runs on the host crypto the Engine offers plugins from core ABI 2.2, which is the validated AWS-LC module in a FIPS build. Core 2.2 is additive: a plugin that does not ask for it keeps stamping core 2.1 and loads on 2.1 and 2.2 Engines. The FIPS edition ships no Oracle store (see Oracle is not available in the FIPS edition, below).

### 1.6.0 changes
- **A release is built once, and every later step promotes those bytes.** 1.6.0 Changed: the protected qa pipeline builds the release candidate once, with the binaries already reporting `1.6.0`. A release-candidate tag and the final tag compile nothing: each promotes the candidate's files by digest after every digest and receipt is checked, and the final ships exactly the files of the candidate its newest release candidate shipped. Each candidate keeps its own write-once record, so one cannot overwrite another's.
- **Release evidence is a signed SLSA Verification Summary Attestation.** 1.6.0 Added: each release's evidence record is accompanied by a `verification_summary/v1` attestation (a DSSE envelope signed with the release's Transit key) whose subject is the release's `SHA256SUMS`. It states `SLSA_BUILD_LEVEL_2` only when every evidence row passed, and `FAILED` otherwise; no higher level is claimed. Linux engine builds are made with `cargo auditable`, so the shipped binary carries its own dependency list.
- **The engine image is published to `registry.getbusbar.com` and Docker Hub.** 1.6.0 Added: `registry.getbusbar.com/busbar/engine:<version>` (and `:latest`) and the same image on Docker Hub are one signed digest, copied by digest and verified at both destinations before any tag moves.
- **Oracle is not available in the FIPS edition.** 1.6.0 Changed: the FIPS edition ships no Oracle store (`busbar-store-oracle`), and a FIPS Engine refuses a copy dropped in by hand. Oracle's password login needs MD5 and other steps no FIPS-validated module can run. Use the standard edition for Oracle.
- **A cleartext HTTP/2 client that cancels its only request keeps its connection.** 1.6.0 Fixed: on a listener serving HTTP/2 over cleartext by prior knowledge (`listen_insecure_transport`, no ALPN), a peer that reset its only open request (RST_STREAM) before its body was read got the whole connection closed (GOAWAY), and its later frames, a PING included, went unanswered. Core now recognises the HTTP/2 client connection preface at the start of the connection and treats the connection as multiplexed from its first byte; an HTTP/1.1 request reset before its body was read still closes the connection.
- **An idle connection closes 30 s after its last request.** 1.6.0 Fixed: an HTTP/1 keep-alive or HTTP/2 connection with no active request closes 30 s after its last request. A connection that only sent control frames (HTTP/2 PING, SETTINGS) after its last request was held open with no limit; control frames do not extend the 30 s. A request still uploading its body or still receiving its answer is never closed as idle. At the close the listener tries once, without waiting, to send the transport's goodbye (HTTP/2 GOAWAY), then drops the connection.
- **A TLS listener issues its own session tickets.** 1.6.0 Fixed: a listener built its TLS configuration with no ticket key, so a TLS 1.2 client was sent no `session_ticket` and TLS 1.3 resumption relied on a per-process session cache. Each TLS binding now seals tickets under its own key (TLS 1.2 `session_ticket`, TLS 1.3 PSK with `psk_dhe_ke` only, no 0-RTT); a ticket resumes only on the binding that sealed it and for at most 6 hours, the key rotates, and a key failure is a WARN on `busbar::tls::tickets`. A restart starts a fresh key, so earlier tickets fall back to a full handshake.
- **A TLS 1.3 listener answers a KeyUpdate while it waits for the rest of a request.** 1.6.0 Fixed: a client that sent part of a request and then KeyUpdate(update_requested), and waited for the server's KeyUpdate before sending the rest, waited forever: the answer was held for the server's next write (RFC 8446 section 4.6.3). The listener now sends it after the read.
- **TLS listeners answer malformed and refused handshakes with the alert the RFCs name, and refuse obsolete groups in TLS 1.3.** 1.6.0 Changed: a TLS 1.3 ClientHello that lists an obsolete group (RFC 8446 4.2.7 obsolete_RESERVED: the sect*/secp224r1-era codes and the arbitrary-curve codes) in `supported_groups` or `key_share` is refused with `illegal_parameter`. **Compatibility:** Java 11-13 list such groups in their TLS 1.3 hellos and are refused; upgrade Java, or set `-Djdk.tls.namedGroups=x25519,secp256r1,secp384r1`. 1.6.0 Fixed: records and handshakes that break the TLS rules now end with the alert RFC 8446/5246 name instead of another one (record_overflow before decryption for an oversized TLS 1.3 record; unexpected_message for a malformed ChangeCipherSpec, an empty alert, a plaintext handshake record after encryption starts or a repeated middlebox ChangeCipherSpec; missing_extension when only one of supported_groups and key_share is sent; illegal_parameter for an empty key share or a client CertificateVerify scheme that does not fit its key); a TLS 1.2 ECDHE ServerHello answers ec_point_formats; ECH extensions are ignored rather than refused.
- **TLS listeners accept every well-formed ClientHello however it is fragmented, and refuse oversized hellos and records with an alert.** 1.6.0 Fixed: a ClientHello near 64 KiB (or a smaller one split into small records) was cut off with a bare TCP close because the handshake buffer counted record framing; the cap now applies to the hello itself, at the largest size a well-formed ClientHello can have (131396 bytes). A hello declaring more is refused with `decode_error`, a plaintext record over 2^14 bytes and a record header over every record limit with `record_overflow` (RFC 8446 5.1, RFC 5246 6.2.1), instead of a close or a ServerHello. 0-RTT data the listener rejects is skipped once: a large rejected early-data flight no longer ends the connection with `bad_record_mac` after the handshake.
- **A TLS 1.2 listener with an ECDSA certificate signs with whichever SHA-256, SHA-384 or SHA-512 ECDSA algorithm the client offers.** 1.6.0 Fixed: a TLS 1.2 client offering only ECDSA with SHA-384 or SHA-512 to a P-256 listener got no ServerKeyExchange and the connection closed; in TLS 1.2 an ECDSA algorithm names only the hash (RFC 5246 7.4.1.4.1, RFC 8422 5.10). ECDSA with SHA-1 or SHA-224 alone is still refused (RFC 9155).
- **TLS listeners refuse a downgraded fallback first, skip obsolete groups when TLS 1.2 is offered, accept P-521 key exchange, answer KeyUpdate once per burst, and alert on a malformed ClientKeyExchange.** 1.6.0 Fixed: a hello carrying `TLS_FALLBACK_SCSV` below the listener's highest version is answered `inappropriate_fallback` (RFC 7507) even when it lacks other extensions, where it drew `handshake_failure`; a hello offering TLS 1.3 and TLS 1.2 that lists an obsolete group is no longer refused (only a TLS 1.3-only hello is); `secp521r1` (ECDH P-521, FIPS-approved) joins the listener's key exchange groups; several KeyUpdate requests read before the listener's next application data are answered with one KeyUpdate; a truncated TLS 1.2 ClientKeyExchange is answered `decode_error` instead of a close with no alert. TLSfuzzer against transport-http, pipeline 77417.
- **TLS listeners ignore every Encrypted Client Hello extension body.** 1.6.0 Fixed: an `encrypted_client_hello` or `ech_outer_extensions` extension whose body began with something decodable but carried bytes after it refused the hello with `decode_error`; a listener without ECH now ignores these extensions whatever their bodies (RFC 8446 4.2), as it already did for a body that does not decode. A repeated one is still refused. TLSfuzzer against transport-http, pipeline 78578.

- **Inbound TLS can verify a client certificate without requiring one.** 1.6.0 Added: `tls.client_auth: optional` (beside `client_ca`) lets a client with no certificate complete the handshake, while a certificate that is presented must still chain to `client_ca`. The default, `required`, is unchanged: a `client_ca` still means mandatory mTLS. `optional` without `client_ca` is refused at config validation, and an `optional` `admin_tls` does not count as mTLS for `admin_require_mtls`, so a network-exposed admin listener with it is still refused (BUSBAR-3130).
- **TLS listeners send HSTS, and every answer sends `X-Content-Type-Options: nosniff`, by default.** 1.6.0 Added: every answer over a TLS listener (a plane's or an upstream's answer, a refusal such as the answer to `GET /`, an admin answer) carries `Strict-Transport-Security: max-age=31536000`, and every answer, plaintext or TLS, carries `X-Content-Type-Options: nosniff`. Neither replaces a header the answer already carries, and plaintext answers never carry HSTS (RFC 6797). Configure them under `telemetry.response_headers`: `strict_transport_security` (`enabled`, `max_age`, `include_subdomains`, `preload`; the last two default `false`) and `content_type_options`. Both are restart-to-apply. The fingerprinting headers (`server_timing`, `route_policy`) stay opt-in and off. testssl.sh no longer rates a Busbar TLS listener `HSTS not offered` or `security_headers --`.
- **A registration's `auth: { connection: ... }` form forwards the connection plugin's keys.** 1.6.0 Changed: core requires only `redirect_uri` (its callback path) and no longer requires or types `issuer`, `client_id`, `authorization_endpoint`, `token_endpoint`, `resource` or `scopes`. Every key but `credential` reaches the plugin's settings verbatim, so a plugin's discovered-mode keys (`issuers`, `client_metadata_url`, `client_name`) need no core release. `resource` defaults to the registration's `url`. An optional `credential` secret reference reaches the plugin as its instance credential. A form that states all seven 1.6.0 keys means what it meant before. See [configuration](docs/configuration.md#a-registrations-own-auth-form).

- **`--validate` names the crypto features the linked backend refuses.** 1.6.0 Added: on a backend that refuses any (the FIPS edition), a valid `busbar --validate` prints `crypto: <backend> refuses <names>`: each algorithm the backend refuses, by the name its refusal carries. `EXTERNAL_PLUGINS` is not listed: a FIPS build loads the third-party plugins `plugins.trust` admits and names each as not Busbar-FIPS-attested. A configured feature that needs one is refused when it is used; the standard build refuses none and prints no such line.

- **Dropped-in plugins are admitted on Windows and macOS.** 1.6.0 Fixed: `busbar.exe` and the macOS binary booted with compiled-in plugins only and ignored a signed plugin in `plugins.dir` (the loader admitted dropped-in images on Linux alone), and the admin API refused to inspect a native plugin off Linux ("a native plugin is inspected only on Linux"). Both now run every Linux step: the verified bytes are checked against the manifest's sha256 and signature under `plugins.trust`, the stamp and its fingerprints agree with this engine, the manifest matches, then the same bytes are staged to a fresh file in the private staging directory (Windows: held read-only with read sharing only; macOS: `0400`), re-verified at its name before and after the load, and the header checked; the refusals and their codes are Linux's.

- **A request head past core's caps is refused.** 1.6.0 Changed: the native listener stops the connection, as for a malformed head and before anything is charged or copied, when the decoded head holds more than 256 field lines, more than 64 KiB of head records, or a path and query over 16 KiB.

- **Host services refuse oversize plugin arguments.** 1.6.0 Changed (plugin authors): a record key, list prefix or chain scope over 1024 bytes (`records.get`, `records.list`, `record_write`, `record_transaction`, `observe_chain_life`), a record transaction naming more than 64 chains, an inspection answering more than 1024 sessions, and a ticket record over 65,536 bytes are refused at the host service instead of being copied.

- **`busbar-plugin-pack pack --native` works on Windows.** 1.6.0 Fixed: on `x86_64-pc-windows-msvc` the packer refused every native image ("native pack inspection requires a platform with the native staged-image loader"), so no Windows plugin pack could be made. It now inspects a Windows image as on Linux and macOS: the verified bytes are staged to a fresh pinned file in the private staging directory, loaded on the permanent plugin worker, the header stamp and `former_names` checked and the describe run, then unloaded; the same refusals apply.

- **Money is written by one batch per node per flush interval; the ledger recovery routes are gone.**
  1.6.0 Changed: every finished unit's spend and metering are accrued in memory and committed by the node's own batch once per `advanced.usage_flush_interval_ms` (a crash loses at most that interval, or the interval plus the stall limit, the larger of 2 s and three intervals, while the store cannot commit; past the stall limit money-bearing requests are refused `503 durability_unavailable` with `BUSBAR-2060` logged once per stall); a graceful stop commits one final batch and exits 0 when it applied and the writer retired, 75 when it applied but the writer did not retire, 70 when it did not apply. 1.6.0 Removed: `POST /api/v1/admin/ledger/recovery/list` and `POST /api/v1/admin/ledger/recovery/resolve` and their audit actions `recovery_list` and `recovery_resolve`: no ledger operation is left undecided, so there is nothing to list or resolve. A store holding custody written by a pre-release 1.6.0 build refuses the boot (`BUSBAR-9029`). See [the admin API](docs/admin-api.md#ledger-views-no-retained-operation-recovery).

- **Busbar does not back up or restore the Store.** 1.6.0 Removed: `POST /api/v1/admin/store-restore`, which only ever refused, is gone (it answers `404` like any unknown path); back up and restore the Store with your database's own tools, and Busbar detects a restored Store at start (see [backup and restore](docs/operations.md#backup-and-restore)).

- **A request's credential lines are paid for before any token is decoded.**
  1.6.0 Changed: the credential judges of a native route (sender constraint, bound-carrier scan, audience check, core keys, core-issued credentials) share one reading of the head's `authorization`, carrier and proof lines, and core asks the owner of core-issued credentials once per line whether its token is key-bound (the same reading that answers the head's sender constraint) instead of asking again in the bound-carrier scan. That reading is charged to the request before any judge decodes a token. A request that cannot pay for it gets the capacity outcome the walks gave before, now before any token is decoded: on a data, upgrade or core-key route the request is ended unanswered and the connection closed; on a data route it is also counted in the refusal counts the flusher writes (`authenticate` / `credential_budget`, status 0, only this charge: every other capacity failure keeps its own count) and warned at most once a minute per listener; the unrouted judgement answers it as a denial (its `401` path, as when an earlier walk could not pay) and the token exchange and the delegate surface answer `503`. Before, a presentation the sender constraint refused was answered `401` even when the request could not pay, because that reading was not charged. Every outcome for a request that can pay is unchanged. A `keys` entry carrier, or a chain member's credential header, named as the proof-of-possession field (`dpop`) is now refused when the configuration is loaded, validated or applied (BUSBAR-3181) (previously accepted, and a proof presented on it was read as a credential); a member that declares that field as its proof carrier is unaffected.

- **`/metrics` and `/metrics/hooks` are served on the admin listener only.**
  1.6.0 Changed: 1.5.5 served them on the data listener (`listen`, default `:8080`) behind a virtual key, once a `module: prometheus` export instance was configured. 1.6.0 serves them only on the admin listener (`admin_listen`, default `127.0.0.1:8081`) behind the admin chain (read-only scope is enough), governed by `telemetry.enabled`; the data listener answers `404`. Repoint scrape jobs at the admin listener and give them an admin credential. See [the upgrade guide](docs/migration-1.6.md#metrics-moves-to-the-admin-listener).

- **Three metric families are renamed.**
  1.6.0 Changed: `busbar_pool_queued` is now `busbar_member_set_queued`; `busbar_key_tokens_total` is now `busbar_key_units_total` (with a `unit` label); `busbar_bucket_tokens` is now `busbar_bucket_units` (its `tier` label is now `unit`). The old names are not emitted, so dashboards and alerts on them return no data until rewritten. See [the upgrade guide](docs/migration-1.6.md#renamed-metric-families).

- **`advanced.worker_threads` sets the data worker count again, as in 1.5.5.** 1.6.0 Fixed: the key was accepted and ignored, so every node ran one data worker per usable CPU core. A stated count now starts exactly that many data workers (read once at start; a reload or document edit that changes it is reported as pending a restart); unset, one per usable core as before. A count above 128 runs 128 (said once at start, never refused); `0`, a negative number and a non-number are refused when the configuration is read, naming the key. `BUSBAR_WORKER_THREADS` (over the key) and `TOKIO_WORKER_THREADS` (for an unset key) choose the count again in the order 1.5.5 used; one that is not a positive integer is said once (`BUSBAR-3029`, never echoing its value) and the next source decides.

- **A plane's JUDGE name lookups are rate limited per plane instance.**
  1.6.0 Added: a plane instance may make core resolve at most 64 names a second through JUDGE
  (`JUDGE_RESOLVE`), in bursts of 128, on top of the limit on lookups in flight. A lookup past that is
  not made: the plane is answered `DEST_UNRESOLVABLE`, the refusal is counted
  (`busbar_plane_judge_rate_limited_total`), and busbar logs it once per process as BUSBAR-7114. The
  refusal is audited as `plane_judge_rate_limited` at most once a minute per plane instance; the row
  names the instance and states the refusals held since the last row, never the destination. A
  judgement the name alone decides costs none of the allowance.

- **A plane JUDGE in the operator-infrastructure egress class is refused.**
  1.6.0 Changed: a plane's JUDGE intent stating class 2 (operator-infrastructure) cuts the session as
  the plane's fault, before the destination guard is asked, logged as BUSBAR-6014. Before, it was
  judged, and because that class refuses no private address a plane was told "allowed" for one (no
  dial followed the answer). Judge a destination a plane names in the default, provider, open-web or
  loopback-allowed class. The unused `dest.judge` host service is removed.

- **Hook signal, export stream and export field names are kind-generic.**
  1.6.0 Changed: core names kinds, never a plugin, so the names that carried a plugin word moved: signals `requested_model` to `requested_member` and `response_tokens_out` to `response_units_out`; stream `decisions` to `routing`; fields `pool` to `member_set`, `model` to `member`, `model_requested` and `model_served` to `member_requested` and `member_served`. Stream numbers and field bits are unchanged. 1.6.0 Removed: the export streams `prompts` and `completions` (never produced; their ids 7 and 8 are retired in the export kind, never reused, and an export image that declares either is refused; `content` is the one content stream), and the export fields `provider`, `tokens_in`, `tokens_out`, `messages`, `content` and `finish_reason`, each one plane's record shape rather than a kind word (a plane states such a value as its own declared fact, which a logs sink receives as `attr.<name>`, `attributes` or `usage`; the `costs` stream carries `usage`); their bits stay unused, and the upgrade drops them from a `fields:` list with a note. Also removed: the `request_tool_count` hook signal, the `REQUEST_HAS_TOOLS` request flag and the `PJ_TOOL_COUNT` projection fact (a plane states such a count as its own projection field); hook signal bits after it move down by one. Hook and export plugins rebuild; the full 1.5.5 to 1.6.0 table is in [the upgrade guide](docs/migration-1.6.md#hook-signal-export-stream-and-export-field-names) and [the plugin SDK guide](docs/migration-1.6.md#hook-signal-export-stream-and-export-field-names).

- **Hosted GitHub, OIDC and LDAP sign-in through native auth plugins.**
  1.6.0 Changed: a native auth plugin that declares login serves hosted sign-in at `/auth/token`
  when its provider has a `browser_login` block. GitHub and OIDC sign in by redirect: Busbar
  creates the state and nonce and checks the state before the plugin is called; the plugin checks the
  nonce against the identity provider's answer. Busbar accepts each sign-in once, sends the browser
  only to the origin of the authorization endpoint the provider's settings name (`authorize_base`,
  `authorization_endpoint` or `authorize_url`; no other setting qualifies, an OIDC `issuer` included), limits redirect sign-in begins per source, and
  returns the browser to `<public_url>/auth/token`. LDAP signs in through Busbar's username and password form, which forwards only those two fields to the plugin. Hosted sign-in needs top-level `public_url` set to
  an absolute `https` URL (`http` only for a loopback host) and `auth.signing_key`; boot and reload
  are refused without either. A provider whose plugin declares no login is refused at boot and reload while it has
  `browser_login`; a redirect provider whose settings name no authorization endpoint (GitHub: set
  `authorize_base`) leaves only that login unserved, with a warning (BUSBAR-3177), and boots.
  [Login-capable auth plugins](docs/plugins.md#login-capable-auth-plugins)

- Connections for all five planes are in [the connection catalog](docs/providers.md), scoped delegates in [delegated credentials](docs/delegated-credentials.md), nested route isolation in [architecture](docs/architecture.md), response screening in [output gates](docs/hooks.md#output-gates) and deploy-time session closure in [readiness and shutdown](docs/operations.md#readiness-propagation-before-shutdown).

- **A budget is a hard ceiling for a live session or stream; `on_exhaustion: finish` opts a limit out.**
  1.6.0 Added: a session or stream unit (realtime voice, a WebSocket session, a held stream; 1.5.5
  had none) is cut at the usage report whose priced usage dries a budget limit in the key's group
  chain, overshooting by at most that one report, and what it used is metered and settled. A request
  unit, streamed or not, is not cut: it was admitted exactly and finishes, as in 1.5.5. A `budget`
  limit may declare `on_exhaustion: finish` to let the live sessions on it run on (still bounded by
  `session_max_secs`); `finish` is the only value, and any other value, `null`, or the key on a
  non-budget limit fails validation. 1.5.5 had no `on_exhaustion`, so a 1.5.5 config is unchanged.
  The admin group read (`GET /api/v1/admin/groups`, `GET /groups/{name}`) gains `on_exhaustion` on a
  limit that sets it, and the admin config form's budget limit accepts it.

- **Planes are named by their noun: `models`, `tools`, `agents`, `streams`, `decisions`.**
  1.6.0 Changed: the plane keys (and aliases) `llm`, `mcp`, `a2a`, `streaming` and `decision` are now `models`, `tools`, `agents`, `streams` and `decisions`, and the plane repositories and crates follow (`busbar-plane-models`, `busbar-plane-tools`, `busbar-plane-agents`, `busbar-plane-streams`). The key is the value of the `plane` label on `busbar_plane_requests_total` / `busbar_plane_request_duration_seconds`. Unchanged: every config section (`pools:` and `models:` stay the models plane's, `tools:`, `mcp:`, `agents:`, `agent_push:`, `streams:`, `decisions:`), the dialect labels (`mcp`, `a2a`, `openai_realtime`), the mount paths (`/mcp`, `/a2a`, `/v1/realtime`) and diagnostic numbers. See the [migration guide](docs/migration-1.6.md#plane-names-in-integrations) for plugin-specific prefixes and the stdio credential variable. **Upgrading from 1.5.5 needs nothing:** 1.5.5 had only the models plane, and its lanes and metering rows never carried the plane key. **1.6.0-dev testers wipe their stores:** the tools, agents, streams and decisions planes' lanes, fee lanes, plane rate cards, metering rows and plane-owned records carry the plane key, so a store written by an earlier 1.6.0-dev build holds them under the old key; there is no migration for 1.6.0-dev data.

- **busbar-crypto-backend API 7: ECDSA P-384 signing/ASN.1 verification and RSA-2048 key generation, removing rcgen from the backend.**
  1.6.0 Changed: a backend crate swapped in for `busbar-crypto-backend` states `API = 7` and provides `ecdsa_p384::{generate_pkcs8, from_pkcs8, verify_asn1, KeyPair}` and `rsa::generate_pkcs8_2048`, and drops the backend's `test-support` (`testing::rcgen`) module; any other API fails to compile with "busbar-crypto-backend API must be 7". The facade's `test-support` builds test X.509 certificates over `x509-cert` and `busbar-crypto` (`testing::cert`).

- **busbar-crypto-backend API 6: PBKDF2-HMAC-SHA512 and raw AES-256-CBC, for core 2.2's host crypto.**
  1.6.0 Changed: a backend crate swapped in for `busbar-crypto-backend` states `API = 6` and provides `pbkdf2_hmac_sha512` and `aes_cbc::{encrypt, decrypt}` (AES-256, no padding, whole 16-byte blocks, the output exactly as long as the input, nothing of the input left in it on an error); any other API fails to compile with "busbar-crypto-backend API must be 6". The conformance suite checks NIST SP 800-38A F.2.5/F.2.6 and PBKDF2-HMAC-SHA512 known answers (c = 1 with a 4-byte salt is the optional refusal site 3, as for SHA-256).
- **Plugins: core 2.2 host crypto, and stamping follows use.**
  1.6.0 Added: the host algorithms `PBKDF2_HMAC_SHA512` (33), `AES_CBC_ENCRYPT` (100) and `AES_CBC_DECRYPT` (101), and the SDK methods `HostExt::pbkdf2_sha512_into`, `aes_cbc_encrypt_into` and `aes_cbc_decrypt_into` behind the SDK feature `core-2-2`, so a legacy database login (Oracle O5LOGON) runs on the Engine's crypto. Only a plugin built with `core-2-2` stamps core 2.2 and needs a 2.2 Engine; every other plugin stamps core 2.1 and keeps loading on 2.1 and 2.2 Engines. An Engine without them answers the three numbers INVALID.
- **busbar-crypto-backend API 5: the incremental SHA-384 and SHA-512 (Sha384State, Sha512State) a plugin digest stream runs on.**
  1.6.0 Changed: a backend crate swapped in for `busbar-crypto-backend` states `API = 5` and provides `Sha384State` and `Sha512State` (`new`, `update`, `finish`) beside `Sha256State`; any other API fails to compile with "busbar-crypto-backend API must be 5". The host's digest streams (plugin `HashStream`, crypto `alg::DIGEST_START`..`DIGEST_ABORT`) run on them, so a plugin hashes bytes that arrive over many calls through the engine's crypto, buffering nothing; SHA-1 stays one-shot only.

- **busbar-crypto-backend API 4 also lets a backend own one root config section (CONFIG_SECTION, accept_section).**
  1.6.0 Changed: a backend crate swapped in for `busbar-crypto-backend` states `CONFIG_SECTION` (`None`, or the one top-level key it owns) and `accept_section`, which judges that block before any listener binds, on `--validate` and on reload; a refusal is `Error::SelfTest(code)`, shown verbatim. The software backend owns no section, so the default build's config schema is unchanged and an unknown top-level key is refused as before. The unreleased `backend 4` line of `ci/crypto-api.pin` is re-pinned.

- **`GET /info` states the admin API revision, `api_revision`: 1.6.0 serves revision 1.**
  1.6.0 Added: 1.5.5 states none (a client reads that as revision 0). The revision is one number per
  release and does not move between builds of a release; a client gates a member or operation added at
  revision N on `api_revision >= N`.

- **A credential without the grant is told `insufficient_scope`, in the spec's words.**
  1.6.0 Changed: an admin call whose credential authenticated but lacks the scope is `403 forbidden` with reason `insufficient_scope` (was `scope_insufficient`), `details.required_scope` and `details.required_verb` (were `needed_scope` and `needed_verb`), and `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required_scope>"` (RFC 6750 §3.1). A data-plane key without the grant for what it names (and a verified identity whose roles earn no key) is `403` with `error="insufficient_scope"` in the Bearer challenge (the route's declared parameters, such as MCP's `resource_metadata`, kept) and `insufficient_scope` as core's body code (was `permission_denied`). A guarded config write without the `If-Match` that `auth.require_if_match: true` requires is `428 precondition_required` (RFC 6585 §3; was `invalid_request`). Refusals are unchanged: only their codes, header and body shape.

- **An admin hook write reopens the hook before it answers.**
  1.6.0 Changed: `POST /hooks`, `PUT` and `DELETE /hooks/{name}` and `PATCH /hooks/{name}/settings` build a new configuration generation as a reload does, opening every hook it leaves with its settings, persisting the overlay, then publishing; the next call runs on the reopened hook and a deleted hook is closed. The edited hook's own refused open answers `400` `hook_no_ack`; any other refusal of the candidate answers the new reason `config_candidate_refused` (`details: {cause, detail}`). Nothing commits on a refusal and the running generation keeps serving; a refused write leaves the hooks' metric series as they were.

- **Every node writes the durable admin audit log, each to its own chain (HA).**
  1.6.0 Changed: 1.5.5 took one durable audit writer and a second node detached its durable sink. Now each node appends to its own hash chain in the shared store (`chain` = its stable node id, `node.id` or the identity its data directory keeps, so a restart continues the chain; `seq` and `prev_hash` count within it), every chain is verified on its own at boot, and a 1.5.5 store's single chain stays readable as the closed chain `admin`. `GET /audit` reads the store: without `chain=` it merges every chain by time, with `chain=<id>` it is one chain in `seq` order, and each page lists every chain (`chains`). Disclosure change: the exported `events` stream gains `node_id` (the chain) in its default and pinned fields.

- **Key access is deny by default (security).**
  1.6.0 Changed: a key or role binding reaches only the kinds it is granted: per plane `allowed_<root term>` (`allowed_pools`, `allowed_tools`, `allowed_agents`, `allowed_decisions`, `allowed_streams`; never pluralised, any other spelling refused) is a list (those items), `["*"]` (every item of that kind) or `[]`/absent (none), so a key with no `allowed_*` reaches nothing and a newly installed plane is reachable by no existing key until granted. The upgrade keeps 1.5.5 reach: every key and binding keeps `allowed_pools` as it had it, and one with none gets `allowed_pools: ["*"]`.


- **busbar-crypto-backend API 4: VALIDATION (Option, None until a certificate reference), the checked operations, no DTLS provider; contract frozen by ci/crypto-api.pin.**
  1.6.0 Changed: a backend crate swapped in for `busbar-crypto-backend` states `VALIDATION` (validated mode derives from it alone) from API 4 on, and its `Error` and `rsa::Scheme` variants are frozen; the contract now states `API = 5` (the API 5 entry above) and any other API fails to compile with "busbar-crypto-backend API must be 5". API 4 drops API 3's DTLS provider and per-session certificate (`dtls_provider`, `dtls_self_signed`, `DtlsCert`) and the facade's `dtls` module: core never called them, and the DTLS crate behind them (dimpl) drew record nonces, its cookie secret and the handshake Random from its own RNG instead of the backend's (#288). The facade and backend now link no third-party random source, which `busbar-ci-checks crypto-graph` holds. The backend contract is hashed into `ci/crypto-api.pin` (one line per API); a contract change raises the API. The conformance suite is the facade's `conformance` feature, without `tls` or the backend's `test-support`, and reports the optional refusal sites through `conformance::refusals()` and the pin line as `conformance::CONTRACT_PIN`.

- **busbar-crypto-backend DTLS_API 2: the DTLS provider is back beside the backend contract, drawing only the backend RNG; contract frozen by its own `dtls` line in ci/crypto-api.pin.**
  1.6.0 Added: the facade's `dtls` module (`dtls_provider`, `dtls_self_signed`, `DtlsCert`) is always present; its `dtls` cargo feature, on in the default build, reaches a backend's `DTLS_API = 2` items on dimpl 0.9.0 plus the provider-random change, taken from the MattJackson/dimpl fork at an exact revision (upstream as algesten/dimpl#219, merged, unreleased; no vendored copy ships in the tree; DTLS_API 2 moved the pinned dimpl from 0.7.6, which no release carried, to 0.9.0, so rand 0.9 and der 0.7 leave its graph) that draws every random byte (handshake Random, cookie secret, GCM explicit nonce, timer jitter) through the provider's `SecureRandom`, which the software backend backs with its DRBG (#288). Without the feature, or with a backend that states no DTLS (FIPS), both calls answer `ProviderUnavailable`. The backend contract stays API 4: a backend without DTLS items builds unchanged, and the feature asks a backend for no cargo feature beyond `tls`.

- **`busbar --migrate-config` and `busbar --migrate-overlay` are removed; the first boot migrates.** 1.5.5 operators ran `--migrate-config` to convert a config and `--migrate-overlay` to import a file overlay. 1.6.0 has neither: either name is now the CLI's unknown-option usage error (exit 2). The first boot of a 1.5.5 `config.yaml` (no `config_version`) migrates it once, in place, stamps `config_version: 1`, keeps the original as `config.yaml.1.5.5`, and folds a 1.5.5 overlay file into the same write. BUSBAR-3401 to 3404 are retired and keep their pages.

- **A plane member's upstream credential rides out a source outage until its lease ends.**
  1.6.0 Changed: a renewal that cannot read the source (unavailable, internal fault, an empty or non-text value) keeps the held credential until `lease_ttl_ms` runs out and retries with a jittered backoff, reported as `BUSBAR-8026`; a source that answers not-found or permission-denied twice, one second apart, drops it at once (`BUSBAR-8027`, cause `revoked-at-source`), and a lease that ends unrenewed reports `BUSBAR-8027` when it ends. Renewal starts at half the lease, or five minutes before it ends when that is later (`refresh_ahead_s`, default 300), on a bounded pool so one hung source never delays another member (owner-signed 2026-11-12).
- **A running plugin instance takes a rotated secret with no reload.**
  1.6.0 Changed: every 30 seconds busbar re-reads each unleased secret reference a running plugin instance resolved through its secret handles (a leased value still renews at its lease end), so a rotated value, such as a `{file:}` token replaced on disk, is used by the instance's next request with no reload and the old value stays masked. A failed re-read keeps the old value, reports `BUSBAR-8028` (at most once a minute per instance) and is audited as `plugin.credential.rotate`, degraded. A value written into an instance's settings when it opened still takes effect on reload or restart. busbar drives no `tick` for a secret or auth plugin instance; a plugin that refreshes its own credential reports its failures under its own `BUSBAR-<plugin>-NNNN` codes. `BUSBAR-8029` is retired (nothing emits it). Secret plugins may open in two steps (PENDING).

- **`GET /stats` lanes drop the `limit` alias.**
  1.6.0 Removed: `limit` is gone from each lane record (owner CLEAN-1.6, no aliases); read `max_concurrent`, which carries the same value.

- **A hook rewrite the plane cannot apply fails closed (security).**
  1.6.0 Fixed: when a plane answers a `prompt: rw` hook's rewrite with "does not fit this request"
  (`R_INVALID`), the rewriting hook has failed and its `on_error` applies: `reject` refuses the
  request with the 503 instead of sending the original, unredacted content upstream. A `prompt: rw`
  hook that names no `on_error` now defaults to `reject` (config and admin API alike; other grants
  keep `nothing`), and a rewrite is audited `modify` only once the plane has applied it.

- **Hook API change:** configuration and admin writes require `module` and `phase`; use
  `phase: [response]` for a single stage. Hook responses omit `at`; clients read `fires_at`.
  One-shot configuration and overlay migration convert old `plugin`/`at` fields.

### Upgrade notes

- **A private or loopback destination needs the operator's allowlist on every outbound path, and the first boot from 1.5.5 writes it.** 1.6.0's destination guard refuses a private, loopback, CGNAT or unique-local destination unless the operator allowlisted it: `providers.<p>.allow_private: true` for a provider, whoever wrote its `base_url` (writing it in `config.yaml` is not consent); `allow_private: true` on a plane registration; and the origin in a plugin instance's `private_reach` for an identity provider, secret store, directory, store, exporter or hook (`https://host[:port]`, `http://` on loopback, or the new `tcp://host:port` for a database or directory that upgrades in band or speaks plaintext). Without it a call fails and BUSBAR-5051 names the host and `allow_private`; boot is not refused for a provider, while an instance that cannot reach its host fails its open. 1.5.5 dialled these hosts with no allowlist, so the first boot from 1.5.5 writes `allow_private: true` or a `private_reach` entry for every configured target whose host is, or resolves to, a private or loopback address (names such as `ollama.internal` are resolved), with one report line and one `migrate.private_reach_added` audit row each. A deployment already running a 1.6.0 pre-release does not rerun the upgrade: add the keys by hand. The egress proxy you configure stays reachable on a private address. Cloud metadata and link-local stay refused in every case.

- **A core audit flusher that ends unexpectedly refuses record-creating requests at once.** If the
  flusher ends before its stop (a panic in a flush, or its task is lost), requests that need a
  record are refused with 503 `durability_unavailable` from that moment until the process is
  restarted, with a `DURABILITY_STALLED` error logged; before, the node kept admitting paid work it
  would never record. A graceful stop is unchanged.

- **Pool-scoped keys reach only their pools on every path (security, #462).** A key restricted to
  some pools now reaches only those pools on every plane path, native and legacy. Before, a plane
  seat with no declared scope kind let it walk every pool and reach every command registration. A
  key restricted this way is now refused (`Scope`) on a plane route unless the request's own
  resource selection covers it, and it loses the walk if it is narrowed after admission. A key with
  no restriction is unchanged. An empty resource selection never admits any key.

- **Credential sign-in attempt limiter (security).** The admin API throttles repeated failures
  from the same source, answering 429 `rate_limited` (BUSBAR-8108) with Retry-After after 50
  refused credentials within five minutes. When an ingress or load balancer fronts Busbar,
  set `client_address.trusted_proxies` and select the forwarded header with `client_address.header`
  so the limiter can identify each client. [Client address](docs/configuration.md#client_address)

  The hosted credential form at `/auth/token` (LDAP's) has
  these protections:
  - Hosted credential sign-in refuses the 4th failed attempt for one account within 15 minutes with 429 "Too many sign-in attempts" and Retry-After, without contacting the directory.
  - Hosted credential sign-in limits each client source (20 failures per 15 minutes per IPv4 address or IPv6 /64, with /48 and /32 aggregates, 30 submissions per minute) and answers 429 with Retry-After.
  - Credential sign-in writes audit records auth.login_throttled, auth.login_failed and auth.login_succeeded (first per account and window, within a per-node budget, with a suppressed-count summary).
  - Hosted credential sign-in answers 503 "Couldn't reach your provider" without contacting the directory when the core store or the signing key is unavailable, when the login plugin could not be started, or while a method's outage breaker is open.
  - A provider timeout, 5xx or 429 reaches the sign-in caller as 503 with the provider's Retry-After (clamped to 1–3600 s, default 5 s).
  - The hosted login cookie is __Host-busbar_login with Path=/, MACed with its issue time, and single-use: a forged, expired or replayed cookie is answered 400 "Sign-in session expired".
  - Hosted credential sign-in forwards only the fields the login plugin declared, each once, and refuses a form that repeats a declared field with 400 "Sign-in didn't finish".
  New codes BUSBAR-4033..4042, BUSBAR-4045 and BUSBAR-3133. A login plugin may report
  `reject_hint: account_locked` on a declined credential.
  [Login attempt limits](docs/configuration.md#login-attempt-limits)

- A2A `message/send` no longer answers `502 plane_panic` under concurrency: task quota changes
  queue in memory instead of racing on the shared quota row, a release lost to a store race is
  recorded with the terminal task and drained later, and a fresh task the store could not record
  answers `503` with `Retry-After: 1` and a rejected audit row. **Dev testers:** stores written by
  v1.6.0-dev.1 to dev.3 may hold A2A task rows that still count against the active-task limit;
  re-initialise their A2A task records. No 1.5.5 store is affected (A2A tasks are new in 1.6.0).

- A plane's `request` answer is held to the host's projection caps: ONE document per answer (a
  CONVERSATION or a CONTENT, never both, never twice; a CONVERSATION's size is held by the request
  body limit), a CONTENT of at most 4 MiB, each declared PROJECT_FIELD key at most once (a plane
  declares at most 64, each value at most 1,024 bytes) and each projection fact id at most once.
  Past a cap the answer is refused as a plane fault and counted by
  `busbar_hook_project_over_cap_total{part}` (`conversation`, `content`, `fields`, `facts`); the
  warning names the plane instance, the record tag and its size, never its bytes, and is
  rate-limited (the 1st, 2nd, 4th, 8th... refusal of an instance). A hook's REWRITE is held to the
  cap of the document it replaces (4 MiB for a CONTENT, the plane's whole-answer limit for a
  CONVERSATION). The hook stage takes a plane's document by move, so a request holds at most two
  copies of it (the plugin's answer buffer, wiped at its release, and the stage's wiping buffer).
- Every hook call is counted and timed: `busbar_hook_calls_total{hook,point}`,
  `busbar_hook_call_failures_total{hook,point,reason}` and
  `busbar_hook_call_duration_seconds{hook,point}`, by the hook's configured name and its call point
  (route, rewrite or notify). Each series is resolved once per hook and point, so a call adds no
  allocation.
- Cross-dialect Bedrock document requests use a neutral attachment label when the source filename is not a valid native document name.
- Cross-dialect Anthropic answers omit unrepresentable citations with a named warning and audit record instead of inventing source indices.
- Cross-dialect Bedrock citations use source web locations without reinterpreting answer offsets as source-document coordinates.
- Cross-dialect Anthropic delivery refuses malformed tool arguments with a native error. The provider-reported usage is retained for observation on the record; a streamed answer bills the work already delivered, and a buffered refusal is not billed (nothing reached the caller).
- Gemini-dialect clients on reasoning backends: on a chat turn, `candidatesTokenCount` counts the answer
  only and the thinking is reported as `thoughtsTokenCount`, per Google's `UsageMetadata` (total = prompt +
  candidates + thoughts + toolUsePrompt). `totalTokenCount` and Busbar billing are unchanged. If an
  upstream reports more reasoning than output, no split is written: candidates keeps the full output,
  `thoughtsTokenCount` is omitted and a warning is logged.
- JSON output mode on an Anthropic-dialect lane is carried or refused, never dropped. A JSON output
  mode with a schema (OpenAI Chat `response_format: json_schema`, Responses `text.format:
  json_schema`, Gemini `responseMimeType: application/json` with `responseSchema` or
  `responseJsonSchema`, and the Cohere and Bedrock-Converse equivalents) rides native
  `output_config.format` on a lane that declares `native_structured_output`, and is refused with 400
  `invalid_request` and the reason on any other (undeclared lanes default to false: `z.ai`,
  operator-defined Claude-on-Vertex and any custom `protocol: anthropic` provider). A JSON output mode
  **without** a schema (`json_object`, Responses `text.format: json_object`, Gemini
  `responseMimeType: application/json` alone, the schema-less Cohere and Bedrock-Converse forms) has no
  Anthropic form and is refused with 400 on every Anthropic-dialect lane; send a JSON schema instead.
  1.5.5 answered 200 with free prose. There is no failover on this refusal: in a pool mixing capable
  and incapable Anthropic members, the request gets 400 whenever the walk picks an incapable one.
  Bedrock (`protocol: bedrock`) egress is unchanged. **Migration:** on each `protocol: anthropic`
  provider you define, add `model_capabilities: [{models: [<globs>], native_structured_output: true}]`
  for the models whose provider documents `output_config.format` structured outputs (on Vertex, use
  the Vertex model IDs: `claude-sonnet-4-5@...` matches `claude-sonnet-4-5*`).
- The shipped `anthropic` provider uses native structured outputs for every model Anthropic documents
  for them: Mythos 5.x/preview, Haiku 5.5, Haiku 4.5, Opus 4.8, Opus 4.6, Opus 4.5, Sonnet 4.6 and
  Sonnet 4.5, in addition to Opus 4.7, Opus 5.x, Sonnet 5.x and Fable 5.x. Models Anthropic does not
  list (Opus 4.1 and older) refuse a JSON output mode with 400.
- Every request a plane-llm egress refuses as unrepresentable writes a `rejected` audit row, action
  `egress.unrepresentable`, naming the reason and the member: JSON output mode on Anthropic,
  tool-input validation, malformed-for-egress requests, requests that cannot be written onto the
  egress protocol, transcription `srt`/`vtt` and unwritable audio refusals, chat-handle write errors,
  invalid prompt-cache controls on OpenAI Chat / Responses requests (same-dialect or cross-dialect),
  an unrewritable routed multipart model, and an Anthropic body with duplicate keys ("ambiguous or
  malformed request JSON"). Before, no row was written. Status codes and messages are unchanged.
  These refused requests reached no provider, so under the refused-unspent rule they no longer count
  against the caller's request-rate limit. Token, fee and spend figures are unchanged.

### Breaking changes

- A provider whose `api_key` reference does not resolve refuses boot (`BUSBAR-8020`) and refuses an admin apply or reload. A keyless local upstream must declare `api_key: none` (do not combine it with `jwt-bearer` or `oauth-client-credentials`; 1.6.0 does not yet refuse that combination); migration does not insert it.
- A provider `auth` word that no admitted auth plugin implements (a bare word that names no `identity-providers` instance) now fails `--validate` and boot with "no admitted auth plugin implements the outbound style `X`; write `module:`". 1.6.0 builds before this fix accepted it and sent no auth; fix the word or bind the credential with `module:`.
- Private and loopback destinations are refused on every outbound path unless the operator allowlisted them (`outbound.block_private_addresses`, new in 1.6.0, defaults to `true`; 1.5.5 had no private-address guard and dialled a configured private host). This covers providers, identity providers, secret stores, directories, stores, exporters, hooks, A2A peers, streaming upstreams and WebSocket dials. A provider or plane registration sets `allow_private: true` (writing a provider's `base_url` in `config.yaml` is not consent) and a plugin instance lists the origin in `private_reach`; the first boot from 1.5.5 writes both for every configured private target (see Upgrade notes). `advanced.allow_destinations` is removed.
- An identified principal that earns no governance key (no roles, or unbound roles) is refused with `403` `insufficient_scope`; 1.5.5 admitted it ungoverned and booked its spend to `anonymous`. Bind its roles in `role_bindings`.
- A request whose key row has a passed `expires_at` is refused with `401`, and the refusal is audited.
- When an auth plugin's `max_inflight` is full, or an inbound auth plugin's `verify` gives no verdict (for example an OIDC key set that is unavailable), a data-plane request is answered `503` with `Retry-After: 1` instead of `401`. On the admin API a verifier at its `max_inflight` limit answers like a rejected credential (`401`, unchanged from 1.5.5); only a failed or faulted verifier answers `503` with `Retry-After: 1` there. A rejected credential is still `401`.
- An identity provider with `browser_login` is refused at boot or reload when its native auth
  plugin declares no login, or when top-level `public_url` is not an absolute `https` URL without
  user info (`http` only for a loopback host). The message names
  `identity-providers.<name>.browser_login`. Inbound verification and `POST /auth/token` use
  `auth.chain`. [Login-capable auth plugins](docs/plugins.md#login-capable-auth-plugins)
- A hook with `on_error: reject` whose transform fails answers `503`; 1.5.5 passed the request through.
- A plugin signed by a retired Busbar release key is refused as `retired_key`, including when the key is listed under another publisher or `allow_untrusted` is enabled.
- `POST /api/v1/admin/keys` with `issue: ["sigv4"]` (1.5.5's `issue_aws_credential: true`, which 1.6.0 refuses as an unknown field with `400`) and no at-rest key answers `409 conflict` and writes nothing. The secret access key is now stored sealed (AES-256-GCM); keys minted by 1.5.5 are re-sealed once a key is configured.
- `POST /api/v1/admin/ledger/amend-rate-history` needs only a `full` admin grant. `auth.operator_pub` is gone; drop it, and stop signing corrections.
- `POST /api/v1/admin/keys/{id}/rotate` answers `400 invalid_request` for an id over 64 characters, not `404`.
- There is no `POST /api/v1/admin/adjust`: the count-correction verb was removed before 1.6.0 shipped (1.5.5 had none). A role binding naming `adjust` in `verbs:` fails validation.
- The admin API reads its credential only from `Authorization: Bearer`; the `x-admin-token` header is no longer read, and the OpenAPI document's `adminToken` security scheme is gone.
- `admin_auth: []` is refused at boot; delete it and configure the operator token. 1.6.0 has no anonymous admin posture.
- A fallback, least-bad or queue hop refused upstream with 401/403 is answered in Busbar's ingress-native auth-failure envelope (not the upstream's body) and trips the lane's breaker, as the primary hop already did.
- A same-dialect Anthropic stream cut mid-flight ends on an `error` event with `error.type: api_error`; a Bedrock ConverseStream ends on `internalServerException`.
- A request translated between dialects no longer has an unrepresentable value substituted (an unsupported Bedrock image format relabelled `png`, Gemini `thinkingBudget: -1` sent as `medium`): the field is dropped with a warning and audit row, and a wrong-typed one is refused with the caller's own 400.
- A chat request whose `stream_options` is not a JSON object is refused with `400`; 1.5.5 forwarded it.
- A reserved-name configuration refusal is one generic sentence linking https://getbusbar.com/docs/1.6/errors/BUSBAR-3101.
- A store refuses a different record at an already-used task-event sequence as a fork. A store plugin refuses an `op_id` replayed with different fields (`STORE_OPID_CONFLICT`).
- The LDAP auth plugin fails closed on a malformed reply or hostless URL, fails fast on an overrunning length, and caps inbound replies at 16 MiB.
- A configuration apply that first writes a plane section (`mcp:`, `agents:`, `streams:`, `decisions:`) the process did not load at start is refused whole with `400` naming the section; write it in the config file and restart. A plane loaded but not opened accepts the change and lists it under `reload_to_apply`.
- An `mcp:` block with an empty `auth.chain` refuses to start.
- Set the console log filter with `log:` in configuration or `--log` for one run. A set `RUST_LOG` produces one warning and is ignored. An invalid filter at startup produces a warning and falls back to `info`.
- The streaming plane declares only its far-end protocols, `openai_realtime` and `gemini_live`: a provider a `streams.models` member names with `protocol: openai` or `gemini` is refused; write `openai_realtime` or `gemini_live`. `twilio_media_streams` is a caller-side word and is refused as a provider protocol. `streams.session.model` must name a `streams.models` member.
- Two different plane images that declare the same scope kind (for example two images that both walk `pool`) refuse to start, naming the kind and both images: a grant or limit under a kind reaches only the image that declares it. The first-party planes declare disjoint kinds; one image under two aliases still starts.

### Billing and metering changes

- Rate cards are a dated history: a new card applies from its effective date, and spend already booked keeps the price in force when the request arrived. `GET /api/v1/admin/usage` reports `rate_card_version` and accepts `?as_of=`. Applying a config no longer reprices spend in the `/metrics` series. After a rate-card edit and a restart, key and group budget reads can differ from `/admin/usage` for the same consumption.
- Fallback, least-bad and queue hops to an OpenAI Chat lane now bill streamed usage; expect spend to rise for traffic that fails over.
- Gemini turns that use server-side tools record tool-use prompt tokens separately as `tool_use_prompt_tokens`, and an unpriced tool-use class adds no charge; every itemized Gemini count is ledgered, and an unexplained total gap is ledgered as `unitemized_tokens`.
- Every provider-reported count is ledgered under its own class: `classifications`, `web_fetch_requests`, `images`, `audio_ms` and Bedrock `guardrail_*`. An OpenAI transcription answered in its own dialect, billed nothing in 1.5.5, is now metered.
- A stream that fails or is cancelled after its first byte keeps its charge for the tokens that streamed, and the request-budget unit is not returned.
- A stream that dies mid-flight (an OpenAI-compatible inline error chunk, a Cohere `ERROR` finish) is no longer served and billed as a completed one; the breaker records the fault.
- A request or session that fails (the plane or the session broke) has its flat fee refunded from the window bucket it was charged to, even after the window rolled. A session Busbar itself ends on purpose (a budget cut, a core-decided cut, an admission revoked mid-session) keeps the fee its plane reported.
- A session whose provider fails before any usage was recorded is not charged its session fee: a WebSocket session whose provider connection breaks or closes with a provider-side code (1001, 1002, 1006, 1011 to 1014; 1002 also when the transport finds bad data from the provider), or a WebRTC call whose provider answer is refused. The close codes need the WebSocket transport plugin (`transport-ws`) that reports them; an older one reports every close as a normal end, which keeps the fee. The fee is also kept once usage has been recorded, on any other close code, when Busbar's own time limit ends the session or Busbar itself refuses to send a message, and when a WebRTC call just ends. A provider connection found broken while sending still releases it. Usage reported after the failure is still billed.
- A request that asks for a stream gets a stream in the caller's dialect, even when the upstream answers with one whole body (audited as `egress.stream_synthesized`).
- An upstream that is down is counted and billed nothing, as in 1.5.5.

### New

A plane is loaded once, at start, when the configuration uses it. A plane that the configuration
did not use at start cannot take its first section on a running process. A `POST /config/apply`,
`POST /config/reload` or `POST /config/validate` whose document first writes such a section is
refused whole with `400`, and nothing is stored or changed. The message names the section and the
plane and says to write the section in the config file and restart. If a plane was loaded at start
but not opened, a change that first writes its section is accepted. That plane serves nothing until
the next restart, and the answer says so the way 1.5.5 named a newly declared plugin route:
`reload_to_apply` lists the section and `note` explains. `GET /config` lists the same sections under
`reload_to_apply`. Every one of these fields is omitted when nothing is pending, so a 1.5.5
configuration's answers are unchanged.

<a id="behaviour-identical-to-155"></a>

### Compatibility with 1.5.5

The upgrade tests cover boot, validation, configuration migration, the admin API, LLM dialects, failover, billing, metrics and Store plugins. The historical ledger preserves observations from the published 1.5.5 binary. The [change register](#owner-signed-changes-from-155) gives the expected differences and identifies the historical cells for comparison. For plugin rebuilds and configuration changes, see the [migration guide](docs/migration-1.6.md).

For a request whose upstream is down, the published 1.5.5 cell `billing|key-usage|upstream-down-refunded` records one request, zero tokens and zero cents. The upgrade must preserve all three values.

### Owner-signed changes from 1.5.5

Each entry identifies an operator-visible change and its decision record. The parity references give the scope of each comparison.

- **A provider's completed answer bills its stated usage when a cancel overtakes it.**
  1.6.0 Changed: once the provider's answer completes (the plane said done), a cancel for any reason
  (client gone, deadline, budget cut, drain or reload) bills the usage the provider stated, where
  1.5.5 billed 0. This includes streams, and a cancel that arrives while busbar is still reading the
  final piece. The line is priced at, and attributed to, the pool member and provider that actually
  served the answer. If the final report could not be priced, its count was refused, or the client
  left before busbar read it, the line bills the last accepted report. The unit's checkpoint record
  then carries `unread` and the audit log has a `plane-usage-unread` row (`BUSBAR-5046`), both
  stating the reason. A refused final count bills that way whether or not a cancel overtook it
  (1.5.5 billed 0 for a non-streaming answer); the refused count itself is never billed (it is
  audited, not billed). A session bills exactly the usage it accepted, once, whatever its ending: a
  session that fails (a plane fault, a refused count) bills the usage busbar accepted before it
  failed, and no longer bills nothing; a session dropped before its end bills the usage accepted so
  far, and a request whose far end was dialled stays counted. A final report that cannot be priced
  writes `BUSBAR-5046` `plane-usage-unread` and leaves the unit unresolved.
- **A request that asks for a stream gets a stream.**
  1.6.0 Changed: a request that asks for a stream is answered as a stream in the caller's own dialect even when the upstream answers with one whole body; the conversion is audited (`egress.stream_synthesized`) and billed from the upstream's body.
  1.5.5 relayed such an answer as one `application/json` body to a caller that asked for
  `stream: true`. busbar answers in the caller's dialect and mode (owner, 2026-10-27).
- **A stream cut mid-flight ends on the error its spec names.**
  1.6.0 Changed: an Anthropic-dialect stream cut mid-flight ends on an error event whose `error.type` is a published type (`api_error`), with the text in `error.message`, as the Anthropic spec says.
  1.6.0 Changed: a Bedrock ConverseStream cut mid-flight ends on an exception frame whose `:exception-type` is the spec's union member name `internalServerException`.
  1.5.5 wrote the message text into Anthropic's error type and `InternalServerException` on the
  Bedrock frame (owner, 2026-10-26).
- **Hosted key-refresh implementation requires same-origin navigation.** The refresh handler
  allows rotation only on a same-origin navigation from Busbar's own page. In 1.5.5, a
  cross-origin navigation could trigger rotation and invalidate the signed-in user's prior
  key. After upgrade, native plugins have no hosted refresh flow. Use the admin API to rotate
  a key. [Key operations](docs/admin-api.md#keys)
- **An identified principal with no grant is refused.** A caller that an auth module identifies
  (for example an IdP-verified user) but that earns no governance key, because it has no roles or its
  roles are unbound, now gets HTTP 403 with `insufficient_scope`. 1.5.5 admitted such a caller ungoverned: no pool
  ACL, no budget, and its spend was booked to `anonymous`. Bind the principal's roles in
  `role_bindings` to admit it.
- **A current configuration can run without a Store.** Omit `store:` to run without one. Validation identifies each configured feature that needs durable records. On upgrade, a 1.5.5 configuration that omitted its Store keeps its previous behaviour: the upgrader writes the single linked ephemeral Store explicitly (`memory` in the standard build). With no such Store or several candidates, it asks the operator to choose. See the [migration guide](docs/migration-1.6.md#a-store-less-155-configuration-gets-the-store-it-ran-on).
- **Config migration explains how to configure a required missing signing key.** When the migrated
  auth chain uses `keys` without `auth.signing_key`, the YAML and migration summary tell the
  operator to generate a key and configure a secret reference. Validation and boot still require
  that key; migration does not generate one.
- **A published 1.5.5 JSON-contract plugin no longer loads.** Plugins speak the memory ABI only; boot
  refuses a 1.5.5 plugin, including the four published store plugins, with a message naming the
  rebuild against the 1.6.0 SDK (spec lines 1387-1389, section 11.8, "an owner-signed
  customer-visible break"). A compiled-in plugin and a dropped-in one are the same thing.
  **Migration:** install the 1.6.0 releases and rebuild any third-party plugin; see
  [the SDK migration note](docs/migration-1.6.md#plugin-authors-rebuild-against-the-160-sdk) and [the plugin guide](docs/plugins.md).
- **Private and loopback destinations are refused on every outbound path unless the operator allowlisted
  them.** `outbound.block_private_addresses` is new in 1.6.0 and defaults to `true` (1.5.5 had no such guard and
  dialled a configured private host with no allowlist). A provider or plane registration on a private or loopback
  host, or on an internal DNS name that resolves to one, sets `allow_private: true` on its own entry, whoever wrote
  its `base_url`; a plugin instance (identity provider, secret store, directory, store, exporter, hook) lists the
  origin in `private_reach` (`tcp://host:port` for a database or directory). A refused call logs BUSBAR-5051 naming
  the host and `allow_private`. The first boot from 1.5.5 writes these keys for every configured private target,
  resolving names, and audits each one (`advanced.allow_destinations` is removed; spec lines 616-620, "the
  default-true change from 1.5.5 is signed off").
- **A hook with `on_error: reject` whose transform fails answers 503, and a hook granted
  `prompt: ro|rw` sees tool-call arguments and tool results** (spec line 1358, the two owner-signed
  exceptions of 2026-10-02, HOOK Q1 and Q2). Both are described further below.
- **A store refuses a different record at an already-used task-event sequence as a fork**, where the
  published store plugin overwrote it (spec lines 1200-1202, Q79-fork-refusal, "signed as an accepted
  difference").
- **A plugin signed by a retired Busbar release key is refused** (`retired_key`), including when
  `plugins.trust.allow_untrusted` is enabled or the key is listed under another publisher. The
  refusal names the retired key.
- **A virtual key whose stored `expires_at` has passed is refused.**
  1.6.0 Changed: a request whose key row carries an `expires_at` at or before now is refused with the same `401` as an expired token, and the refusal is audited like every other credential refusal; the admin views still show the stored `expires_at`.
  1.5.5 stored the field but enforced only the signed token's own `exp`, so a key row expired out of
  band (a restored backup, a hand-edited or migrated store) kept admitting (owner-signed 2026-10-30).
- **Every operator-facing error carries a permanent code and a docs link.**
  1.6.0 Changed: config and boot refusals (`--validate` and startup), the first-boot migration errors and warnings, and CLI errors read `BUSBAR-NNNN: <what is wrong>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-NNNN`, and admin API error responses add a top-level `code` (`BUSBAR-81xx`) beside the unchanged `error` object.
  The codes are the diagnostics catalog's (one registry: `crates/busbar-kernel/src/diagnostics/catalog.toml`), never reused, and every code has a generated page under `/docs/1.6/errors/`. A reserved-name refusal now reads ``a pool may not be named `hooks` (reserved in `pools:`)``; data-plane error bodies are unchanged (owner decision 2026-11-12).
- **A reserved-name refusal is one generic sentence.**
  Reserved-name refusal: a configuration that names a registration with a reserved word is refused with one generic sentence that names the word and links https://getbusbar.com/docs/1.6/errors/BUSBAR-3101, the page that lists every reserved name.
  1.5.5 spelled each reserved word's role inline (owner-signed 2026-11-12).
- **The LDAP auth plugin differs from 1.5.5 in three ways:** a malformed reply or a hostless URL
  fails closed instead of panicking, an overrunning nested length fails fast, and inbound replies are
  capped at 16 MiB (spec lines 863-865, signed 2026-09-28).

#### Change register and parity references

Each row describes the behaviour covered by its decision. The cell column names probes in the published 1.5.5 ledger. A link on a longer list opens its historical selection rule. A dash means that this register has no recorded 1.5.5 probe mapped to that change. The paired release artifact records which probes actually ran.

| ID | Behaviour in 1.5.5 | Behaviour in 1.6.0 | Owner decision | Historical parity cells |
| --- | --- | --- | --- | --- |
| F-003-HELP | Help omitted the config and catalog path flags. | Help lists -c/--config and --providers, with their precedence. | [F-003 owner signoff](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L431) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L667) | `cli\|--help`, `cli\|-h` |
| F-003-VERSION | --version printed one version line. | A second line identifies the build profile and target. | [F-003 owner signoff](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L431) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L667) | `cli\|--version`, `cli\|-V` |
| QM1 | --migrate-config printed converted YAML and --migrate-overlay converted a legacy overlay. | The first writable boot performs migration. The retired commands are usage errors. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6841) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L157) | `cli\|--migrate-config\|missing-path`, `cli\|--migrate-config\|unreadable`, `config.migrate\|v0.10.0\|migrate` ([38 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6841)) |
| Q-STORE | Omitting store selected the memory store. | A standard upgrade writes the explicit memory Store that the published gateway used. | [QM2 owner decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/crates/busbar-migrate/src/absent_store.rs#L18) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L309) | `config.migrate\|v0.10.0\|migrate`, `config.migrate\|v0.11.0\|migrate`, `config.migrate\|v0.11.1\|migrate` ([79 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2981)) |
| MIG-SIGNING-KEY | Legacy configuration could reach conversion with keys enabled and no signing-key reference. | Migration explains how to generate and configure the required key. Boot and validation require it. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5686) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L396) | `config.migrate\|v0.10.0\|migrate`, `config.migrate\|v0.11.0\|migrate`, `config.migrate\|v0.11.1\|migrate` ([52 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5686)) |
| ABI-o1 | A published JSON-contract plugin loaded through the 1.5.5 interface. | Boot refuses the old image and names the SDK rebuild. Install a compatible plugin before upgrading. | [Owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/db64700e41f1192d72c55c6596e3a09af44ef268/docs/design/BUSBAR-1.6.0.md#L1432) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L400) | `plugins.abi\|json-contract\|store-sqlite@1.5-line` |
| AUTH-NO-GRANT | A verified principal with no bound grant could run ungoverned and book spend to anonymous. | Admission returns HTTP 403 with insufficient_scope. Bind the principal's roles to retain access. | [Owner rule 42](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/8aae2b0f58d4808499f3c601a6a6e562f358cdd4) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/crates/busbar-kernel/src/auth/tests/native_upgrade_tests.rs#L464) | — |
| AUTH-KEY-EXPIRY | Only signed-token exp determined expiry at admission. | An expired stored expires_at also returns 401 and writes the credential-refusal audit entry. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L419) | — |
| AUTH-REFRESH | A navigation from another origin could rotate a hosted user's key. | The hosted refresh handler requires same-origin navigation. For native plugins without hosted refresh, rotate through the admin API. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L381) | — |
| KEY-RETIRED | Trust settings could admit a plugin signed with a now-retired release key. | A signature by a retired key is refused as retired_key, including under allow_untrusted or another publisher. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L416) | — |
| Q79-FORK | The published gateway had no A2A task-event stream. Its Store could overwrite a value at the same key. | The Store refuses the fork. | [Owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/db64700e41f1192d72c55c6596e3a09af44ef268/docs/design/BUSBAR-1.6.0.md#L1247) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L413) | — |
| PRIVATE-DEST | A privately resolving provider or identity-provider address could be dialled by default. | A private destination requires an explicit allowance on its registration. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L406) | — |
| HOOK-Q1 | A failing transform could pass its request upstream under on_error: reject. | The request receives 503. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2330) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L410) | — |
| HOOK-Q2 | A hook granted prompt access saw text without the tool arguments or results. | The prompt projection includes tool-call arguments and results. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2357) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L410) | — |
| CANCEL-COMPLETE | A cancel overtaking a completed answer could leave zero billed usage. | Bill accepted usage for the serving member when the provider has finished, including streamed answers. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L357) | — |
| FINAL-COUNT | A refused final count on a whole response could leave zero billed usage. | Bill the last accepted report, audit the refused count and record unread usage where required. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L362) | — |
| SESSION-FAIL | The published gateway did not expose the streams plane’s long-lived metered sessions. | Settle accepted usage once even if the session fails or is dropped. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L367) | — |
| S-1-SYNTH | A whole upstream answer went to a streaming caller as one JSON body. | Synthesize the caller's stream dialect, audit the conversion and bill from the upstream body. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5108) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L372) | `llm\|anthropic\|responses\|request\|ok_stream`, `llm\|bedrock\|responses\|request\|ok_stream`, `llm\|cohere\|responses\|request\|ok_stream` ([42 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5108)) |
| STREAMERR-ANTHROPIC | A cut stream put the message text in error.type. | Send api_error and put the text in error.message. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5190) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L376) | `llm\|anthropic\|anthropic\|request\|stream_upstream_cut` |
| STREAMERR-BEDROCK | A cut stream named the exception InternalServerException. | Send the ConverseStream union member internalServerException. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5223) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L378) | `llm\|bedrock\|bedrock\|request\|stream_upstream_cut` |
| DIAG-CODE | Operator refusals lacked the permanent catalog code and documentation link. | Config, boot, migration and CLI errors identify the code and its page. Admin errors add a top-level code. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L20) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L423) | `auth.lifecycle\|key-expiry`, `auth.lifecycle\|key-revoke`, `auth.lifecycle\|key-rotate` ([495 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L20)) |
| RESERVED-NAME | A reserved-name refusal explained the specific word's role inline. | One refusal names the word and links the list of reserved names. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6741) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L426) | `boot.refusal\|BOOT-P07\|validate` |
| M18-LDAP-REPLY | Malformed replies or hostless URLs could cause a panic. | The LDAP plugin fails closed. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4892) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L429) | — |
| M18-LDAP-LENGTH | An overlong nested LDAP length could consume further processing. | The parser refuses it immediately. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4931) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L429) | — |
| M18-LDAP-CAP | LDAP responses had no 16 MiB inbound cap. | The plugin caps inbound replies at 16 MiB. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4970) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L429) | — |
| M18-STORE-OPID | Reusing a Store operation ID with different value fields could be treated as the original write. | The Store reports STORE_OPID_CONFLICT and applies nothing. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5009) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1139) | — |
| METADATA-PRINT | The CLI denylist omitted two IPv6 entries enforced by the guard. | It also prints fd00:ec2::23 and fe80::/10 after the original eleven lines. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5256) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L461) | `boot.warning\|BOOT-W40\|boot`, `boot.warning\|BOOT-W41\|boot`, `cli\|--print-metadata-blocklist` |
| METADATA-HOST | Metadata host lists compared raw spellings. | List entries and destinations use the canonical ASCII host. An unusable host-list entry refuses startup. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1365) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L453) | — |
| OIDC-REDIRECT | Discovery and JWKS followed HTTPS redirects without checking each hop's address. | A discovery or JWKS redirect is not followed: a 3xx answer is an identity-provider failure, so no private, loopback or metadata destination is ever dialled through one. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4246) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L464) | — |
| SIGV4-REQUEST | Outbound signing assumed POST, application/json and no query. | Sign the actual method, canonical query and content type. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4196) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L598) | — |
| GEN-LIMITS | A configuration under validation could change the limits seen by running traffic. | Live traffic keeps its limits until the new generation goes live. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3940) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L601) | — |
| R-22 | Translated Anthropic stream errors omitted request_id. | The final error includes request_id. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3915) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L603) | `llm\|anthropic\|anthropic\|request\|stream_upstream_cut` |
| OTLP-EXPORT | The OTLP exporter failed before delivering request spans. | Each closed request-path span is sent to the configured collector as OTLP/HTTP protobuf. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L611) | — |
| F-019 | A failed service-account key file read could print credential material. | The refusal names where the credential is configured and why it was refused, never the credential itself. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L388) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L621) | `boot.refusal\|BOOT-036\|validate` |
| F-015 | Refusing an inline secret could echo the value. | The refusal identifies the reference forms and omits the value. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L357) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L656) | `boot.refusal\|BOOT-P32\|validate` |
| A2A-CARD | The published gateway had no A2A GetExtendedAgentCard operation. | The agents plane pool records one request and zero tokens. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L630) | — |
| A2A-LIST | The published gateway had no A2A ListTasks operation. | The addressed agent records one request and zero tokens. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L630) | — |
| F-011c | The overlay-delete OpenAPI description listed the older resettable sections and responses. | The description includes the expanded list and the 409 cross-section-reference refusal. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L828) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L645) | `crosscut.traps\|openapi-info-version`, `neutrality\|routes\|admin-openapi-paths` |
| S-1 | A Bedrock text block began with an empty contentBlockStart. | Text starts with its first contentBlockDelta. Tool-use blocks retain their start. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L470) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L672) | `llm\|bedrock\|anthropic\|request\|ok_stream`, `llm\|bedrock\|bedrock\|request\|ok_stream`, `llm\|bedrock\|cohere\|request\|ok_stream` ([11 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L470)) |
| S-2 | Responses streaming omitted content_part.added, output_text.done and content_part.done. | Emit the three lifecycle events with contiguous sequence numbers. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L501) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L675) | `llm\|responses\|anthropic\|request\|ok_stream`, `llm\|responses\|bedrock\|request\|ok_stream`, `llm\|responses\|cohere\|request\|ok_stream` ([6 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L501)) |
| S-5 | The chat logprobs object omitted refusal. | Include refusal beside content, null when appropriate. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L748) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L678) | `llm\|openai\|anthropic\|request\|ok`, `llm\|openai\|bedrock\|request\|ok`, `llm\|openai\|cohere\|request\|ok` ([12 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L748)) |
| A17 | Quota and context overflow used OpenAI error types on an Anthropic response. | Send billing_error and invalid_request_error respectively, with the existing status and message. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1165) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L693) | `llm\|anthropic\|anthropic\|request\|over_budget_total` |
| RESP-TOOL-ARGS | The opening Responses function_call item omitted arguments. | Emit an empty arguments string that subsequent delta events fill. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L699) | — |
| RESP-CITATION | Reading a flat Responses URL annotation lost the citation. | Read both the flat Responses and nested Chat representations. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L704) | — |
| S-10 | An earlier cachePoint could cause a Bedrock document to be sent twice. | The attachment is sent once at its wire position. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1197) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L710) | `llm\|anthropic\|bedrock\|request\|ok`, `llm\|anthropic\|bedrock\|request\|ok_stream`, `llm\|bedrock\|bedrock\|request\|ok` ([12 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1197)) |
| S-13 | A streamed chat usage trailer could disappear when no stop reason was present. | Emit the usage trailer even when the stream has no stop reason. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1293) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L715) | `llm\|openai\|anthropic\|request\|ok_stream`, `llm\|openai\|bedrock\|request\|ok_stream`, `llm\|openai\|cohere\|request\|ok_stream` ([5 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1293)) |
| S-12 | An unopened redacted_thinking block could produce an orphan stop. | Send the stop only for a block that opened. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1261) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L723) | `llm\|anthropic\|anthropic\|request\|ok_stream`, `llm\|anthropic\|bedrock\|request\|ok_stream`, `llm\|anthropic\|cohere\|request\|ok_stream` ([5 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1261)) |
| S-11 | A refused Responses function-call open could announce an item. | Emit no output_item.added for that item. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1229) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L731) | `llm\|anthropic\|responses\|request\|ok_stream`, `llm\|bedrock\|responses\|request\|ok_stream`, `llm\|cohere\|responses\|request\|ok_stream` ([6 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1229)) |
| S-15 | A duplicate stream start could change the response ID. | Keep the ID established by the first opening event. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1333) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L738) | `llm\|anthropic\|anthropic\|request\|ok_stream`, `llm\|anthropic\|bedrock\|request\|ok_stream`, `llm\|anthropic\|cohere\|request\|ok_stream` ([32 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1333)) |
| S-4 | Translated Anthropic responses omitted required schema members. | Include stop_details and the required usage members described in the release notes. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L706) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L756) | `llm\|anthropic\|bedrock\|request\|ok`, `llm\|anthropic\|bedrock\|request\|ok_stream`, `llm\|anthropic\|cohere\|request\|ok` ([10 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L706)) |
| S-6 | Translated Responses objects omitted required members. | Include the required nullable and default-valued object members. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L795) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L762) | `llm\|responses\|anthropic\|request\|ok`, `llm\|responses\|bedrock\|request\|ok`, `llm\|responses\|cohere\|request\|ok` ([5 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L795)) |
| E7-1 | A Responses-shaped upstream could leave a streaming non-Responses caller with one buffered answer. | Serve a stream to the caller in its requested dialect. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1090) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L767) | `llm\|cohere\|responses\|request\|ok_stream`, `llm\|gemini\|responses\|request\|ok_stream`, `llm\|openai\|responses\|request\|ok_stream` |
| S-8 | Streamed usage omitted attribution buckets available on a buffered response. | Carry the same attribution buckets into streamed usage. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1134) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L772) | `llm\|anthropic\|responses\|request\|ok_stream`, `llm\|bedrock\|responses\|request\|ok_stream`, `llm\|cohere\|responses\|request\|ok_stream` ([6 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1134)) |
| PR2-D1 | A degraded hop could omit breaker and upstream-failure bookkeeping on a refused response. | Record the outcome by status class and honor the upstream Retry-After floor. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L533) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L779) | `route.failover\|fb\|member-down`, `route.failover\|fo\|primary-429` |
| PR2-D3 | A degraded hop omitted the lane's client_fault signal for a caller fault. | Increment the client_fault counter without penalizing the breaker. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L572) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L781) | `route.failover\|fb\|member-401` |
| PR2-D9 | A degraded transport failure omitted the normal failure and failover series. | Emit the same series as the primary hop. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L663) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L782) | `route.failover\|fb\|all-down`, `route.failover\|fb\|member-down`, `route.failover\|lb\|member-down` |
| PR2-TIMEOUT | Degraded attempts used the lane timeout alone. | Honor the pool member's attempt_timeout_ms override. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L783) | — |
| M-1 | A refund crossing a limit-window rollover could miss the original charge. | Refund the flat fee against the cell that took it. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1675) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L789) | `billing\|key-usage\|refund-across-window` |
| M-2R | An inline OpenAI stream error or a Cohere ERROR finish could become a clean completion. | Surface the failure, fault the breaker and settle only the accepted usage. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4163) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L803) | `llm\|cohere\|cohere\|request\|stream_upstream_error@fixture`, `llm\|openai\|openai\|request\|stream_upstream_error@fixture` |
| AUTH-ROW | Admin token authentication depended on the provider's name. | Choose the verifier by module so differently named admin-token providers can authenticate. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2050) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L814) | — |
| D316-3 | The model retrieval endpoint returned 405 for every name. | Return the visible OpenAI model object, otherwise 404 model_not_found. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6800) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L815) | `ops.scrape\|v1modelsid\|retrieve` |
| METRICS-ORDER | Hash iteration could change scrape order between starts. | Sort families by kind then name and series by labels, preserving histogram and summary ordering. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L816) | — |
| REALTIME-METADATA | The published gateway had no realtime plane or realtime protected-resource metadata endpoint. | The streaming plane serves its audience and supported header method there. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L822) | — |
| Q133 | A wedged hook stayed unavailable until restart. | Quarantine it and admit one timed trial call after a doubling backoff. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3060) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L827) | — |
| PR2-AUTH | A degraded auth or billing hard-down relayed the upstream body and could leave a dead lane available. | Record the breaker outcome. For Busbar's own lane credential, return the ingress-native auth failure. | [Breaking register](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L831) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L854) | — |
| PR2-D4 | A fallback OpenAI Chat stream could leave the key with zero billed tokens. | Request usage on the degraded hop and bill the returned tokens. Hide the injected trailer from callers that did not request it. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L603) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L863) | `route.failover\|fb\|member-down-stream-openai` |
| 576 | Gemini server-side tool prompt tokens went unrecorded. | Record tool_use_prompt_tokens separately. A card that leaves the unit unpriced adds no charge for it. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2192) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L871) | `usage.gemini\|tool-use\|total-billed`, `usage.gemini\|tool-use\|total-not-a-sum`, `llm\|gemini\|gemini\|request\|ok_tool_use_tokens@fixture` |
| K-1 | Rotating an overlong key ID returned 404. | Return the sibling endpoints' 400 invalid_request for an ID over 64 bytes. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1418) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L901) | `admin.ops\|PostKeysIdRotate\|overlong-id` |
| D-3 | A rate-card edit could reprice every historical posting on read. | Price by effective date. An explicit dated correction reprices only its stated interval. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1460) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L907) | `admin.ops\|PostConfigApply\|if-match-stale`, `admin.ops\|PostConfigApply\|ok`, `billing\|rate-card\|epoch-mid-window` ([6 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1460)) |
| R21 | A native OpenAI transcription could go unmetered. | Meter the reported duration or token classes as for translated transcriptions. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2503) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L928) | — |
| STREAM-CANCEL | A client cancellation after the first streamed byte could refund the request and its accepted usage. | Keep the request charge and bill the usage accepted before cancellation. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2533) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L313) | — |
| STREAM-CUT | An upstream failure after the first byte could zero the charge for streamed usage. | Keep the charge for accepted usage before failure. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2558) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L313) | `llm\|anthropic\|anthropic\|request\|stream_upstream_error@fixture`, `llm\|anthropic\|anthropic\|request\|stream_upstream_cut` |
| STREAM-TRANSLATE | A translation abort after the first byte billed zero tokens. | Bill the usage reported before the abort. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2661) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L963) | — |
| SELF-MINT-HOLDS | A later sign-in could re-enable a disabled self-serve key. | Exchange honors administrator holds. A revoked key cannot be re-enabled by PATCH. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6774) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L435) | — |
| N34 | First-party repository, manifest and asset names did not consistently identify plugin kind. | The naming scheme is busbar-<kind>-<name>. Update references and release asset names for renamed plugins. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3181) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1114) | `boot.refusal\|BOOT-135\|boot`, `boot.refusal\|BOOT-136\|boot`, `boot.refusal\|BOOT-137a\|boot` ([32 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3181)) |
| HEADROOM | Headroom was a first-party hook. | The release no longer includes it as a first-party plugin. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1131) | — |
| STORE-PG-AUTH | A Postgres store accepted cleartext or MD5 authentication by default. | The default permits SCRAM-SHA-256 or a server requiring no password. Weaker methods require an explicit URL selection. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1145) | — |
| STORE-MYSQL-AUTH | A MySQL TCP full-auth exchange could use the RSA key supplied by the server. | The Store requires the operator's pinned RSA key for that exchange. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1152) | — |
| Q54 | Overlay reset did not recognize identity-providers and export. | DELETE /api/v1/admin/overlay/{section} accepts those sections. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1304) | `admin.ops\|DeleteOverlaySection\|not-found` |
| Q66 | A provider's unknown-key refusal did not list its dialect-specific options. | The refusal names the key and the options for the provider's dialect. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L262) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1313) | `neutrality\|NEUT-U-providers\|validate` |
| Q93 | The usage response did not identify the pricing snapshot. | rate_card_version identifies the newest history entry used, or null if none priced a row. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1517) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1368) | `admin.ops\|GetUsage\|no-usage-after-mutation`, `admin.ops\|GetUsage\|ok`, `billing\|admin-usage\|after-2` ([16 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1517)) |
| Q40 | The lane-state gauge could report 1 for a tripped pool member. | Read the pool's own breaker cell and report 2 for tripped. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1726) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L971) | `crosscut.traps\|exhausted-retry-after-floor`, `documented\|changelog\|retry-after-floor`, `llm\|anthropic\|anthropic\|request\|upstream_down` ([42 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1726)) |
| Q41 | An audit read omitted the signing scheme of the record. | Every audit entry carries its scheme. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1807) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L975) | `admin.ops\|GetAudit\|ok`, `teller\|audit-record` |
| F-016 | A provider whose credential did not resolve could start with an empty key. | Boot, reload and apply refuse the unresolved reference. A keyless provider must declare api_key: none. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1557) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1012) | `boot.refusal\|BOOT-152b\|boot`, `boot.refusal\|BOOT-P31\|validate`, `boot.warning\|BOOT-W16\|boot` ([4 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L1557)) |
| DF-SITES | A translation could substitute a different value when the target dialect could not represent the input. | Drop the unrepresentable value with the documented diagnostic rather than substituting another value. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2895) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1041) | — |
| Q134 | An auth verifier at its in-flight limit returned 401. | A data-plane request is answered 503; Retry-After states the open provider's remaining wait (at least 1 s) while an auth provider is open, and none otherwise. The admin API is unchanged from 1.5.5: an overloaded verifier answers like a rejected credential (401), and only a failed or faulted verifier answers 503 with Retry-After: 1. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3088) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1047) | — |
| AUTH-NO-VERDICT | A failed verifier with no verdict could answer 401. | Answer 503 with Retry-After: 1. An invalid credential still receives 401. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1051) | — |
| EGRESS-WIDEN | The published gateway had no A2A peer-fetch or streaming-plane dial surface. | Apply the destination guard to each, with private reach scoped to the declared registration. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3150) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1059) | — |
| METADATA-OPT-IN | Configuration could grant an exception for metadata access. | Boot refuses the retired metadata allowance keys. Outbound connections cannot use a metadata exception. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1065) | — |
| LEDGER-AMEND | The rate-history amendment path returned 404. | A full admin grant may post a correction. A malformed request returns 400. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3970) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1073) | `ledger\|amend\|adjusting-entries`, `ledger\|amend\|refused-unsigned` |
| LEDGER-100 | Selected provider-reported units had no distinct ledger class. | Record provider classifications, web fetches, unexplained token counts, images, audio duration and Bedrock guardrail counts under their own classes. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1227) | — |
| COHERE-BILLED | Cohere usage was counted from the raw tokens bucket. | When reported, ledger Cohere's billed_units input and output counts. | [LEDGER-100](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1227) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1239) | — |
| NEUT-U-models | A model could not override its provider's protocol. | A model speaks its provider entry's protocol. A model that states a different protocol is refused; add a second provider entry with that protocol. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L3116) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1327) | `neutrality\|NEUT-U-models\|validate` |
| LLM-DOC-LABEL | A translated source filename could be invalid as a Bedrock document name. | Use a neutral attachment label for a name that cannot be represented. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6145) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L235) | — |
| LLM-CIT-ANTH | Translation could synthesize source indices for citations unsupported by Anthropic. | Omit the citation and record the named warning and audit event. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6170) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L236) | — |
| LLM-CIT-BED | Translation could interpret Cohere answer offsets as source-document coordinates. | Use the web source location for Bedrock citations. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6220) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L237) | — |
| LLM-TOOL-INPUT | Malformed OpenAI tool arguments could reach Anthropic delivery. | Return a native error; a streamed answer bills the work already delivered, and a buffered refusal is not billed. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6245) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L238) | — |
| Q33c | A streamed chat request with non-object stream_options was forwarded upstream. | Refuse it with 400 naming the field. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2476) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L297) | — |
| PG-TEXT | A Postgres open failure could be reported only as db error. | Report the database SQLSTATE and message on a server error. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4361) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1514) | `store.boot\|postgres\|key-value`, `store.boot\|postgres\|localhost`, `store.boot\|postgres\|loopback` ([7 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4361)) |
| DRIFT | A webrequest hook with matching settings could report drift. | Matching settings leave the drift indicator clear. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4398) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1522) | `admin.ops\|GetHooksNameStatus\|ok@hooks-webrequest` |
| GEMINI-AUDIO | A JSON Gemini response with no inline audio could be returned as HTTP 200 audio/mpeg. | Refuse the missing audio and expose the error. A Gemini speech answer must be a JSON `inlineData` envelope, so raw bytes from a Gemini far end are refused too; OpenAI-style raw audio is unchanged. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L747) | — |
| AUTH-401-RETRY | A final refusal for a missing or rejected upstream credential could include Retry-After. | The 401 omits Retry-After for this terminal credential failure. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L597) | — |
| YAML-NEL | YAML could treat U+0085 as a line break. | The YAML 1.2 reader treats it as content. | [Migration ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L1041) | — |
| YAML-ALIAS | Ignored YAML fields could escape the alias-expansion bound. | Excessive alias expansion is refused even in an otherwise ignored field. | [Migration ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L1041) | — |
| G13 | The AWS credential mint could store a secret access key in cleartext. | Seal the secret. A mint with no auth.signing_key returns 409 and writes nothing. | [Mint refusal ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L5048) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1080) | `auth.lifecycle\|aws-credential-chain-without-keys` |
| STATS-LIMIT | Lane records exposed limit as an alias for max_concurrent. | Read max_concurrent. The limit alias is removed. | [Recorded decision](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L165) | — |
| DF-WIRE | Same-dialect forwarding could reserialize the caller's request. | Preserve the caller's body bytes apart from fields the gateway governs. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2727) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1510) | `route.529\|failover\|primary`, `route.cheapest\|card-swap`, `webrequest\|gate\|abstain` ([9 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2727)) |
| 581-HEADERS | The upstream did not receive the caller's ordinary same-dialect headers. | Forward those headers, including the caller's User-Agent, apart from governed fields. Accept is the gateway's own (`application/json`, or `text/event-stream` for a streamed request). | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2095) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1510) | `concurrency\|inbound-shed\|n8`, `concurrency\|lane-atcapacity\|n4`, `concurrency\|ok\|n8` ([82 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2095)) |
| S-16b | The caller could lose ordinary upstream response headers on a same-dialect response. | Pass through the response headers subject to the gateway's hop-by-hop and credential filters. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2686) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1510) | `ops.raw\|header-order`, `route.cheapest\|card-swap`, `webrequest\|gate\|abstain` ([9 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2686)) |
| 581-alt-sse | A same-dialect Gemini stream lost the caller's alt=sse query. | Forward alt=sse to the upstream on the same-dialect route. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4296) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1510) | `llm\|gemini\|gemini\|request\|ok_stream`, `llm\|gemini\|gemini\|request\|ok_stream_whole_answer`, `llm\|gemini\|gemini\|request\|stream_upstream_error@fixture` ([4 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4296)) |
| R6-15-ASK-PENDING | 1.5.5 had no plane ABI. | A revision-4 plane can emit F_ASK_PENDING to screen and release the pending output immediately. | [Migration guide](docs/migration-1.6.md) | — |
| ORPH-Q3A | A Bedrock response from an Anthropic backend omitted the per-TTL cache-write breakdown. | When Anthropic supplies the split, Bedrock usage.cacheDetails reports it. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2426) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar-plane-llm/-/blob/e4c97cbc5c9fb350effec468fe7f9210078af37a/plane-models/src/codec/bedrock/mod.rs#L1753) | — |
| ORPH-Q3B | Buffered OpenAI Chat citations used flat annotation members. | Representable Cohere or Gemini citations use nested url_citation annotations in buffered Chat output. | [Standing ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2451) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar-plane-llm/-/blob/e4c97cbc5c9fb350effec468fe7f9210078af37a/plane-models/src/codec/ir/url_citation_wire.rs#L38) | — |
| UD-09-STORE | Omitting the Store selected the built-in memory Store. | In current-format configuration, omitting the Store runs the node without one. Validation names each configured feature that requires durable records. | [UD-09, rules D12 and G](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/crates/busbar-kernel/src/config_validate/tests/literal_store.rs#L4) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L307) | — |
| LEASE-RENEWAL | The 1.5.5 secret module resolved a reference at boot or first use. It had no upstream member lease-renewal schedule. | A plane member refreshes its upstream credential from half its lease, or from five minutes before the lease ends when that is later. | [Owner signoff, 12 Nov](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L160) · [Published 1.5.5 contract](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a71b21e9fa0e8a35bd0c86f53f8a79eac2974d05/crates/api/src/secret.rs#L89) | — |
| LEASE-SOURCE-OUTAGE | The 1.5.5 resolver returned a value or an error when called. It had no member lease to retain across failed renewals. | A transient source failure retains the held upstream credential until the lease expires. BUSBAR-8026 reports the failed renewal. An unrenewed expiry withdraws the credential and reports BUSBAR-8027. | [Owner signoff, 12 Nov](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L160) · [Published 1.5.5 contract](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a71b21e9fa0e8a35bd0c86f53f8a79eac2974d05/crates/api/src/secret.rs#L89) | — |
| LEASE-SOURCE-REVOCATION | The 1.5.5 secret module had no leased member credential or confirmed-revocation procedure. | Two not-found or permission-denied responses one second apart withdraw the held upstream credential and report BUSBAR-8027. | [Owner signoff, 12 Nov](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L160) · [Published 1.5.5 contract](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a71b21e9fa0e8a35bd0c86f53f8a79eac2974d05/crates/api/src/secret.rs#L89) | — |
| Q56-GET-AUDIT-HEAD | The served admin specification omitted GET /audit/head. | The default distribution specification includes GET /audit/head with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-GET-AUDIT-KEYS | The served admin specification omitted GET /audit/keys. | The default distribution specification includes GET /audit/keys with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-GET-AUDIT-RANGE | The served admin specification omitted GET /audit/range. | The default distribution specification includes GET /audit/range with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| RULE41-GET-AUDIT-STREAM | The served admin specification omitted GET /audit/stream. | The default distribution specification includes GET /audit/stream. | [Owner rule 41](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/b130ddf4631eb82d21b14543cea886ee75e5a8cb) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-POST-CHAIN-BREAK | The served admin specification omitted POST /chain-break. | The default distribution specification includes POST /chain-break with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-POST-COMMIT-UPGRADE | The served admin specification omitted POST /commit-upgrade. | The default distribution specification includes POST /commit-upgrade with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| DISCOVERY-GET-KINDS | The served admin specification omitted GET /kinds. | The default distribution specification includes GET /kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/aea0243a8e79bb27fe4a54928f83a8220471af07) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| DISCOVERY-GET-KINDS-KIND-INSTANCES | The served admin specification omitted GET /kinds/{kind}/instances. | The default distribution specification includes GET /kinds/{kind}/instances. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/aea0243a8e79bb27fe4a54928f83a8220471af07) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| DISCOVERY-GET-KINDS-KIND-INSTANCES-ID | The served admin specification omitted GET /kinds/{kind}/instances/{id}. | The default distribution specification includes GET /kinds/{kind}/instances/{id}. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/aea0243a8e79bb27fe4a54928f83a8220471af07) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| DISCOVERY-GET-KINDS-KIND-INSTANCES-ID-VIEWS-VIEW | The served admin specification omitted GET /kinds/{kind}/instances/{id}/views/{view}. | The default distribution specification includes GET /kinds/{kind}/instances/{id}/views/{view}. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/aea0243a8e79bb27fe4a54928f83a8220471af07) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-GET-LEDGER-CHECKPOINTS | The served admin specification omitted GET /ledger/checkpoints. | The default distribution specification includes GET /ledger/checkpoints with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-GET-LEDGER-MIGRATION | The served admin specification omitted GET /ledger/migration. | The default distribution specification includes GET /ledger/migration with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-GET-LEDGER-RECONCILIATION | The served admin specification omitted GET /ledger/reconciliation. | The default distribution specification includes GET /ledger/reconciliation with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-GET-LEDGER-TOTALS | The served admin specification omitted GET /ledger/totals. | The default distribution specification includes GET /ledger/totals with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-POST-PLANE-RECORD-WRITE | The served admin specification omitted POST /plane-record-write. | The default distribution specification includes POST /plane-record-write with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| RULE41-GET-RECORDS-STREAM | The served admin specification omitted GET /records/stream. | The default distribution specification includes GET /records/stream. | [Owner rule 41](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/b130ddf4631eb82d21b14543cea886ee75e5a8cb) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| Q56-GET-VERIFY | The served admin specification omitted GET /verify. | The default distribution specification includes GET /verify with x-busbar-since 1.6.0. | [Q61 owner ruling](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L92) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L1300) | `admin.ops\|GetOpenapiJson\|ok` |
| CON6-GET-EXPORT | The admin API exposed GET /export. | The flat operation is removed. Discover export-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L581) | `admin.ops\|GetOpenapiJson\|ok` · [2 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L70) |
| CON6-DELETE-EXPORT-NAME | The admin API exposed DELETE /export/{name}. | The flat operation is removed. Discover export-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L581) | `admin.ops\|GetOpenapiJson\|ok` · [5 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L57) |
| CON6-GET-EXPORT-NAME | The admin API exposed GET /export/{name}. | The flat operation is removed. Discover export-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L581) | `admin.ops\|GetOpenapiJson\|ok` · [3 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L67) |
| CON6-PUT-EXPORT-NAME | The admin API exposed PUT /export/{name}. | The flat operation is removed. Discover export-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L581) | `admin.ops\|GetOpenapiJson\|ok` · [6 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L98) |
| CON6-PATCH-EXPORT-NAME-SETTINGS | The admin API exposed PATCH /export/{name}/settings. | The flat operation is removed. Discover export-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L581) | `admin.ops\|GetOpenapiJson\|ok` · [6 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L86) |
| CON6-GET-IDENTITY-PROVIDERS | The admin API exposed GET /identity-providers. | The flat operation is removed. Discover auth-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L582) | `admin.ops\|GetOpenapiJson\|ok` · [2 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L75) |
| CON6-DELETE-IDENTITY-PROVIDERS-NAME | The admin API exposed DELETE /identity-providers/{name}. | The flat operation is removed. Discover auth-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L582) | `admin.ops\|GetOpenapiJson\|ok` · [5 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L62) |
| CON6-GET-IDENTITY-PROVIDERS-NAME | The admin API exposed GET /identity-providers/{name}. | The flat operation is removed. Discover auth-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L582) | `admin.ops\|GetOpenapiJson\|ok` · [3 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L72) |
| CON6-PUT-IDENTITY-PROVIDERS-NAME | The admin API exposed PUT /identity-providers/{name}. | The flat operation is removed. Discover auth-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L582) | `admin.ops\|GetOpenapiJson\|ok` · [6 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L104) |
| CON6-PATCH-IDENTITY-PROVIDERS-NAME-SETTINGS | The admin API exposed PATCH /identity-providers/{name}/settings. | The flat operation is removed. Discover auth-kind instances under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L582) | `admin.ops\|GetOpenapiJson\|ok` · [6 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L92) |
| CON6-GET-MODELS | The admin API exposed GET /models. | The flat operation is removed. Discover the core/routing instance under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L579) | `admin.ops\|GetOpenapiJson\|ok` · [2 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L77) |
| CON6-GET-POOLS | The admin API exposed GET /pools. | The flat operation is removed. Discover the core/routing instance under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L580) | `admin.ops\|GetOpenapiJson\|ok` · [2 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L82) |
| CON6-GET-POOLS-NAME | The admin API exposed GET /pools/{name}. | The flat operation is removed. Discover the core/routing instance under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L580) | `admin.ops\|GetOpenapiJson\|ok` · [3 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L79) |
| CON6-GET-PROVIDERS | The admin API exposed GET /providers. | The flat operation is removed. Discover the core/routing instance under /api/v1/admin/kinds. | [CON-6 / MR5](https://git.getbusbar.dev/GetBusbar/busbar/-/commit/3cd0976560466519664f1fc18b3c14f5e0d4a864) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/docs/migration-1.6.md#L579) | `admin.ops\|GetOpenapiJson\|ok` · [2 retired by SIGN-ADM05](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/testing/shadow-oracle/golden/1.5.5/retired.tsv#L84) |
| Q41-ROTATE-400 | The published key-rotation schema omitted the HTTP 400 response. | The schema documents HTTP 400 for an overlong key ID. | [Owner decision on Q41](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/4cdb9d55ec1915acb192a227c509c88f12197e31/docs/design/1.6.0-QUESTIONS.md#L78) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok`, `admin.ops\|PostKeysIdRotate\|overlong-id` |
| USAGE-AS-OF | The published usage handler selected a window and ignored the as_of query parameter. | The operator can select the inclusive rate-card history boundary with as_of when reading usage. | [Owner-accepted ledger reads](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/CHANGELOG.md#L797) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/crates/busbar-core-admin/src/v1/json/handlers.rs#L871) | `admin.ops\|GetOpenapiJson\|ok`, `admin.ops\|GetUsage\|ok` |
| F011-FIELD-FIRES-AT | The published HookView omitted fires_at. | The published HookView includes fires_at. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L65) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| F011-FIELD-GROUPS | The published HookView omitted groups. | The published HookView includes groups. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L65) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| F011-FIELD-PHASE | The published HookView omitted phase. | The published HookView includes phase. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L65) · [Candidate source](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/a15feaca2fe5025c5c005e04bc5c317a20df69bf/dist/default/openapi.json) | `admin.ops\|GetOpenapiJson\|ok` |
| MIG-ENCRYPTED-ROLLBACK | The earlier 1.5.5 upgrade guide specified a byte-for-byte configuration backup beside the active file. Operators copied it back before restarting 1.5.5. | The upgrade writes an authenticated, versioned encrypted rollback envelope. Stop the deployment and use `busbar --restore /etc/busbar/config.yaml` with the original recovery key to restore the exact pre-upgrade configuration before starting 1.5.5. | Owner, 3 December 2026, MAIN 22:24, Aikido 58995617, option B. [Earlier guide](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/e50d14238e2e445178f52a361acdc5eac7ad672f/docs/migration-1.6.md#L31) · [CWE-312](https://cwe.mitre.org/data/definitions/312.html) · [CWE-256](https://cwe.mitre.org/data/definitions/256.html) · [NIST SP 800-53 SC-28](https://doi.org/10.6028/NIST.SP.800-53r5). | No recorded 1.5.5 rollback-envelope or explicit-restore cell. RC1 conformance: rollback_envelope_authenticates_before_restoring_the_legacy_config. |
| DTLS-CLOSE-NOTIFY | On normal session end, 1.5.5 silently dropped the DTLS association. The far peer could wait about 30 seconds for consent to expire. | On normal session end, Core sends an authenticated `close_notify` alert on each established association with a verified peer. A peer that receives it can close immediately. Failed or unfinished associations send no closure alert. | Owner, 22:23 PST on 3 December 2026 (X-OWNERREG, MAIN 22:23). [Engine !3870](https://git.getbusbar.dev/GetBusbar/busbar/-/merge_requests/3870) · [RFC 5246 §7.2.1](https://datatracker.ietf.org/doc/html/rfc5246#section-7.2.1) · [RFC 6347 §4.2.7](https://datatracker.ietf.org/doc/html/rfc6347#section-4.2.7). | No recorded 1.5.5 DTLS teardown cell. [RC1 peer-close test](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/07b3ccb27957995fba3cb08959ad9e02bc515208/crates/busbar-core-connector/src/datagram/session_tests.rs#L772). |
| F-011r | A hook write read back the hook view with at and no fires_at, groups or phase. | The readback adds fires_at, groups and phase. The at field is unchanged. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L117) | [4 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L117) |
| Q42-Q46-UNITS | The rate-card unknown-field refusal listed the four token tiers. | The same 400 refusal also lists the units key, which prices each billable class a plane declares. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L215) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L215) |
| F-018 | Group-limit validation refusals listed the 1.5.5 keys. | The same refusals, with the same exit code, also list the new token-limit keys. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L311) | [3 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L311) |
| Q56-OPENAPI | The served admin document described the 1.5.5 operations. | It keeps every 1.5.5 operation and adds the 1.6.0 core admin operations, each marked x-busbar-since: 1.6.0. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L941) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L941) |
| PLANELOG | The LLM translation warnings were written to busbar.log. | The LLM plane is a plugin and writes its warnings to its own plugin log file under plugins.logs.dir. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2926) | [2 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L2926) |
| LOG-OWN | An export plugin wrote its log lines, refusals included, to busbar.log. | An export plugin writes its log lines to its own plugin log file. Delivery behaviour is unchanged. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4328) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4328) |
| ABI-VER | A plugin reported the 1.5.5 JSON-contract interface version. | interface_version reports the kind's memory-ABI contract version (hook 2, store 3). | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4428) | [3 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4428) |
| VER-MASK-STORE-SQLITE | busbar-store-sqlite reported its 1.5.5-era version 1.0.6. | busbar-store-sqlite ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4501) | [2 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4501) |
| VER-MASK-STORE-POSTGRES | busbar-store-postgres reported its 1.5.5-era version 1.0.6. | busbar-store-postgres ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4544) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4544) |
| VER-MASK-STORE-VALKEY | busbar-store-valkey reported its 1.5.5-era version 1.0.7. | busbar-store-valkey ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4587) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4587) |
| VER-MASK-STORE-MYSQL | busbar-store-mysql reported its 1.5.5-era version 1.0.6. | busbar-store-mysql ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4630) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4630) |
| VER-MASK-HASHICORP-VAULT | busbar-hashicorp-vault reported its 1.5.5-era version 1.0.5. | busbar-hashicorp-vault ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4673) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4673) |
| VER-MASK-AUTH-OIDC | busbar-auth-oidc reported its 1.5.5-era version 1.0.6. | busbar-auth-oidc ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4716) | [3 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4716) |
| VER-MASK-AUTH-GITHUB | busbar-auth-github reported its 1.5.5-era version 1.0.3. | busbar-auth-github ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4759) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4759) |
| VER-MASK-AUTH-LDAP | busbar-auth-ldap reported its 1.5.5-era version 1.0.3. | busbar-auth-ldap ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4802) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4802) |
| VER-MASK-WEBREQUEST | busbar-webrequest reported its 1.5.5-era version 1.0.6. | busbar-webrequest ships at 1.6.x, above every 1.5.5-era release. Only its version token differs. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4845) | [5 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L4845) |
| SIGNED-FIXTURE-28 | Requests to a Bedrock upstream carried no signature headers in the published fixture. | Typed signed requests add three signature headers and the egress.cred marker. Every other value is unchanged. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6640) | [28 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6640) |
| E1-BEDROCK-SYNTH | A same-Bedrock stream request answered with one whole body was relayed as that body. | The answer is synthesized as an EventStream in the caller's mode. The frame and length bookkeeping follow the synthesized body. | [Decision record](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6667) | [1 in scope](https://git.getbusbar.dev/GetBusbar/busbar/-/blob/ed21a2610862617553ad72329ed46bf1cfeef2dc/testing/shadow-oracle/accepted-differences.json#L6667) |

### Security

- **Admin key actions stick and revoked is permanent.** 1.6.0 Breaking. Token exchange honors
  administrative changes to self-serve keys, including disabling, revoking, rotating and
  regrouping. It also refuses an exchange through a different identity provider for a subject
  with an existing key. The exchange reports holds with 403 `BUSBAR-4043` and records them in
  the admin audit log. An admin `PATCH {enabled:true}` on a revoked key answers 409
  `BUSBAR-4044`. Deleting the key allows the next exchange to mint a new one. Review self-serve
  keys you disabled on 1.5.5, where a sign-in could have re-enabled them before the upgrade.
- **Store-only plugin downgrade state and immutable bootstrap archives.** 1.6.0 Breaking: a dropped
  Store, secret plugin, transport or plane grammar probe needed before Store recovery must match the complete archive's
  SHA-256 in the operator's base `plugins.fetch` entry before native loading. Linked bootstrap
  plugins need no hash. Previously unpinned bootstrap deployments must add those hashes. Later
  loads use the Store's per-host downgrade floor, and Busbar no longer reads or writes a local
  `plugin-highwater.json`. Bootstrap upgrades and rollbacks must update the base archive pin and
  intended signed artifact together; an incompatible admin upload or rollback is refused before
  publication. Native plugin checks during offline validation and native migrations require the
  same immutable operator archive authorization before execution. See
  [plugin security](docs/plugins.md#security-model).

- **A metadata host-list entry is read the way the destination it guards is read.**
  1.6.0 Changed: a Unicode-written `blocked_metadata_hosts` entry matches the ASCII host it maps to, a destination host holding a `%` outside an IPv6 zone id is refused as `DEST_NO_HOST`, and a metadata host-list entry that names no usable host refuses startup with an error naming the entry.
  On 1.5.5 the lists compared raw strings, so `１０.９９.９９.９９` matched nothing and
  `https://192.0.2.99/` was dialled; now it is blocked. A `://` URL's host is decoded first and an
  IPv6 zone id (`fe80::1%eth0`) is judged as its address, as before. The entries refused at startup are a `%`
  outside a zone id, a number-like last label that is no IPv4 address (`db.1`, `1.2.3.4.5`), and
  non-ASCII that UTS #46 cannot map. Every other ASCII host gets 1.5.5's verdicts and texts, and a CIDR
  entry is still refused with 1.5.5's text (owner-approved 2026-10-21).
- **`--print-metadata-blocklist` prints every metadata entry the guard enforces.**
  1.6.0: `--print-metadata-blocklist` now also lists `fd00:ec2::23` (EC2 task metadata) and `fe80::/10` (IPv6 link-local), which the guard already refused; the eleven 1.5.5 lines are unchanged and in the same order.
  Exit status and stderr are unchanged (owner-signed 2026-10-30).
- **The OIDC auth plugin no longer follows a redirect into a private network or a metadata service.**
  1.6.0 Changed: the OIDC auth plugin follows no redirect at all. Its discovery and JWKS requests go
  through the host's outbound fetch, which treats a 3xx answer as the answer and never requests the
  `Location` target, and the plugin treats any non-2xx answer as a provider outage, so the login fails
  closed and a redirect cannot steer it to a private, loopback, link-local or cloud metadata host.
  1.5.5 followed up to 10 https redirects with no address check, so such a redirect was followed. An
  identity provider that answers with a redirect is now an outage, where 1.5.5 followed it
  (redirect rule owner-approved 2026-10-21; the shipped behaviour is stricter than the by-host rule
  first approved).
- **Two admin key rotations could share one idempotency key, and the second was told the first's
  answer.** A rotate's replay key joined the key id and the `Idempotency-Key` header on a colon,
  and both halves are caller-supplied free text: rotating `a:b` under header `c` and rotating `a`
  under header `b:c` produced the same key, so the second call was served the first's cached
  response. The key it named was never rotated, and the caller was told it was. Each half is now
  length-prefixed, so no two `(id, header)` pairs can join to one key.

  **On upgrade:** rotate replay keys are framed differently, so a rotate that was issued before the
  upgrade and retried after it is treated as a first sighting and runs again. The window for this is
  the ten-minute replay TTL. Nothing already rotated is affected, and mint (`create_key`) replay keys
  are unchanged.

- **An in-flight idempotency sentinel was swept after ten minutes, admitting a second mint.** The
  cache sweep did not distinguish a completed call's cached response from the sentinel that says a
  mutation is still running, so a mutation held past the replay window — a store gone slow, a mint
  blocked on an unreachable signer — had its sentinel dropped, and the next retry was admitted as a
  first sighting. Two credentials were minted where the sentinel existed so that one would, and the
  longer a mutation was stuck the more retries arrived to be admitted. The sweep now applies to
  committed values only; a sentinel is released by its own reservation completing, being cleared, or
  being dropped. The replay TTL for a completed call's response is unchanged at 600 s.

- **The A2A push-notification callback token was replayable; it is not any more.** Busbar registers
  its own callback with a backend agent under a per-task bearer token, and the composition root's
  check of that token passed a single timestamp as both the deadline and the clock — asking whether
  now is past now, which is false for every token ever presented — over a neutral store verb whose
  default answered yes unconditionally. Nothing could refuse a token. Anyone holding one, including
  a backend that had legitimately been given it and anyone who read one off a callback, could keep
  moving that task indefinitely, including after it had finished.

  The token is now a per-task capability with a real lifetime: live while the task is non-terminal
  and inside its TTL, revoked by the update that ends the task, and refused from that moment on. The
  same token still carries every callback of a task that is still running, which is what push
  notifications are for. The check runs against a new neutral store verb whose default is
  **fail-closed**, so a deployment on a store that cannot answer refuses the callback rather than
  accepting it. A refused callback meters nothing; the endpoint's answers to a caller are unchanged.

- **The first-party anti-downgrade floor the plugin guide promises now exists.** Item 3 of
  [the plugin security model](docs/plugins.md) has always said a validly-signed but OLD first-party
  release cannot be replayed, and the pre-1.5.0 control that backed it — flooring first-party
  plugins at the running binary's version — was removed before 1.5.0 shipped because first-party
  plugins version on their own lines and it rejected every correctly-signed current release. Nothing
  replaced it. On a default deployment there was **no** first-party floor: an attacker with write
  access to the plugins directory could swap the current tarball for the genuine, busbar-signed
  1.0.0 carrying a known fixed defect, and it verified against the embedded release key and loaded
  as `first-party` with no warning.

  The floor is now the **per-plugin-name high-water mark**: the highest version of that plugin this
  deployment has itself seen and loaded. It needs no configuration, it tracks each plugin's own
  version line rather than the engine's, and a name busbar has never loaded carries no floor, so a
  first install is not treated as a downgrade. A genuinely-signed older artifact is refused with a
  boot refusal that names the floor and the way past it. The way past it is the existing audited
  `plugins.rollback` action, whose pin replaces the floor for that plugin name and no other. The marks
  belong to the configured Store, keyed by host and plugin name; a durable Store keeps the floor across
  restarts and an ephemeral memory Store loses it on restart. Busbar writes no local file for it.

- **The same token lifetime now holds on the A2A plane that serves the binary, and its deadline no
  longer depends on traffic.** The fix above landed over the composition root; the shipped plane
  checked only that the token's MAC verified and that the task row existed. A token captured
  anywhere it travels — it rides `Authorization: Bearer` on an outbound hop, so a backend's logs, a
  proxy and an error page all hold one — replayed for as long as the process lived, against a task
  that had finished. The replay did not have to lie: re-reporting a state Busbar already held was
  treated as a retry rather than a transition, so the transition table's terminal-refuses-everything
  rule never ran, and each replay re-notified the caller's webhook and appended another link to that
  task's durable provenance chain. Both planes now ask one predicate of one fact — is this token's
  task still non-terminal — at mint time and at present time.
  A token retires when its task ends, or 24 hours after its push registration was set, whichever
  comes first (the bound runs on the plane's own monotonic clock, so it does not depend on traffic);
  the retention sweep touches only settled tasks, so an idle ACTIVE task is never cancelled or evicted.

- **An A2A hop refusal no longer names the backend to the caller.** Nine refusal arms rendered
  operator-facing detail into the JSON-RPC error body a client reads: the backend's URL, the address
  its name resolved to, and in two cases the backend's own prose. A caller could map a deployment's
  private agent estate by submitting work and reading the failures. Refusals now carry a stable
  `a2a.hop.*` code and a fixed sentence with nothing a backend, its DNS answer or its response body
  can influence; the full detail still goes to the operator's journal, where it was always meant to
  be. Refusal status codes are unchanged.

- **A mis-encoded secret was reported as unset.** `std::env::var` reports an absent variable and a
  variable whose value is not valid UTF-8 through the same error, and the `env:` resolver rendered
  both "is unset": an operator chasing that message would set a variable that was already set. A
  set-but-mis-encoded variable is now named as an encoding problem rather than a missing one. A
  `file:` source that is not a regular file (a directory, a device node, or a fifo that would
  otherwise block until a writer appeared) is refused by name instead of surfacing a bare errno.
  Credentials with content resolve byte-for-byte, except that text secrets have trailing CR/LF
  trimmed: surrounding whitespace and non-UTF-8 binary secrets resolve as they did, and a `file:`
  secret mounted as a symlink (how Kubernetes projects one) still resolves.

- **A blank secret resolved and was used as the credential.** A secret whose value was empty or
  only whitespace (spaces, tabs, CR/LF, vertical tab, form feed, and Unicode spaces such as NBSP),
  such as an `env:` variable holding three spaces or a `file:` containing only a newline, resolved
  and was used as an upstream bearer token, a webhook or HMAC signing key, or an auth secret. The
  kernel now refuses it fail-closed, from every source (env, file, vault and `kind: secret`
  plugins), for every reference-resolved setting (secret fields, reference-capable plugin settings
  and spawn-env secret references), at boot, on refresh or rotation, and in `busbar validate`. The
  error names the config field and the secret module, never the value. The refusal text for an
  empty value from vault or a `kind: secret` plugin changes from `... to an EMPTY value; a secret
  must be non-empty` to `... resolved to an EMPTY or whitespace-only (BLANK) value; a secret must
  have content`. The admin-token refusal text is unchanged.

- **A secret source's own refusal text reached errors and logs.** When a secret did not resolve, the
  boot, `busbar validate` and the plugin error printed the source's own text after `cannot resolve:`,
  and a source can put the value or part of it in that text. Every source (env, file, vault and
  `kind: secret` plugins) is now stated by core's fixed text for the refusal kind: an unset `env:`
  variable reads `secret env:VAR cannot resolve: not found (the source cannot resolve it)` where
  1.5.5 read `... environment variable 'VAR' is unset`.

- **A plugin's settings schema could hang the packaging tool.** `busbar-plugin-pack`'s `$ref`/`allOf`
  resolver had a cycle guard and no depth bound, and the walk that calls it advances its own depth
  counter only between levels, never inside a resolve. A non-cyclic chain — 200 `$defs` entries each
  referring to the next — closes no cycle, so nothing stopped it: pack-time validation of an
  operator-supplied schema recursed until it exhausted the stack or stopped returning at all. The
  resolver now carries its own 64-level bound and refuses such a schema with a diagnostic naming the
  cause. Schemas of ordinary depth are unaffected.

### Improvements

Each of these is an owner-accepted difference from 1.5.5: additive, or strictly better, and a
1.5.5 client or operator keeps working unchanged.

- **A 401 for a refused or missing upstream credential carries no `Retry-After`.** 1.6.0 Changed: when a request's walk ends because a member's credential was refused or absent (the operator's configured key as well as a caller's own passthrough key), the 401 the client gets carries no `Retry-After`, whatever cooldown the walk held: a retry meets the same refusal until the credential changes. A walk that ends for any other reason keeps its `Retry-After`.
- **The SigV4 auth plugin signs the request it sends.** 1.6.0 Changed: the SigV4 auth plugin signs the real method, query string and content type of each outbound request it signs; a POST of `application/json` with no query string signs byte-for-byte as 1.5.5 did.
  1.5.5 only ever signed that one shape. The query is canonicalised as SigV4 requires, and a repeated
  header name is comma-merged as the AWS spec says (owner-approved 2026-10-21).
- **A configuration apply's limits go live with it.** A configuration apply puts its `limits:` in force only when the new configuration goes live: while it is validated and built, and when it is refused, live traffic keeps the running configuration's limits. 1.5.5 put them in force before
  validating them, for the length of the build.
- **A translated Anthropic stream's error event is the published shape.** A translated Anthropic stream that fails part way ends with an `error` event that carries a `request_id`, as Anthropic's published ErrorResponse requires. 1.5.5's event lacked
  it.
- **Error and warning lines carry a diagnostic code.** `[error]`, `[warn]` and `warning:` lines on
  stderr are prefixed `BUSBAR-NNNN:`, and boot log lines carry `diag=BUSBAR-NNNN`. A few `[warn]`
  lines are still printed without a code, among them the jemalloc and memfd lines.
  The text after the code is byte-identical to 1.5.5; the code is a stable key into
  [the diagnostics reference](docs/diagnostics.md), which says what each one means and what to do.
- **OTLP trace export works.** A `module: otlp` export instance delivered nothing in 1.5.5: every
  batch's export thread panicked (`there is no reactor running`) and shutdown printed `OTLP tracer
  shutdown failed`. Each request-path span is now POSTed to the instance's `url` as it closes, one
  OTLP/HTTP protobuf `ExportTraceServiceRequest` per span (`content-type: application/x-protobuf`;
  resource `service.name = busbar`; the span's `pool`, `ingress`, `op`, `lane`, `provider` and
  `model` as attributes), and neither failure line is printed. The configuration, its refusals and
  the endpoint rules are 1.5.5's: plaintext `http://` to a loopback collector only, `https://`
  elsewhere, link-local, private, CGNAT and cloud-metadata targets refused, and credentials in the
  URL sent as an `Authorization: Basic` header. The sink ships as a separately installed signed plugin
  ([GetBusbar/busbar-export-otlp](https://github.com/GetBusbar/busbar-export-otlp)), not linked into the default build; the 1.6.0 upgrade
  writes `uninstalled: { accept: skip, ... }` on a 1.5.5 `otlp` instance until the plugin is installed (see
  [Export](docs/configuration.md#export)).
- **A service-account key file that cannot be read no longer echoes the credential into the error.**
  `auth: jwt-bearer` tells a pasted service-account JSON from a path to one by a single leading
  `{`, so an operator who pastes the key BODY — or whose `env:`/`file:` reference resolves to key
  material rather than to a filename — reaches the file read holding the RS256 signing key. 1.5.5
  interpolated that argument into the failure, so the key was published to `busbar --validate`'s
  report, to the admin config dry-run's response, and to the panic a boot or a config apply raises
  on the same path. 1.6.0 reads no file there: such a value is refused as `not a service-account
  key`, and a 1.5.5 key-file reference that names no existing key file as `was not converted to an
  existing key file`; neither refusal echoes the value. Nothing else about the refusal
  moves: same exit code, same surrounding `config validation failed:` frame, and the lane and the
  secret's configured source are still named by the caller, so a misconfiguration is exactly as
  diagnosable as before.
- **Two A2A verbs that were answered for free are now metered.** `GetExtendedAgentCard` on
  `POST /a2a` and `ListTasks` reached a handler, did the work and left no ledger row: the card verb
  reads the caller's whole catalogue and builds a document, and `ListTasks` scans every task the
  caller owns, which is the most expensive read on the plane. Neither could be seen, capped or
  billed. `ListTasks` writes the ordinary `agent:<agent_id>` row every admitted call writes; the
  card verb names no agent — that is what it is for — so it is admitted and billed against the
  **plane pool**, spelled `agents` (this plane's config section), which cannot collide with an
  `agent:`-prefixed member line. Both rows carry `requests: 1` and zero tokens, because a verb
  answered out of Busbar's own state selects no upstream and relays no frame. Additive: no existing
  row changed shape, and no other verb's attribution moved.
- **Hook views now expose their configured and effective stages.** Hook objects on `GET /api/v1/admin/hooks[/{name}]`
  carry `fires_at` (the resolved stage set), `groups` and `phase`; the unknown-overlay-section 400 lists
  the sections that now exist (`identity-providers`, `export`, and `tools` or `agents` where the MCP
  or A2A plane is configured); `openapi.json` adds the admin routes of each installed plane (the MCP
  and A2A planes' routes only where those planes are configured), each operation marked
  `x-busbar-plane`, and reports the running build version in `info.version` (1.5.5
  shipped a stale `1.5.4`).
- `openapi.json`'s overlay-section `delete` endpoint documents the grown section list in its `400`
  response and a new `409` cross-section-reference guard (deleting a definition another config
  section still references by bare name is refused).
- **Top-level validation messages name the core sections.** An unknown top-level key's `expected one of`
  list names the core sections (including `config_version`, `identity-providers`, `pricing`, `node`,
  `client_address`, `outbound`, `export`, `plugins`, `security` and `trust`) and ends with `plane sections
  are:` and the admitted planes' sections; the plane keys (`mcp`, `tools`, `agents`, `streams`,
  `decisions`, …) parse but are not in the core list.
- **Group-limit validation messages keep 1.5.5's metric names and key-list prefix.** The
  no-metric-key sentence and the `expecting` line still name `requests | tokens | budget |
  concurrent`. The unknown-key list keeps 1.5.5's keys first; it names neither the removed
  `admission` key nor `on_exhaustion`, even though a budget limit accepts `on_exhaustion: finish`. Refusal exit codes
  and HTTP statuses are unchanged.
- **An inline literal where a secret reference belongs is refused without echoing it.** Every
  secret-bearing key takes a reference — `{ env: VAR }`, `{ file: /path }`, or a secret module —
  and pasting the value inline is the mistake that grammar exists to prevent. 1.5.5 rejected it
  with serde's default `invalid type: string "sk-…"` / `invalid type: integer 483920175534`, which
  prints the pasted secret straight into stderr and the boot log; an unquoted one
  (`api_key: 483920175534`) is the spelling nobody thinks to check. Busbar now answers every
  inline spelling with one message that names the rule and never echoes the value: *a secret value
  must be a REFERENCE, never an inline literal (the value is not echoed): use `{ env: <VAR> }`,
  `{ file: <path> }`, `{ module: <secret-module>, settings: {…} }`, or the bare scalar `none` to
  declare an upstream that takes NO credential*. Same refusal, same exit
  code, same config path, line and column.
- **`--help` documents `-c`/`--config` and `--providers`; `--version` prints a second line.**
  `-c <path>` names config.yaml (flag > `BUSBAR_CONFIG` > `/etc/busbar/config.yaml`) and
  `--providers <path>` names the provider catalog (flag > `providers_file:` > `providers.yaml`
  beside the config); both are additive. `--version` adds a `build: profile=… target=…`
  provenance line under the version.
- **Bedrock text blocks no longer open with an empty `contentBlockStart`.** On the ConverseStream
  wire a text block starts with its first `contentBlockDelta`; `contentBlockStart` is emitted for
  tool-use blocks only, as AWS does. See [Spec fidelity](#spec-fidelity).
- **Responses API streams carry the lifecycle frames the spec declares:**
  `response.content_part.added`, `response.output_text.done` and `response.content_part.done`, with
  a contiguous `sequence_number`. 1.5.5 omitted them. See [Spec fidelity](#spec-fidelity).
- **A chat completion's `logprobs` object carries `refusal`.** The published Chat Completions
  schema requires both `content` and `refusal` on a choice's `logprobs`; 1.5.5 emitted `content`
  alone, so a response carrying logprobs failed strict validation and the official Python SDK's
  model. 1.6.0 emits `"refusal": null` beside the carried tokens, buffered and streamed alike —
  what OpenAI returns when the model did not refuse. See [Spec fidelity](#spec-fidelity).
- **A buffered chat completion's `finish_reason` is always a real token.** The buffered choice
  schema declares a non-nullable enum (only a stream chunk's choice may be null). Where a backend
  reported no stop reason at all — a cross-protocol response whose upstream carried none — 1.5.5's
  successor emitted JSON `null`; 1.6.0 emits `stop`, the spec's natural-stop token. Streamed chunks
  keep their `null` unchanged. See [Spec fidelity](#spec-fidelity).
- **An Anthropic-dialect stream never opens an `image` content block.** The published
  `content_block_start` union has no `image` member — an assistant block on that wire is never an
  image — so busbar now emits no frame for one, and suppresses its matching `content_block_stop`
  with it rather than orphaning a close a client never saw opened. Every other dialect already did.
  See [Spec fidelity](#spec-fidelity).
- An Anthropic-dialect error names an Anthropic error type. Busbar's quota and
  context-overflow refusals reached an Anthropic client as `insufficient_quota` and
  `context_length_exceeded` — OpenAI's vocabulary, and outside the nine types the published error
  envelope declares, so the official SDK raised a generic `APIError`. They are now `billing_error`
  and `invalid_request_error`. The status, message and every other error type are unchanged.
  See [Spec fidelity](#spec-fidelity).
- **A Responses tool call opens with `arguments`.** `response.output_item.added` for a
  `function_call` now carries `"arguments": ""`, a required member of the published item, filled by
  the `response.function_call_arguments.delta` events that follow — as real OpenAI does. 1.5.5
  omitted it, so the opening item failed the item schema and an SDK seeding its accumulator from it
  concatenated onto `undefined`. See [Spec fidelity](#spec-fidelity).
- **A Responses URL citation survives the hop.** The Responses API's published `UrlCitationBody`
  flattens `url`, `title`, `start_index` and `end_index` onto the annotation, while Chat nests them
  under a `url_citation` object. Busbar wrote the flat shape correctly but read only the nested one,
  so every URL citation on a Responses-shaped upstream response was dropped — including on a
  Responses→Responses passthrough, where it re-read bytes it had just written. Both published shapes
  are now read. See [Spec fidelity](#spec-fidelity).
- **A Bedrock `cachePoint` before a document no longer sends the document twice.** The reader parks a
  native `document`/`video` block at its wire position and the writer suppresses its own modelled
  copy; a `cachePoint` or `guardContent` earlier in the same message shifted the two apart, so the
  suppression missed and the attachment went upstream twice — read twice by the model and billed
  twice. The two index spaces are now tracked separately. See [Spec fidelity](#spec-fidelity).
- **A streamed chat `usage` trailer arrives even when the stream ended without a stop reason.** The
  published `include_usage` contract puts the token counts on an additional final chunk whose
  `choices` array is empty. Busbar's chat writer folds them onto the chunk it can write and a
  downstream seam re-homes them onto that trailer — but the seam also insisted on a `finish_reason`
  beside them, which a backend ending a stream with no stop reason does not provide. The counts
  were then lost on the way to a Chat Completions client, and a client that opted out of usage was
  sent it anyway. The seam now keys on the folded object itself. Busbar's own metering reads an
  earlier tap and is unchanged. See [Spec fidelity](#spec-fidelity).
- **An Anthropic `redacted_thinking` block closes only if it opened.** The published
  `content_block_start` carries a redacted block's opaque `data` inline and declares no delta for
  it, so Busbar defers that start to the event carrying the bytes. 1.5.5 recorded the block as open
  at the *preceding* event instead — before the frame existed — which defeated the writer's own
  guard against closing a block the client never saw opened: a stream that ended in between sent a
  bare `content_block_stop`. The start is now recorded where it is written, so the two are decided
  by the same fact, and a repeated redacted event no longer writes a second, unpaired start. Every
  non-truncated redacted stream is unchanged. See [Spec fidelity](#spec-fidelity).
- **A Responses function-call item the writer refused to open no longer announces itself.** The
  Responses stream writer bounds how many function-call items may be open at once so a pathological
  backend cannot grow per-stream state without limit. Past that bound 1.5.5 still wrote
  `response.output_item.added` — a lifecycle open for an item it had not tracked, so no
  `response.output_item.done` ever followed and the item was missing from the terminal `output[]`
  as well. The frame and the open are now decided together, as the text and reasoning items always
  did. A stream within the bound is unchanged. See [Spec fidelity](#spec-fidelity).
- **One stream states one id.** A stream is not guaranteed to carry exactly one opening event:
  five of the six readers gate it, but the Anthropic reader emits one per upstream `message_start`
  frame, so any egress fed from an Anthropic ingress can see two. 1.5.5 stamped the second with a
  freshly synthesized id, so a single message announced itself twice under two different identities
  — and the official SDKs latch the id from the first frame that supplies it, leaving the client
  correlating against an id nothing else in the stream mentions. The Anthropic, Chat Completions,
  Gemini, Cohere and Responses writers now all keep the id their stream opened with; the Responses
  writer's terminal events already replayed it, and now its duplicate `response.created` does too.
  A stream with one opening event is unchanged. See [Spec fidelity](#spec-fidelity).
- **A Gemini speech response that carries no audio is no longer served as an MP3.** Gemini returns
  synthesis as JSON with the audio inline; the mock and a direct passthrough return the raw
  container instead, so Busbar tries JSON and falls back to the bytes. 1.5.5's fallback also caught
  every JSON body that parsed but carried no `inlineData` — an error envelope, a safety-blocked
  candidate, a text-only answer — and handed it to the caller as a 200 labelled `audio/mpeg`, so a
  player opened a JSON object and the upstream's own explanation was buried inside bytes claiming to
  be audio. A JSON body without the audio part is now refused, and the error the upstream sent
  reaches the caller as an error. A raw container still reads exactly as before.
  See [Spec fidelity](#spec-fidelity).
- **An Anthropic response carries the members its published schema requires.** `stop_details`,
  `container`, `citations`, the cache and service-tier usage members, `output_tokens_details` and
  `server_tool_use` are all marked required by Anthropic's published Message and stream-event
  schemas; 1.5.5 omitted them, so a strict validator and the official SDK's model rejected an
  otherwise good response. 1.6.0 emits the carried value where the backend sent one and the spec's
  own null/zero default where it did not. See [Spec fidelity](#spec-fidelity).
- **A Responses object carries the members its published schema requires.** `created_at`, `error`,
  `incomplete_details`, `instructions`, `tools`, `tool_choice`, `parallel_tool_calls`, `metadata`,
  `temperature`, `top_p`, a content part's `logprobs` and the usage detail objects are required by
  the published Response object and were omitted in 1.5.5; they are now emitted with the carried
  value or the spec's default. See [Spec fidelity](#spec-fidelity).
- **Every door streams when the routed lane is Responses-shaped.** A `stream: true` request whose
  lane speaks the Responses API is now served as `text/event-stream` in the frames of the door that
  received it — Cohere v2 SSE, Gemini's SSE framing, OpenAI `chat.completion.chunk` SSE — where
  1.5.5 answered it with a buffered `application/json` body whichever door it arrived at. Metered
  identically.
- **A streamed response's `usage` carries the same attribution buckets as a buffered one.** A
  stream's usage object now reports every per-dialect attribution sub-bucket the provider sent —
  reasoning tokens, Anthropic's two cache-creation TTL tiers and its web-search/service-tier pair,
  OpenAI's four audio and predicted-output slices, Gemini's tool-use prompt slice, Cohere's
  separately-metered `billed_units` trio — which 1.6.0 had recovered on the buffered path only, so
  the two answers to one request now agree. These are additive members 1.5.5 emitted on neither
  path, and the totals are untouched: billable tokens ignore the attribution breakdown entirely.
- **A degraded hop is accounted like a primary hop.** On a fallback, least-bad or queue hop: a
  non-2xx records the breaker outcome by status class, honouring the upstream `Retry-After` as the
  cooldown floor, and emits the upstream-failure series; a client-fault 4xx bumps the lane's
  `client_fault` counter (no breaker penalty either way); a transport error emits the same
  upstream-failure and failover series; and a pool member's `attempt_timeout_ms` override is
  honoured (the degraded path previously used only the lane-level value, so the cap can only fire
  earlier where you set a tighter member override). The relayed response is unchanged in every
  case here; only bookkeeping and metrics moved. The one exception — an upstream auth/billing
  hard-down on a degraded hop — is a billing- and body-affecting change and is named under
  [Breaking](#breaking) below.
- **A failed request's flat fee is refunded even when its window rolled under it.** A request
  charged just before a limit window rolls is charged in place on the cell a concurrent admission
  already rolled forward; 1.5.5 then resolved its refund on window equality alone, so if that
  request produced no usable upstream result its fee was never returned and the derived spend the
  budget cap reads stayed one fee too high for the rest of that window — a caller under its budget
  refused as though it were not. The refund now resolves the same cell the charge did. Strictly in
  the caller's favour, reachable only on a boundary straddle, and the admission `requests` slot is
  still never refunded.
- The admin ledger exposes totals, reconciliation, checkpoints, migration and rate history under `/api/v1/admin/ledger/`. Money is the ledger's counts x the rate card, computed on every read, so nothing is sealed: `GET /ledger/checkpoints` always answers an empty list, `GET /ledger/migration` always answers `migrated: false` with a null `marker`, and `GET /ledger/reconciliation` always answers an empty `discrepancies`, with `holds` false exactly when `refused` names a key whose counts the rate card refused to price. `GET /ledger/totals` serves one row per key's all-time bucket. A full admin grant can amend rate history. To repeat a usage read at its pricing boundary, pass the returned 40-hex-digit history entry key as `?as_of=<entry_key>` on `GET /api/v1/admin/usage`. See the [admin API guide](docs/admin-api.md).
- **Every plugin ledger count is posted, priced or not.** A count a non-plane plugin (auth, store,
  export, hook, secret, transport) states for a request is posted onto that request's key, budget
  chain and metering row under the plugin's subject; one stated for no admitted request is posted
  to the plugin's system identity. A thing no `pricing` entry prices is recorded and metered, can be
  limited by count, and bills nothing: the usage, budget and ledger reads price it at zero, and none
  of them refuses it (a plane's unpriced class still answers `409 unpriced_class`). Busbar warns once
  per subject and thing and counts it in `busbar_plugin_ledger_unpriced_total`. In
  `GET /api/v1/admin/usage`, such a row is a `by_member` row whose `member` is the subject
  `<kind>/<instance>` (for example `auth/corp`), with an empty `provider` and no
  `attributes`; it is no plane member. The counts are read there and in the key's usage reads:
  `GET /ledger/totals` serves money per key (no counts), so a key whose counts all read at nothing
  and that has no billable request is not a totals row.
- **A stream that dies mid-flight is no longer served, and billed, as a completed one.** Two
  upstream failure shapes reached the client as a clean success in 1.5.5. An OpenAI-compatible
  backend (OpenAI, Azure, vLLM, OpenRouter) that fails after its 200 headers are on the wire sends
  the failure inline as a `data: {"error":{…}}` chunk carrying no `choices`; that chunk decoded to
  nothing, so the truncated answer ended with an ordinary terminator, the breaker recorded no
  fault, and the partial completion was billed in full. A Cohere stream ending on the generic infra
  `finish_reason: "ERROR"` had the same outcome by a different route: the reason had no native
  token in any other dialect's writer, so a cross-protocol client read it as `stop`/`end_turn`.
  Both now surface a real error to the client, record the upstream fault on the breaker, and are
  not billed as completions. The content-moderation `ERROR_TOXIC` stop is untouched: a safety
  refusal is a correctly-served response and must not fault a lane. No successful stream changes.
- **An admin-auth provider is judged by its module, not by its name.** A provider defined under another name with `module: admin-tokens` (e.g. `ops: { module: admin-tokens, token: ... }`) admitted nobody in 1.5.5 — every admin request was a 401 — and now authenticates the operator token; a provider named `admin-tokens` that is backed by another module was never asked in 1.5.5 and is now consulted, under its own `max_admin_scope`. A config that names the operator credential as `admin-tokens: { module: admin-tokens }`, or leaves `admin_auth` at its default, is unchanged.
- **`GET /v1/models/<model>` retrieves a model.** 1.5.5 answered every `GET /v1/models/<model>` with 405, although OpenAI clients call it to look a model up. It now answers the OpenAI model object (the same object `GET /v1/models` lists) for a model in the caller's visible catalog, and a 404 `model_not_found` that names nothing hidden for any other name. `GET /v1/models` is unchanged.
- **/metrics families are emitted in a stable sorted order.** 1.5.5 printed the exposition's
  families, and the series inside each family, in its recorder's hash order, so the same metrics
  could scrape to different bytes from one boot to the next. Families now come out by metric kind
  (counters, then gauges, then summaries) and by name within each kind, and series by their labels; a histogram's or summary's lines stay together in their usual order
  (buckets ascending, then `_sum`, then `_count`). Every name, label and value is unchanged, and
  the order served is one 1.5.5 could already print.
- **The streaming plane serves the protected-resource metadata its challenge points at.** A caller
  refused at a realtime door is pointed at
  `<public_url>/.well-known/oauth-protected-resource/v1/realtime`, and nothing served that path. It
  now answers the RFC 9728 document: the plane's audience as `resource` and
  `bearer_methods_supported: ["header"]`, the same document the MCP route serves.
- **A wedged hook comes back.** A hook that wedged is no longer lost until restart: it is
  quarantined after three faults in a row, backed off from 15 s doubling to 120 s (each failed
  trial doubles it; `plugins.breakers.<instance>` tunes both), and then its next call is one trial
  call, and a successful trial returns it to service. 1.5.5 had no quarantine to exit.

### Breaking

The accepted-differences register for this release has exactly eight entries of kind `breaking`
presented here: two confined to the fallback/least-bad/queue hop (the primary hop's behaviour is
unchanged in both), one field removed from the hook view, one Gemini turn's server-side-tool tokens now metered, one key-rotate
endpoint that now refuses an overlong id like its siblings, one where rate cards become a dated
history so a card's own effective date bounds what it reprices, one provider credential that no
longer degrades to an empty key, and one Bedrock budget refusal that now answers an error Converse
declares.
(Two more register entries are also of kind `breaking` but are presented above under Improvements
instead, because each waives only a caller-additive or documentation-only surface rather than a
money or status class: F-003 — the CLI `--help`/`--version` text is a parseable contract surface —
and F-011c — `openapi.json`'s overlay-delete endpoint prose, registered breaking only because the
upgrade-test tool cannot leaf-correct a string under a `paths` key, not because the endpoint's behaviour
changed. A reader counting `kind: breaking` rows in the register will find eleven, not eight. One
further entry, AUTH-ROW's, is also registered `breaking` and presented under Improvements: the
differ accepts a `status` class on no other kind, and what it waives is a misconfigured admin-auth
provider that answered 401 now authenticating.)
Everything else that touches a 1.5.5 config, request or plugin is named above
as an improvement or does not exist: a config written for 1.5.5 boots, validates and migrates
identically (once it carries the `store:` block that the first-boot migration inserts), and every 1.5.5 key and
minted secret carries over.

- 1.6.0 Improvements: a fallback hop refused upstream is answered in the ingress-native
  auth-failure envelope and recorded on the breaker. Previously, an auth or billing hard-down on a
  fallback, least-bad or queue hop relayed the upstream's 401/403 body verbatim and left the
  breaker Closed, so a dead lane credential kept being tried; 1.6.0 trips the lane in every breaker
  cell and, for Busbar's own lane credential, answers with Busbar's own ingress-native
  auth-failure envelope instead of relaying the upstream's body — the same rule the primary hop
  already applied. **Migration:** a client or monitor that parsed the upstream's own 401/403 body
  off a degraded hop must parse Busbar's auth-failure envelope there instead, exactly as it already
  does for a primary-hop hard-down; no config change is needed.
- 1.6.0 Improvements: fallback-lane streams are now billed. A streaming request served through a
  fallback, least-bad or queue hop to an OpenAI Chat Completions lane previously billed the key
  zero tokens; 1.6.0 injects `stream_options.include_usage` on that hop exactly as it does on the
  primary hop, so the trailing usage chunk arrives and the key is billed its real tokens. A client
  that did not opt in sees an unchanged stream (the injected chunk is stripped); a client that did
  opt in now gets its usage chunk on the fallback hop too. **Migration:** if you priced or
  capacity-planned on 1.5.5's numbers for traffic that routinely fails over, expect those keys'
  recorded spend to rise to what they actually used; no config change is needed.
- 1.6.0 Improvements: a Gemini turn that used a server-side tool meters the tool-use prompt tokens
  as their own price-optional unit, `tool_use_prompt_tokens`. Vertex reports
  `usageMetadata.toolUsePromptTokenCount` beside `promptTokenCount`, not inside it — on a real
  `gemini-2.5-flash` capture the field is `32` while the entire `promptTokenCount` is `18`, and
  Google's own `totalTokenCount` reconciles only when the term is added. 1.5.5 never read it.
  1.6.0 records it on the buffered path and on the recovery path a response too large to
  reassemble takes, and counts input exactly as 1.5.5 did (`promptTokenCount` less
  `cachedContentTokenCount`). The unit is always recorded and can be limited and budgeted by count;
  a rate card that leaves it unpriced bills it at nothing, so a Gemini lane bills what 1.5.5 billed
  until you price it. Whether Google bills these tokens is unproven (see
  [the 1.6 migration guide](docs/migration-1.6.md#usage-and-rate-cards)). A Gemini client reading
  a cross-protocol response still sees the term beside the prompt count exactly as Vertex spells
  it, and the `totalTokenCount` busbar synthesizes now reproduces Google's. Nothing else about a
  Gemini response changed, and a turn with no server-side tool use bills exactly as it did. See
  [Spec fidelity](#spec-fidelity) and
  [the recorded discrepancy](qa/evidence/gemini-usage-metadata-spec-discrepancy.md). **Migration:**
  if your invoice bills Gemini tool-use prompt tokens, price
  `pools.rate_card.<lane>.units.tool_use_prompt_tokens`; otherwise no config change is needed.
- 1.6.0 Improvements: a Gemini turn ledgers every usage count Google itemizes, each in its own
  meter class, and nothing else. `promptTokenCount` (less the cache) is input,
  `toolUsePromptTokenCount` is the price-optional `tool_use_prompt_tokens`,
  `cachedContentTokenCount` is cache read (out of the prompt), `candidatesTokenCount` and `thoughtsTokenCount` are output — every
  integer count the pinned Gemini wire lock declares under `usageMetadata`, on the buffered, streamed
  and truncated-recovery paths. `totalTokenCount` is Google's sum, never a unit: when it exceeds the
  itemized counts, busbar logs a WARN naming the gap and ledgers it under the open class
  `unitemized_tokens`, which bills nothing until the rate card prices it (a pre-release build billed
  that gap as output). A translated response or stream reports the same
  itemized counts it ledgers. **Migration:** none.
- Hook views expose `fires_at` (effective stages), `phase` (configured stages), and `groups`.
  The retired `at` field is removed. See [the migration guide](docs/migration-1.6.md) for client
  changes and one-shot conversion of old hook definitions.
- 1.6.0 Improvements: rotate refuses an overlong key id like its siblings. `POST
  /api/v1/admin/keys/{id}/rotate` was the one `/keys/{id}` handler that never enforced the 64-byte
  id bound the read/patch/delete/usage/revoke handlers already share, so an overlong id fell
  through to a misleading 404 `not_found` instead of the siblings' 400 `invalid_request` / "id must
  be <= 64 characters". **Migration:** a client that relied on the 404 for an overlong rotate id
  must expect a 400 instead, matching every other `/keys/{id}` handler; no config change is needed.
- 1.6.0 Changed: rate cards are now a dated history, not a single mutable price. Publishing a card
  with an effective date leaves every posting before that date priced exactly as it was; a
  back-dated correction reprices exactly the window it names — `[effective_from, effective_until)`
  — and nothing outside it, posted as an attributed, append-only entry rather than an edit to a
  booked row. 1.5.5 derived every row's spend at read time from the current cost model, so a `PUT
  /config/settings` rate-card edit re-priced every past row with no restart and no boundary; that
  blanket repricing is now available only as an explicit correction naming its own window,
  never as a side effect of publishing a new card. `GET /admin/usage` resolves each metering row
  through that history at the row's own instant, so publishing a card no longer moves what an
  earlier window reports, and a card edit inside a UTC day splits that day's row at the edit with
  each half keeping the card it was earned under. **Migration:** two figures you may have compared
  can now differ. The key and group budget reads (`GET /admin/keys/{id}/usage`,
  `GET /admin/groups/{group}/usage`) price each card era of a bucket at the card in force for that
  era, but a bucket read back from the durable store after a restart is priced at the card in force
  when its window opened, so after a rate-card edit and a restart they and `/admin/usage` can report
  different money for the same consumption. To correct
  what a past window was charged, post a correction through the new
  `POST /api/v1/admin/ledger/amend-rate-history` verb rather than editing the live card. See [the
  1.6.0 migration guide](docs/migration-1.6.md).

- 1.6.0 Changed: a group limit's metric is one of `requests`, `tokens`, `budget` and `concurrent`, as in 1.5.5. The pre-release per-class token metrics `tokens_input`, `tokens_output`, `tokens_cache_read` and `tokens_cache_write`, and the budget option `admission`, were removed before release: a limit that sets one is refused as an unknown key, and a `tokens` limit counts all token classes together. A request unit in flight always finishes: a limit that runs dry refuses the next request, never one already admitted.
- 1.6.0 Changed: an OpenAI transcription answered in its own dialect is now metered as a translated one always was (whisper's duration as `audio_ms`, a token-metered model's tokens under the token classes), where 1.5.5 billed it nothing.
- 1.6.0 Changed: an OpenAI cache write is ledgered under its own class on every `protocol: openai` provider that reports `prompt_tokens_details.cache_write_tokens`, and an omitted write rate prices at the input rate, never 0.
  1. **Ledger and money.** OpenAI Chat `prompt_tokens_details.cache_write_tokens` is ledgered as
     `cache_write` (priced by `cache_write_utok`, counted under its own class in reports and
     exporters); `input` falls by the same amount. A TTL partition
     (`cache_write_tokens_details`) goes to `cache_write_30m`/`cache_write_12h`, priced under
     `units:`; a malformed partition refuses metering, as on Responses.
  2. **Translated wire bodies.** When a Chat upstream reports writes and the client called another
     API, its body changes: Anthropic `input_tokens` falls and `cache_creation_input_tokens` is
     non-zero; Responses gains `input_tokens_details.cache_write_tokens`; Bedrock gains
     `cacheWriteInputTokens`. A wire `cache_write_tokens: 0` is now an explicit 0. Same-dialect
     Chat pass-through is unchanged.
  3. **Hooks and exporters** see the same moves: `cache_write` appears and `input` falls.
  4. **Rate card default.** An omitted (or `null`) `cache_write_utok` prices cache writes at the
     entry's `input_utok` instead of 0. Anthropic, Bedrock and OpenAI Responses writes on such cards
     move from 0 to the input rate (set the vendor's write premium explicitly). An explicit 1.6
     value, including an admin-API `0`, is unchanged.
  5. **1.5.5 zeros and serialization.** A root-YAML `cache_write_utok: 0` and a version-1 overlay
     `0` are removed and reported per model (change line, the first-boot overlay fold report `changes`, or
     a boot WARN). A config reload that adds a root `cache_write_utok: 0`, and a boot whose root
     `cache_write_utok` interpolates to 0, are refused, audited and explained. Migrated
     `units.cache_write_30m`/`_12h` take the entry's write rate, else input, not 0. An admin-API or
     version-2-overlay `cache_write_utok: 0` makes cache writes free (the operator's stated tariff).
     Admin GET, the overlay authoring view and the card bytes omit an unset `cache_write_utok`
     where they showed `0.0`, so `rate_card_version` changes once for those cards.
  6. **Other providers.** Every `protocol: openai` provider that reports
     `prompt_tokens_details.cache_write_tokens` gets the same split and the same over-total refusal.

  **Migration:** in a root `rate_card:`, `cache_write_utok: 0` means "no separate write tariff" in
  YAML. It is removed at boot (with a WARN), by the first-boot migration (every run) and by
  the first-boot overlay fold, and cache writes price at `input_utok`. A drop-in 1.5.5 overlay imported at
  boot is converted the same way. A config reload that adds it is refused with the reason. Migrated
  `units.cache_write_30m`/`_12h` take the entry's write rate, else input, not 0. To make cache
  writes free, set `cache_write_utok: 0` through the admin API. Where the provider charges a write
  premium (Anthropic, Bedrock-Claude), set its write rate.
- 1.6.0 Changed: a translated stream that busbar cannot keep translating after its first byte is billed for the tokens the far end reported before the abort. 1.5.5 billed no tokens for it. A mid-stream cut is not a refund.
- 1.6.0 Changed: a failed request's flat fee is refunded from the window bucket it was charged to, even when that bucket has rolled into the next window.
  A request that arrives just before a window boundary can be charged on a group bucket another
  request has already rolled into the next window. 1.5.5 refunded such a request only against a
  bucket of its own window, so when it failed the fee stayed on the new window's bucket (one
  `per_request_fee` too high in the group usage view and the budget it enforces for that window).
  1.6.0 refunds the bucket the charge reached. **Migration:** none; group spend no longer keeps
  the fee of a failed request that straddled a window roll.
- 1.6.0 Changed: `busbar_lane_state` reads each pool's own breaker cell, so a lane tripped in a pool reads 2 there.
  1.5.5 read a lane's state across every pool, so a tripped lane could read 1 (half-open). 1.6.0
  reads 2 while tripped and 1 only during a real half-open probe. **Migration:** alerts keyed on
  `busbar_lane_state == 1` for a tripped lane should key on `2`.
- 1.6.0 Changed: every audit entry carries its `scheme`, the signing scheme of the record.
  `GET /api/v1/admin/audit` items gain `scheme`, and `openapi.json` marks it required.
  **Migration:** none; every 1.5.5 member is unchanged.
- 1.6.0 Changed: every recipe number in a `GET /api/v1/admin/audit/range` record is published as its decimal text in a JSON string.
  That covers `seq`, `unit_key`, `incarnation`, `parent`, `wall`, `mono`, `node`, `hook_failed`,
  `stale_policy`, `tier_bp`, `fee_count`, `rate_card_version`, `lease_epoch`, `policy_epoch`, the
  group counts and every number inside a group. The sealing `node` is a uniform 64-bit draw, so a
  JSON reader that maps numbers to doubles rounded it and reported an honest chain as tampered.
  The digest framing is unchanged; the envelope members (`from`, `to`, `next_seq`, and a head's
  `seq`/`wall`) stay JSON numbers. **Migration:** a third-party verifier parses each recipe number
  from its decimal text, framing it by the kind column of its recipe page (`docs/audit-chain-digest-v7.md`, `docs/audit-link-v1.md`).
- 1.6.0 Changed: the audit names 1.6.0 publishes are names no earlier build wrote.
  A unit seals a link line, recipe `busbar.audit.link.v1` (journal tag `audit.link_line.v1`), or,
  when it carries selected billing evidence, `busbar.audit.billing_link.v1` (journal tag
  `audit.billing_line.v1`, page `docs/audit-billing-link-v1.md`); the notary certificate line is
  `audit.notary_delegation.v1`, signed over `busbar.audit.notary_delegation.v1` with record domain
  `busbar.audit.notary_delegation.record.v1`; `GET /api/v1/admin/records` serves a selected-billing
  item as `busbar.billing_unit_record.v1` and every other item as `busbar.unit_record.v1`; the head
  and key-set reads name `busbar.audit.digest.v7`. Every record names its own recipe. The digest
  recipes `busbar.audit.digest.v2`, `v4`, `v5` and `v6` were sealed only by 1.6.0 development builds,
  whose stores 1.6.0 refuses at boot: 1.6.0 neither reads nor verifies them (`busbar-audit-verify`
  refuses them as unknown recipes), and their pages are kept as history. **Migration:** none for
  1.5.5, whose admin audit chain named no recipe; a third-party verifier implements the v7, link-v1
  and billing-link-v1 pages.
- 1.6.0 Changed: a request served before a rate-card edit keeps the price of the card in force when it arrived.
  1.5.5 priced every row of `GET /api/v1/admin/usage` at the card current at read time, so a card
  edited to one micro-unit per token made requests served earlier under a dearer card read 18
  micro-units each; 1.6.0 reads them at the card they were served under (2,500,000 each on the
  upgrade tests' card). **Migration:** none; to change what an earlier window was charged, post a
  correction through `POST /api/v1/admin/ledger/amend-rate-history`.
- 1.6.0 Changed: applying a config no longer reprices spend already recorded in the `/metrics` spend series.
  In 1.5.5, `POST /api/v1/admin/config/apply` with a config that drops the rate card moved
  `busbar_key_spend_cents` and `busbar_bucket_spend_cents` down by what the earlier requests were
  charged (250 cents on the upgrade tests' card) and `busbar_bucket_budget_remaining_cents` up; in 1.6.0
  those series keep each earlier request at the card in force when it arrived. **Migration:** none;
  dashboards that read a drop in these series after an apply as a refund will no longer see one.

- 1.6.0 Breaking: a provider whose `api_key` reference does not resolve now refuses boot; keyless
  local upstreams must declare `api_key: none`. 1.5.5 logged
  `[warn] provider <name> api_key (<reference>) empty` and started the lane with an empty
  credential — a lane that reported healthy, was skipped by the health prober (no key, no probe),
  and answered every request routed to it with a 401 from the upstream, with that one warning line
  as the only signal. 1.6.0 treats the provider credential like every other secret: a reference
  that does not resolve (unset variable, missing or empty file, unknown module, secret-plugin
  error) stops boot under `BUSBAR-8020`, naming the provider and the reference (`env:VAR`,
  `file:/path`) and never the value, and stops an admin apply/reload the same way. `--validate` has
  refused this since 1.5.3, so it already names every provider that would now refuse.
  **Migration:** run `busbar --validate` before upgrading. If the reference should resolve, fix it;
  if the upstream genuinely takes no credential (a local ollama or vLLM), declare it with the new
  `api_key: none` — a plain scalar accepted only on a provider `api_key`, not to be combined with
  `auth: jwt-bearer` or `auth: oauth-client-credentials`, which mint their token from the
  credential (1.6.0 does not yet refuse that combination). That lane starts, sends no auth header, and is skipped by the prober, exactly as the
  empty-credential lane was. Omitting `api_key` remains an error, and the first-boot migration does not
  insert `none` for you: whether an upstream needs a credential is a fact about your deployment,
  not something a migration can read off the config file.

Hook `plugin:` and `at:` spellings are converted once by configuration/overlay migration.
Current configuration and admin writes use `module:` and `phase:`, and clients read `fires_at`.
Remove the optional `persist` member from `PUT /api/v1/admin/config/settings`. The endpoint now rejects it with HTTP 400.
Details are in [the 1.6.0 migration guide](docs/migration-1.6.md).
- A hook with `on_error: reject` whose transform fails answers 503 (fail closed, as the docs always
  said); 1.5.5 passed the request through.
- 1.6.0 Breaking: a published 1.5.5 JSON-contract plugin no longer loads; boot refuses it with a
  message naming the rebuild against the 1.6.0 SDK (see the SDK migration note).
- A 1.6.0 configuration may omit `store:` when its features need no durable records. First boot
  of a store-less 1.5.5 configuration explicitly writes the build's single linked ephemeral
  Store (`memory` in the standard build) to preserve its prior behavior.
- A request translated between LLM dialects no longer has a value substituted for one the target
  dialect cannot carry: an image whose format Bedrock Converse does not accept is dropped instead
  of relabelled `png`, and a Gemini `thinkingBudget: -1` ("the model decides") is dropped on a
  target with no such setting instead of sent as the `medium` effort; each drop is warned and
  audited by its wire path. A wrong-typed Gemini `thinkingBudget` or Anthropic image `media_type` is
  answered with the caller's own 400 error instead of being translated.
- 1.6.0 Breaking: when an auth plugin's `max_inflight` is full, a data-plane request is answered `503` with `Retry-After: 1` instead of 1.5.5's `401`.
  The body is the gateway's at-capacity answer, the one `limits.max_inbound_concurrent` sheds
  with. A bad credential is still answered `401`, and the admin API keeps 1.5.5's answer. **Migration:** a
  client that retries a `503` after its `Retry-After` needs no change.
- 1.6.0 Breaking: when an inbound auth plugin's `verify` answers no verdict (it failed, for example an OIDC plugin whose key set is unavailable, faulted, or timed out), the request is refused with `503` and `Retry-After: 1` instead of 1.5.5's `401`.
  This applies on the data plane, on `POST /auth/token` and on the admin API (where the body is the
  admin envelope's `unavailable` code). A rejected credential is still answered `401`, and the
  operator log names the provider that answered no verdict, never the credential. The lead signed
  this on 2026-10-30 under owner delegation (SIGN-auth-kind), extending the owner-signed rule that an
  IdP outage answers `503`, never `401`. **Migration:** a client that retries a `503` after its
  `Retry-After` needs no change. A client that treated a `401` from a failing IdP as "discard the
  token" now keeps a valid token through the outage.
- 1.6.0 Breaking: the destination guard now also judges an A2A peer's fetches, a streaming upstream and a duplex or WebSocket dial, so a private or loopback destination there is refused unless its own registration sets `allow_private: true`, as a provider's private host is; cloud metadata is refused whatever is written.
  **Migration:** set `allow_private: true` on the internal peer's or upstream's own declared registration; there is no global allowlist.
- 1.6.0 Changed: `allow_private` on a `tools.<server>` or `agents.<agent>` registration is core's own boolean, judged for that registration's selected route alone. BUSBAR-3135 and BUSBAR-3410 are retired: nothing emits them, and the first-boot migration keeps the key and writes no `advanced.allow_destinations` entries (that key is removed; a configuration that still carries it loads, the key is ignored and one warning line says so). The MCP and A2A planes admit plaintext `http://` to a loopback host only; a host a
  tool argument names is never admitted to a private address.
- 1.6.0 Breaking: `security.allow_metadata_hosts`, `security.allow_all_metadata` and `providers.<p>.allow_metadata_hosts` are retired and refused at startup (BUSBAR-3136); cloud metadata is refused for every outbound connection and no configuration admits it.
  The first-boot migration removes the keys and names each removed entry (BUSBAR-3411). An
  `advanced.allow_destinations` entry that names a cloud-metadata host, address, or /32 or /128 equal
  to one refuses startup (BUSBAR-3134). `security.blocked_metadata_hosts` still extends the
  denylist. BUSBAR-5045 is retired. Signed by the owner on 2026-11-13.
- 1.6.0 Breaking: plugin ABI rules frozen for 1.6.0: a plane declaring the retired trust role `TRUST_PRIVATE_REACH` (4) or an operator-infrastructure need over a framed transport without `target_from` is refused (BUSBAR-6017); a plane JUDGE in the operator-infrastructure class is refused as the plane's fault (the plane JUDGE refusal, published as BUSBAR-6014; a plane may not ask the destination guard under a class that belongs to an operator-configured target) and a mid-stream upgrade refuses an offered name that is not the dialled host (BUSBAR-6014).
  The 1.6.0 ABI has no `UPGRADE_VERIFY_OFF` flag (BUSBAR-6015 is retired: nothing emits it); a CA
  PEM through `trust_from` stays honoured in 1.6.x, deprecated and refused from 1.7.0.
- 1.6.0 Breaking: `POST /api/v1/admin/ledger/amend-rate-history` is served on every node and needs only a `full` admin grant, with no operator key or signature.
  1.5.5 had no such route, and its router answered the path `404 not_found`; a 1.6.0 node answers
  with the verb's own result, so a malformed correction is `400 invalid_request`. No admin verb
  carries an operator key, an operator signature or dual control (spec #24 and #77(9)), so the
  `auth.operator_pub` key is gone and the request's `operator_fingerprint` and `signature` members
  are not read. **Migration:** a config that set `auth.operator_pub` must drop it (it is now an
  unknown key, as it was in 1.5.5); a client stops signing corrections.
- 1.6.0 Breaking: minting a key with `issue: ["sigv4"]` (1.5.5's `issue_aws_credential: true`, which 1.6.0 refuses as an unknown field with `400`) needs `auth.signing_key`; without one, `POST /api/v1/admin/keys` answers `409 conflict` and writes nothing.
  1.5.5 minted it and stored the secret access key in the clear. 1.6.0 stores it sealed
  (AES-256-GCM) under a key derived from `auth.signing_key` (HKDF-SHA256), and every legacy row is
  re-sealed under it at boot and on reload. A credential minted by 1.5.5 still authenticates and
  is re-sealed once a signing key is configured. A mint that names no `issue` kind needs no at-rest key. **Migration:**
  give every node that shares the store the same `auth.signing_key`. Rotating the signing key also
  retires the credentials sealed under it (re-mint them).

### Retired operational environment overrides

Boot and `--validate` report the supported replacement for each legacy launcher setting they find.
`--providers` takes precedence over `BUSBAR_PROVIDERS`. For worker count the order is
`BUSBAR_WORKER_THREADS`, `advanced.worker_threads`, then `TOKIO_WORKER_THREADS`. The two upstream
HTTP flags still override their `outbound` configuration values. See the [environment input table](docs/migration-1.6.md#environment-inputs). **Breaking:** the old
`config.overlay` selector is retired. The first 1.6.0 boot folds the old file overlay into
`config.yaml` (selected as 1.5.5 selected it, including `BUSBAR_CONFIG_OVERLAY`); a stamped boot
never reads a file overlay or that variable. `config.locked` is preserved, and runtime
configuration is persisted through the Store. See [the migration guide](docs/migration-1.6.md).
The obsolete `configuration.values.sections.config.legacy_overlay_configured` readback leaf
is removed; `config.locked` remains the management policy. See [the migration guide](docs/migration-1.6.md).
`BUSBAR_CONFIG` and explicit secret references such as `{ env: NAME }` remain supported.
Migration reports the target version and preserves existing signed keys.

### Plugins

**A published 1.5.5 JSON-contract plugin no longer loads** (spec section 11.8: no legacy loading). That
includes the four published 1.5.5 store plugins (sqlite, postgres, mysql, valkey, `abi_version: 2`):
boot refuses one with a message naming the rebuild against the 1.6.0 SDK. **Migration:** rebuild each
plugin against the 1.6.0 SDK (see the SDK migration note) and install the rebuilt release before
upgrading. See [the plugin guide](docs/plugins.md).

**Breaking, signed off by the owner (plugin fleet naming, 2026-09-27): every first-party plugin is
named `busbar-<kind>-<name>`, and the repo, the signed manifest name and the release asset prefix
are that one name** (the crate keeps a `-plugin` suffix, e.g. `busbar-store-valkey-plugin`). The repos moved (`GetBusbar/store-sqlite` → `GetBusbar/busbar-store-sqlite`,
`hashicorp-vault` → `busbar-secret-vault`, `webrequest-hook` → `busbar-hook-webrequest`, and likewise
for the others; GitHub redirects every old URL). A plugin RELEASED from here on states its repo name
as its manifest name (`busbar-store-valkey`, not `busbar-store-valkey-plugin`) and publishes
`busbar-<kind>-<name>-<version>-<target>.tar.gz`. **Migration:** a config that selects a plugin by
its alias (`store.module: valkey`, `module: webrequest`) needs nothing; one that names a
plugin by its old manifest name keeps working: the 1.6.0 release answers to its former names. A
`plugins.fetch` pin to a 1.5.5-era release is rewritten by the first-boot migration to the release
built for 1.6.0, and a GitHub pin downloads the release's per-target asset. Tarballs
already published keep the names they were published with; a 1.5.5-era build left in `plugins.dir`
beside its 1.6.0 build is skipped with one warning naming the build that replaces it. The first-boot migration
now names the Valkey store's manifest as `busbar-store-valkey`.

**A plugin Busbar links also answers to its canonical repo name** (`store.module: busbar-store-memory`, `module: busbar-auth-admin-tokens`), exactly as it answers to its short name.

**The Headroom hook plugin is no longer a first-party Busbar plugin** (owner ruling, 2026-09-30).
Busbar no longer lists, builds, tests, bundles or release-notifies it; its repository
(`GetBusbar/busbar-hook-headroom`) stays where it is. Existing Headroom tarballs use the retired
plugin ABI and cannot load into 1.6.0. **Migration:** remove the Headroom hook from your configuration
and plugin directory before upgrading, or install a separately maintained Headroom release ported
to the 1.6.0 SDK. Such a release must meet the current ABI and plugin trust requirements.

**A store plugin refuses an `op_id` replayed with different value fields** with the diagnostic
`STORE_OPID_CONFLICT` (new in the 1.6.0 store ABI, owner ruling 2026-09-28): nothing is applied, and
the first write under that `op_id` stands. The same `op_id` with the same fields is answered as the
original write, never applied twice. **Migration:** none; a store built against the 1.6.0 SDK
answers it through the SDK's store door.

**The Postgres and MySQL stores no longer answer a weaker auth method than the operator allows**
(owner rulings S4 and S5). The store's connection URL decides; the store plugin cannot.
- **Postgres:** with no `require_auth` in the URL, the store answers only SCRAM-SHA-256 (or a server
  that asks for no password). A server that asks for the password in clear or for MD5 gets nothing:
  the open is refused with a sentence that names the method, the remedy and the server. 1.5.5
  answered both for any server. **Migration:** move the role to SCRAM (`password_encryption =
  scram-sha-256`, then reset its password), or add libpq's `require_auth=md5` (or `password`, or a
  list such as `md5,scram-sha-256`) to the URL.
- **MySQL, `caching_sha2_password` full authentication over TCP:** the server sends this when the
  account is not in its auth cache, for example after a server restart. busbar now sends the
  password only to an RSA key the operator pinned; 1.5.5 encrypted it to whatever key the server
  supplied on the unencrypted connection. Without a pin the open is refused with a sentence that
  says so. Over a unix socket (`socket=`) nothing changes, and neither does fast authentication of a
  cached account. **Migration:** add
  `server_public_key_sha256=<SHA-256 of the server's public key DER, 64 hex digits>` to the URL
  (`openssl pkey -pubin -in public_key.pem -outform der | openssl dgst -sha256`), or connect over the
  server's unix socket.
- **MySQL, `mysql_clear_password` and `mysql_old_password`:** `mysql_clear_password` is still
  refused unless the URL sets `enable_cleartext_plugin=true`, and even then it is sent only over TLS
  or a unix socket. `mysql_old_password` is gone: `secure_auth=false` is refused as unsupported.

**Every plugin response now carries an observability envelope**, and the `export` kind's payload
schema moves to v3 because of it. A plugin answers `{ result, metrics[], diagnostics[] }`: `result`
is the kind-specific answer it always sent, and the other two are a back-channel that did not exist.
The plugin REPORTS on it; Busbar validates, bounds and decides — a plugin can neither write a
counter nor mint a diagnostic code of its own, and a metric named `busbar_*` is dropped so nothing
can impersonate a first-party series. The bound is the one hook metrics have had since 1.5.0 (64
entries, 8 labels, a charset on every name, finite numbers, sanitised strings, a malformed entry
dropped whole), reached through the same function rather than a second copy of it.

This exists because the export wire could not carry what a sink DID. `Delivered` was a unit variant
and the cold tier has no host callback, so a telemetry sink that rotated a file or shed a line had
nowhere to say so — which is why the built-in file, webhook and Prometheus exporters are still
compiled in rather than shipped as the plugins they are supposed to be. It also closes a hole in the
compiled-in ≡ dropped-in guarantee that was asserted and false: a compiled-in plugin could reach
Busbar's own metrics recorder, while the same source built as a dropped-in `.so` links its own and
silently lost every counter. Reaching a recorder is no longer representable from either build.

**A plugin built for 1.6.0 speaks the memory ABI.** Every kind has exactly one ABI version and the
host accepts only the current one.

**Console logging** uses the top-level `log:` filter (default `info`). Use `--log <filter>` to
override it for one run. See [Observability](docs/observability.md).

### Spec fidelity

The LLM plane is now validated against the providers' published, machine-readable API
specifications — OpenAI (Chat Completions and Responses), Anthropic, Google Gemini, AWS Bedrock
and Cohere, each pinned by URL and digest — for every request the upgrade tests send and every buffered,
streamed and error response Busbar returns. Where 1.5.5's bytes and the spec disagreed, the spec
won; that is the origin of the stream-shape, required-member, error-vocabulary and `finish_reason`
improvements above. One documented disagreement
runs the other way: Anthropic's published stream-event union has no `ping` member although the
docs say `ping` events occur and real Anthropic streams carry them. Busbar keeps emitting
`event: ping` in cross-protocol Anthropic streams — a client that cannot take it is not an
Anthropic client — and the gate judges the stream against both of Anthropic's documents: the
published union plus the `ping` and in-stream `error` events the streaming guide documents. See [Protocols and translation](https://github.com/GetBusbar/busbar-plane-models/blob/main/docs/protocols.md#spec-fidelity) and
`testing/llm-conformance/README.md`.

Three request fields now cross between dialects that 1.5.5 dropped on every crossing: Gemini's
`serviceTier` and `store` translate to and from the OpenAI family's `service_tier` and `store`, and
Bedrock Converse's `outputConfig.effort` reaches a foreign backend as the reasoning effort. What
each dialect translates, field by field, is listed in the
[model protocol tables](docs/protocols.md).

### Upgrade

- The new plane sections include `mcp:`, `agents:` and `streams:`. During a 1.5.5 upgrade the engine migrates legacy configuration. Review the migration report for the changes applied to your installation and the [change register](#owner-signed-changes-from-155) for their operator impact.
- **A present `rate_card` must name every configured model and lane, or boot refuses.** Startup,
  `--validate` and `PUT /api/v1/admin/config/settings` (400 `invalid_request`) refuse a card that
  leaves out a configured model, and print a paste-ready zero stub of exactly the missing entries,
  as 1.5.5 did. A named entry must also price every class the plane requires, or boot refuses
  (BUSBAR-3118, naming the entry and the classes; `units: { <class>: 0 }` makes a class free): a
  required class nobody priced is never served at no charge. A class the plane declares
  price-optional may stay unpriced and costs nothing. The upgrade writes a 1.5.5 card with an
  explicit price for every class a 1.5.5 entry left unstated, each named in the upgrade report: 0
  for `search_units`, `classifications`, `web_fetch_requests`, `unitemized_tokens`, `images`,
  `audio_ms`, the nine Bedrock `guardrail_*` units and the other open classes (1.5.5 billed them
  at nothing, so 0 keeps the same money), and the cache-write TTL classes at the entry's write
  rate, so a 1.5.5 card boots. With no rate card a plane's usage pricing is off, as in 1.5.5
  (BUSBAR-3026, a warning).
- **Every count a provider reports is ledgered under its own class** (owner ruling LEDGER-100).
  Beside its tokens, a turn now ledgers Cohere's billed `classifications`, Anthropic's
  `web_fetch_requests`, the tokens a provider's stated total counts above its itemized buckets
  (`unitemized_tokens`), a per-image answer's `images`, a transcription's reported duration
  (`audio_ms`, whole milliseconds) and each Bedrock guardrail policy-unit count (`guardrail_*`),
  each priced by the rate card (absent card: 0). The token classes, their figures and every
  `tokens:` cap count exactly what 1.5.5 counted, with two corrections: an OpenAI transcription
  answered in its own dialect is now metered as a translated one always was (whisper's duration
  as `audio_ms`, a token-metered model's tokens under the token classes), where 1.5.5 billed it
  nothing; and a Cohere turn counts Cohere's `billed_units` token counts, the quantity Cohere
  invoices, where 1.5.5 counted the raw `tokens` bucket. A Bedrock guardrail usage count that is present but not a count is refused, like every
  other billed count.
- **A Cohere turn is ledgered at what Cohere invoices.** Where a Cohere chat answer reports
  `usage.billed_units`, input and output record `billed_units.{input,output}_tokens` (Cohere's
  invoiced counts, docs.cohere.com/reference/chat), not the raw `tokens` bucket, and every
  `tokens:` cap, budget and quota counts them. Cohere publishes no cached-token price, so on such
  a turn `cached_tokens` sits inside the billed input and no Cohere `cache_read` is ledgered: an
  operator with a Cohere `cache_read` rate sees that class stop and its spend move to the input
  rate, matching Cohere's invoice. A rate card tuned to absorb the raw/billed gap should be
  reviewed. When a billed member is absent, its raw count (and the raw-space cache split) is
  recorded as before, with a warning; a billed member that is present and not a count is refused,
  never replaced by the raw count; an unreadable `cached_tokens` on a billed turn no longer
  refuses metering. Translated answers carry the billed counts too (example: tokens 1000/100,
  billed 940/90, cached 50): an OpenAI-dialect client sees `prompt_tokens` 940,
  `completion_tokens` 90, `total_tokens` 1030 and no `prompt_tokens_details.cached_tokens`; an
  Anthropic-dialect client sees `input_tokens` 940, `output_tokens` 90 and no
  `cache_read_input_tokens`; a Cohere client through the translated writer sees `tokens` 940/90,
  no `cached_tokens`, and `billed_units` as reported. Same-dialect Cohere answers are passed
  through byte for byte, `cached_tokens` included.
- **The first-boot migration keeps your 1.5.5 pool and model settings as written.** It moves the pools and
  models under the models plane and renames each pool member's `model:` key to `name:`; weights, tiers,
  failover, `on_exhausted`, passthrough and every model limit are carried unchanged.
- **The store plugin ABI is exactly version 3.** A published 1.5.5 store plugin (`abi_version: 2`,
  e.g. the sqlite, postgres, mysql or valkey plugin) is refused at boot, naming the rebuild against
  the 1.6.0 SDK. See [Plugins](#plugins) above.

### Added

- **Admin authority can be granted verb by verb.** A role binding
  (`auth.role_bindings.<provider>.<role>`) takes `verbs:`, either `"*"` (every verb, exactly
  `admin_scope: full`) or a list of admin operation names from the closed verb table (`[get_keys,
  post_keys]`), each admitted whatever scope it needs; a verb outside the list is the same
  `403 forbidden` a missing scope gets. `admin_scope: read-only | full` stay the 1.5.5 shorthands
  and a binding without `verbs:` behaves exactly as before. A name the table does not declare fails
  `--validate`/boot. See [the configuration reference](docs/configuration.md).
- **A plugin's inbound listener binds what its settings block states.**
  A need a plugin declares inbound names a settings block `{listen, tls: {cert, key, client_ca?},
  max_conns?}` (1.5.5's `listen` / `tls` shape; `cert` and `key` are secret references). The listener
  holds at most `max_conns` connections at once, kept as written; unset, the cap the process
  open-files limit leaves (as for the root `listen`, below). The one past the cap is accepted and
  closed without a byte. A TLS handshake is bounded as 1.5.5's was (10 s). Two listeners on one
  address, or one on the root `listen` or `admin_listen`, are refused at `--validate`.
- **The root `listen` and `admin_listen` cap connections by the process open-files limit.**
  1.6.0 Changed: 1.5.5 capped no connections on its root listeners (only requests, through
  `limits.max_inbound_concurrent`) and held 10,000 idle keep-alive connections. 1.6.0 serves `listen`
  with one listener per data worker; together they hold at most half of what the soft open-files
  limit (`ulimit -n` / `LimitNOFILE`) leaves past the descriptors open at boot (each connection may
  hold one upstream socket while proxied; no limit, no cap), and `admin_listen` holds its own such
  cap; the cap is not a setting (raise the open-files limit). At the cap later arrivals wait in the
  accept backlog; a connection accepted past it is closed without a byte, counted in
  `busbar_listener_cap_refusals_total`, logged as a warning, and the listener backs off (5 ms
  doubling to 250 ms) before accepting again. See [the configuration reference](docs/configuration.md#listen).
- **Administrative OpenAPI document.** Read `GET /api/v1/admin/openapi.json` for the served API contract. The published default distribution document is [dist/default/openapi.json](dist/default/openapi.json).
- The default distribution advertises its core admin operations in `GET /api/v1/admin/openapi.json`. Clients using the former flat models, pools, providers, export or identity-provider paths must move to kind discovery and the instance views. The old signing-key rotate endpoint is removed. See [administrative client migration](docs/migration-1.6.md#administrative-clients).
- 1.6.0 Added: the `identity-providers` and `export` overlay sections can be reset with `DELETE /api/v1/admin/overlay/{section}`.
  An unknown section is still refused in 1.5.5's sentence, with the longer list:
  "expected `groups`, `hooks`, `root`, `plugin_versions`, `identity-providers`, or `export`"
  (`tools` and `agents` join the list when their plane is configured). **Migration:** none.
- 1.6.0 Added: a rate-card entry takes a `units:` map that prices each billable class a plane declares.
  A card may leave a class unpriced: it validates and boots, and that class bills nothing. The four
  `*_utok` keys of a 1.5.5 card are read once by the first-boot upgrade and refused elsewhere
  (unknown field, with the upgrade remedy). A rate-card entry with a key busbar does not
  know is still refused in 1.5.5's sentence, with `units` now among the expected fields. Money stays
  unitless: a `currency` key is refused, as in 1.5.5.
- 1.6.0 Changed: a provider entry (in `config.yaml` and in the `providers.yaml` catalog) takes the provider's own request headers and query parameters under their wire names (`OpenAI-Organization`, `api-version`, `x-goog-user-project`, ...) beside busbar's keys, which include the lane-capability keys `max_output_key`, `anthropic_adaptive_thinking`, `native_structured_output` and `model_capabilities`; any other key is refused at startup: "providers.<p>: unknown key `x`: it is not a busbar provider key and not an option of the provider's dialect; the <d> dialect accepts ...".
  They set how a request that crosses protocols is written for that upstream's models: the
  output-token cap key an OpenAI-protocol upstream receives, and whether an Anthropic-protocol
  upstream gets adaptive thinking and native structured outputs. Each key is optional, and an
  omitted key sends what 1.5.5 sent, with one exception: `native_structured_output` and JSON output
  mode. 1.5.5 dropped a JSON output mode an Anthropic upstream could not carry and answered 200 with
  free prose; 1.6.0 refuses it with 400 (see the JSON output mode entry above). A provider key busbar does not know is still refused in 1.5.5's
  sentence, with the four keys now among the expected fields. A `model_capabilities` rule also
  takes two per-model keys, `reasoning_none` (the model accepts reasoning effort `none`, so a
  reasoning-off ask reaches an OpenAI or Responses upstream as `none` instead of being omitted) and
  `thinking_always_on` (the model cannot switch thinking off, so a reasoning-off ask omits `thinking`
  on an Anthropic or Bedrock upstream instead of sending `{type: disabled}`); the shipped catalog sets
  them for GPT-5.1 / GPT-5.2 and for Claude Opus 5.5 / Fable 5. See
  [Lane capabilities](docs/providers.md#lane-capabilities). **Migration:** none.
- 1.6.0 Added: a provider entry states the dialect with `protocol`; a model naming `provider:` states no `protocol` and speaks its provider's.
  A restated word of the plane is dropped by the migration with one report line; any other model key
  is refused: "does not read: unknown field `<key>`". To serve a model in another dialect, add a second
  `providers:` entry with that `protocol`.
  **Migration:** none.
- 1.6.0 Added: `GET /api/v1/admin/audit/keys` publishes the node's ed25519 public verifying key.
  The key set was empty before this release, because nothing was signed. With `data_dir` set, the
  keyset is minted at the first boot and kept, sealed under `auth.signing_key`, in the configured
  store (not in a file under `data_dir`), so the published key survives a restart. With no store, a
  new key is minted at each boot, and a signature made under a previous boot cannot be re-verified.
  **Migration:** none; back up the store with the rest of the node's state.
- 1.6.0 Added: audit pages carry an ed25519 signature made by the node at seal time: each page's stamp is signed
  (by the deployment key or a per-boot notary key it certifies on the chain), and a record's own
  signature is null. The signature is verifiable against the key served at
  `GET /api/v1/admin/audit/keys`. No ledger checkpoint is sealed or signed. Signing proves
  the node sealed the record. It does not prove the chain was never rewritten by someone holding
  the key; that takes a head recorded off the node. **Migration:** none; every 1.5.5 audit field is
  unchanged.
- 1.6.0 Added: the LLM plane receives OpenAI Responses background-turn webhooks at `POST /v1/llm/webhooks/openai` when `webhooks: { openai_responses: true }` is set.
  The receiver is off by default, and a config without the `webhooks:` block answers on that path
  exactly as 1.5.5 did. The delivery's Standard Webhooks signature is verified by an
  `identity-providers:` entry using `module: busbar-auth-webhook-signature` (`variant:
  standard-webhooks`, the `whsec_` secret as its `signing-secret`) on `auth.chain`. An unsigned or
  forged delivery is a 401, and a replayed `webhook-id` is refused. A verified delivery is
  acknowledged `200 {"received":true,"response_id":"resp_…","type":"response.completed"}` and
  bills nothing; a body that is not a Responses event is a 400. The block is read at boot.
  **Migration:** none. The build-time `webhook-receiver` feature and its `BUSBAR_LLM_WEBHOOK_SECRET`
  variable are gone.
- 1.6.0 Added: `agents.push.ca` (PEM text) names the one CA the A2A plane's push deliveries trust.
  With it, a caller's webhook must chain to that CA; the public roots are not trusted beside it, so a
  publicly-trusted certificate that does not chain to the CA is refused. Without it a delivery trusts
  the public roots alone. The key is the A2A plane's own (a reserved section-level key of `agents:`,
  holding exactly `ca:`); core reads the PEM where it reads every operator CA, at boot and at every
  config apply, and a `ca` that is not a usable PEM certificate is refused. The destination guard
  judges the webhook the same way with or without it. **Migration:** none (the pre-release
  `agent_push:` block was never in a release).
- 1.6.0 Changed: a push delivery is tried at most three times in all, 250 ms then 500 ms apart with up
  to 20% jitter added (never under the receiver's `Retry-After`), and only after a transport error, a
  `5xx` or a `429`; any other answer or a refused destination ends it at once. Each delivery's outcome
  is audited (`plane_push_delivered`, `plane_push_refused`, `plane_push_failed`,
  `plane_push_expired`, resource `<instance>/<reference>`, never the callback URL or a credential)
  and handed back to the plane that stated it. **Migration:** none; a push queued by an earlier build
  is still delivered.
- 1.6.0 Added: `GET /api/v1/admin/usage` names the rate-card version that priced it, `rate_card_version`.
  It is the seq of the newest dated rate-card history entry that priced a row of the response, so
  asking `GET /api/v1/admin/usage?as_of=<rate_card_version>` re-derives the same figures, and an
  invoice cut from the response names the card behind it. `null` when no history entry priced a
  row (no rows, or no rate card). Every 1.5.5 member is unchanged. The per-record version is on
  each audit-chain record served by `GET /api/v1/admin/audit/range`. **Migration:** none.
- 1.6.0 Added: a provider entry's `protocol: bedrock-invoke` serves an Anthropic model over Amazon Bedrock's `InvokeModel` and `InvokeModelWithResponseStream`.
  The request and answer are the Anthropic Messages API's own bodies and events, so an Anthropic
  caller's request is relayed inside the envelope, with `model` and `stream` moved off the body,
  `anthropic_version: bedrock-2023-05-31` stated, and `anthropic-beta` carried as `anthropic_beta`.
  The answer, its stream and its usage read exactly as on an Anthropic provider. The provider
  is a Bedrock provider and keeps its SigV4 credential; `bedrock-invoke` is one of the words the
  loaded planes declare for a provider's `protocol:`, and the unknown-protocol refusal lists it. **Migration:**
  none.
- The admin info response lists the built-in `keys` module in `build.auth_modules`. To discover installed auth plugins, use the admin plugin inventory. The webhook-signature plugin verifies Twilio and Standard Webhooks signatures when configured for the corresponding variant.
- 1.6.0 Added: `GET /api/v1/admin/ledger/checkpoints` lists sealed checkpoints. This node seals none yet: the read always answers `{"checkpoints":[]}`. **Migration:** none.
- **Two 64-bit ARM Linux builds, one release.** The default arm64 artifacts (the
  `busbar-aarch64-unknown-linux-gnu.tar.gz` download and the multi-arch image's `linux/arm64` entry)
  stay the ARMv8.0 baseline, which runs on every arm64 Linux host, Raspberry Pi 4 class boards
  included. A second build for ARMv8.1+ ships in every release as
  `busbar-aarch64-unknown-linux-gnu-armv8.1.tar.gz` (an archive; the multi-arch image carries only the
  baseline). It uses the CPU's native atomic instructions instead of the baseline's per-operation
  helper calls, which were measuring about 12% of self-time under concurrent load on ARM servers; run
  it on AWS Graviton2+, Ampere, Google Axion, Raspberry Pi 5 or Apple Silicon under Linux. Both are
  PGO-trained, verified, signed and attested by the same pipeline. `busbar --build-info` reports
  `target-features=` (`+lse` on the `-armv8.1` build, `default` on the baseline) so a running binary
  identifies which one it is. See "Running on 64-bit ARM" in [the operations guide](docs/operations.md).
- **MCP and A2A traffic is on `/metrics`** as `busbar_plane_requests_total` and
  `busbar_plane_request_duration_seconds`, labelled `plane` (`tools` / `agents`), `ingress_protocol` and
  `pool`; the counter also carries `outcome`, with the same vocabulary as model traffic (`ok`,
  `exhausted`, `client_error`, `error`). Refusals issued before the handler runs are included. The model-plane
  families `busbar_requests_total` / `busbar_request_duration_seconds` are byte-identical to 1.5.5
  and did not gain a label; sum the two families for one query across every plane. See
  [the observability guide](docs/observability.md).
- **Failover for MCP servers and A2A agents, declared as a pool.** Run the same server image in
  two regions, or a hosted instance beside its self-hosted twin, and list them as a pool whose
  members are `tools:` or `agents:` entries. A `tools/call` to a member whose breaker has tripped —
  or that cannot be connected to at all — goes to its twin before the first byte, and a fresh A2A
  submission is walked the same way at admission. Busbar never decides two registrations are
  interchangeable on its own: you name them, and Busbar checks the claim against fingerprints it
  already computed (the approved tool schema digest on MCP, the approved card fingerprint on A2A)
  before it moves anything, naming both fingerprints when they disagree. Two limits are
  deliberate: once a dispatch has gone out only operations you listed in `repeatable:` may be sent
  again, and an accepted A2A task stays pinned to the member that accepted it. An absent section
  is exactly the previous behaviour. See [the circuit breaker guide](docs/circuit-breaker.md).
- **Busbar is an MCP server.** Add an `mcp:` block naming your endpoint's canonical URI and your
  identity provider, and Busbar mounts an MCP endpoint plus the OAuth 2.1 discovery surface that
  lets an agent find its way in with no prior configuration. Tokens are minted by your existing
  IdP; Busbar issues none, and checks a token's audience is Busbar itself before anything else
  happens.
- **Busbar is a governed gateway in front of your MCP tool estate.** Register upstream servers
  under `tools:` and Busbar serves `server/discover`, `tools/list`, `tools/call`, `prompts/list`,
  `prompts/get`, `resources/list`, `resources/templates/list`, `resources/read`,
  `completion/complete`, the SEP-2663 task methods (`tasks/get`, `tasks/update`, `tasks/cancel`)
  and `subscriptions/listen`. What a caller sees and what it may call are one decision taken from that
  caller's own key grants, so two callers get two different catalogues from one deployment.
- **`transport: stdio` fronts a local MCP server that has no URL** — a filesystem, database or git
  server that an agent launches rather than dials. A registration takes `command:` (absolute path,
  always), `args:`, `env:` and `cwd:`. The child is spawned with a cleared environment and only the
  variables you name, never through a shell, and a crash-looping child is quarantined rather than
  restarted forever.
- **`busbar --mcp-stdio` serves the MCP plane on Busbar's own stdin and stdout**, so a Claude
  Desktop-class host can run Busbar as a child process. Governance is a boot-time session
  credential (`BUSBAR_MCP_STDIO_CREDENTIAL`) judged by the same auth chain as the HTTP door; a
  governed deployment refuses an uncredentialed session outright.
- **Every MCP tool call is written to a tamper-evident, per-caller durable record.** Point Busbar
  at a durable store and each inbound `tools/call` appends one hash-linked row: who called, which
  tool, under which approved schema, and whether it went out. Refusals are recorded as deliberately
  as successes. This is tamper-evidence, not tamper-prevention, and chains are verified at boot.
  With `store: memory` nothing is persisted and nothing is claimed; the record is durable only on a
  store plugin that persists plane records.
- **An MCP tool call that never left is not charged.** A `tools/call` that waited its turn on a stdio
  server's child past its deadline, or whose server the live tool-list check could not reach, was
  never sent: its caller is answered the same upstream-failure tool error (HTTP 200,
  `isError: true`), but the plane reports no `per_request` fee unit, so the admission's fee is given
  back, and its call-log line reads `refused` (audited rejected). A call that went out keeps its fee
  whatever the server answered, and counts one `tool_calls` plus the answer's bytes whenever the
  server answered at all, an HTTP 5xx included.
- **A quarantined MCP upstream stays quarantined across a restart**, so a restarted Busbar no
  longer hands an upstream its approval back until the next sweep. The first observation that finds
  the upstream serving what you approved clears it.
- **An approval for a `ask_caller` confirm-once tool is redeemed once per deployment, not once per
  node.** Two nodes sharing a signing key previously redeemed the same approval once each, so a
  single operator confirmation could execute a money-moving tool twice behind a load balancer. This
  needs a durable governance store: with `store: memory` the ledger is still the
  in-process one, so the guarantee is single-use per node, exactly as before.
- **An upstream's `sampling/createMessage`, `roots/list` or `elicitation/create` ask is relayed to
  your caller, never answered by Busbar.** Busbar answers nothing on a caller's behalf: the caller
  receives the upstream's `inputRequests` exactly as sent, under Busbar's own sealed `requestState`
  (bound to that caller, that tool call and the server that asked), and its retry goes back to that
  same server with the caller's answers and the server's own state, verbatim. `tools.<server>.grants`
  decides which asks a server may put to your callers; with no grant the ask is refused, and Busbar
  only declares a capability upstream that both the grant and the caller declare. The
  `tools.<server>.roots:` and `tools.<server>.sampling:` blocks — Busbar's own answers to those asks
  — are removed, and a config that writes either is refused at startup.
  The same holds inside a task and for a `transport: stdio` child. A task whose upstream asks parks
  `input_required` with the upstream's `inputRequests` verbatim, and `tasks/update` sends the
  caller's answers back to that same server, so the task no longer fails with "a task's
  continuation has no caller waiting". A stdio child's own `sampling/createMessage`,
  `elicitation/create` or `roots/list` request goes to the caller of the call it is serving —
  as an `input_required` result over HTTP, as a live request on `busbar --mcp-stdio` — and the
  caller's answer is written back to the child under its request id; the child no longer
  receives a `-32001` "no satisfier" reply. An ungranted ask is still refused (`ask_ungranted`).
- **An upstream's `notifications/resources/updated` is relayed to subscribed clients**, gated on
  the subscriber's own grant, and `server/discover` over HTTP now declares `resources.subscribe: true` (the `busbar --mcp-stdio` line carrier keeps no watch set: it refuses `resources/subscribe` and does not advertise it).
- **Busbar serves A2A over gRPC** at `/lf.a2a.v1.A2AService/*`, on the same data port and data
  plane as everything else — no second port, no second TLS configuration — and the agent card advertises
  `protocolBinding: "GRPC"`. It is the same admission path, task store, budget and audit chain as
  the JSON-RPC call beside it.
- **Busbar serves the A2A HTTP+JSON binding** as well as JSON-RPC, so a client built against the
  REST binding can reach it: `POST /a2a/message:send`, `POST /a2a/message:stream`, `GET /a2a/tasks`, the
  `pushNotificationConfigs` collection and the rest, with errors in that binding's own
  representation.
- **A push notification now arrives when the agent finishes**, not only when Busbar happens to be
  holding a request open. Busbar registers a callback of its own with the backend and relays to
  yours, so the backend never learns your receiver address and never holds your webhook secret.
- **`ListTasks` is answered from Busbar's own task records**, paged, filtered and sorted over the caller's tasks; it dials no agent
  and never refreshes from one, so a task an agent moved out of band shows when the task is next read or updated.
- **Hooks fire on MCP tool calls and on A2A submissions.** The `tools.hooks:` /
  `tools.<server>.hooks:` and `agents.hooks:` / `agents.<agent>.hooks:` grammar parsed since 1.5.3
  and did nothing; the same `hooks:` definitions you attach to a pool now attach to a registered
  MCP server and A2A agent, and a `kind: gate` hook can reject a `tools/call` or a `message/send`
  before anything is dispatched. See [the hooks guide](docs/hooks.md).
- **Documents, audio and video now cross protocols** instead of being converted to an empty text
  block with no warning. Every dialect reads and writes attachments in its own native slot. Where a
  target genuinely cannot express one it is dropped with a `warn!` naming it.
- **Client ID Metadata Documents are accepted**, so a `client_id` that is an HTTPS URL is fetched
  through the SSRF guard, validated, and used as an ephemeral public client that is never stored.
  Registration still confers nothing beyond the `default_grant` ceiling, which is empty until you
  widen it.

### Changed

- Same-dialect routes pass the caller's bytes, headers and `?alt=sse` through unchanged apart from governed fields; the caller receives every upstream response header except hop-by-hop and credential-derived ones.
- Cross-dialect answers are closer to each provider's published schema: Anthropic, Responses and Gemini objects carry their required members, Responses streams carry the lifecycle frames, errors use native types, and `finish_reason` is always a real token. Citations an Anthropic or Bedrock caller cannot represent are omitted with a warning and audit record.
- A Gemini speech response with no audio is no longer served as an MP3; a Bedrock `cachePoint` before a document no longer sends it twice; a non-image attachment no longer reaches Anthropic as an `image`.
- Fields dropped at the cross-protocol seam are named in the log and audited.
- A postgres store that cannot open names the server's SQLSTATE and message; a mis-encoded `env:` secret is reported as an encoding problem, not unset.
- `/metrics` families are emitted in a stable sorted order; `busbar_lane_state` reads each pool's own breaker.
- `--help` documents `-c`/`--config` and `--providers`, and `--version` prints a second line. `openapi.json` reports the running build version.
- MCP servers and A2A agents are refused only on a breaker trip, not on a single timeout's cooldown.

### Fixed

- **A routing hook's granted child call runs.** A hook with a `child_dispatch` grant, the `complexity`
  hook among them, was denied its child on every served request, so it never classified anything and
  the default selection applied. A grant bound to a model of the provider catalog
  (`decisions.models.<name>`) was also refused at startup. The child now runs while the hook is asked,
  under the caller's limits and the grant's, and is billed to the caller.
- 1.6.0 Fixed: OpenAI cached + cache-write tokens exceeding the prompt total refuse metering (audited and explained) instead of over-billing input.
- 1.6.0 Fixed: a webrequest hook's status no longer reports drift where its settings match.
- `hooks: [cheapest]` / `strategy: cheapest` rank by card price again: a strategy word is granted
  the candidate route-cost signal. A pool whose ordering policy makes no choice while no member has a
  known cost (so the walk falls back to weighted round-robin) now logs BUSBAR-5050 once per policy
  and pool; gates never log it.
- **Billing change: Gemini transcriptions are metered like a Gemini chat turn.** A transcription
  (`generateContent` with inline audio) served same-dialect, from a Gemini caller to a Gemini
  upstream, was not billed at all: no usage, no ledger line, no cap or budget charge. It is now
  billed. On every route, a transcription now ledgers `usageMetadata` the way a Gemini chat turn
  does: `promptTokenCount` less `cachedContentTokenCount` is input; `cachedContentTokenCount` is
  cache read, priced at the cache-read rate; `candidatesTokenCount` plus `thoughtsTokenCount` is
  output, since Google prices output including thinking; `toolUsePromptTokenCount` is the
  price-optional `tool_use_prompt_tokens` and any gap to Google's `totalTokenCount` is
  `unitemized_tokens`, both always recorded and billed nothing until the rate card prices them (a
  transcription carries no tools). 1.5.5 metered a transcription from a Gemini upstream only when
  it was translated for another dialect's caller, billing the whole `promptTokenCount` (cached
  tokens included) as input and `candidatesTokenCount` as output, and never read the other counts.
  Thinking now counts against token caps and budgets. In the response, a Gemini caller served
  same-dialect receives Google's `usageMetadata` unchanged. A Gemini caller whose transcription is
  served by another dialect gets the upstream's output count as `candidatesTokenCount` (a
  transcription writes no `thoughtsTokenCount` split), `promptTokenCount` with cached tokens inside
  it, and `cachedContentTokenCount` when the upstream reported a cache read. An
  OpenAI-shaped caller on a Gemini upstream sees `output_tokens` and `total_tokens` rise by the
  thinking tokens, and `input_tokens` keep cached tokens inside them and add tool-use prompt
  tokens, so `input_tokens + output_tokens == total_tokens`. A count Google sends unreadable is
  echoed as `null` and refused in the audit trail rather than dropped. **Migration:** expect
  higher recorded spend on Gemini transcriptions that think and lower spend on cached prompts;
  same-dialect Gemini transcriptions now appear in usage, caps and budgets. A caller that
  reconciled against the old figures must use the new ones. No config change is needed; price
  `tool_use_prompt_tokens` or `unitemized_tokens` only if your invoice bills them (see
  [the 1.6 migration guide](docs/migration-1.6.md#usage-and-rate-cards)).
- **`oauth_as:` could not mint an authorization code at all.** The consent session cookie was
  scoped to a sibling path of the endpoint that reads it, so the browser never sent it and every
  authorization-code flow bounced between `/authorize` and the consent screen forever. The cookie
  is now scoped per reading endpoint, and carries `Secure` whenever the issuer is `https:`.
- **One blip no longer takes an MCP server or an A2A agent out for 15–120 seconds.** A single
  upstream timeout arming an escalating cooldown meant refusing every caller of that server, and
  the registration an operator is most likely to have — one with no pool declared — has nowhere
  to send the calls in the meantime. These planes now refuse on a breaker trip and nothing less.
  An upstream's own `Retry-After` is still honoured. The LLM plane is unchanged.
- **The A2A gRPC binding answered `INTERNAL` to every request for Busbar's extended agent card.**
  The card declares a member `a2a.proto` has no field for, and the whole card failed to render
  rather than dropping it. The gRPC answer now carries the card minus those members; the card
  served over JSON-RPC and HTTP+JSON is unchanged.
- **Grounding citations survive out of a Cohere backend, and survive streaming.** A citation into
  Cohere worked and a citation out of Cohere vanished, and streamed citations were suppressed on
  the OpenAI and Cohere writers — so the same request returned sources at `stream: false` and none
  at `stream: true`.
- **Cohere's `tool_plan` is no longer shown to the user as the answer's first paragraph.** The
  model's internal pre-tool-call plan was rendered as content it never intended to show.
- **A Cohere tool-result `document` keeps its structure** instead of being serialized into the
  tool message's text as escaped JSON.
- **A non-image attachment no longer reaches Anthropic as an `image`** and gets the request
  rejected outright.
- **Unmodeled request fields dropped at the cross-protocol seam are now named in the log.** Around
  forty keys went silently; most are correctly untranslatable, and the silence was the defect.
- **`GET /admin/plugins` no longer hides an installed plugin on Windows because of its filename's
  case.** The scan matched `.dll` case-sensitively on a case-insensitive filesystem, so a loadable
  plugin was reported absent on the one surface that answers "did my install land".
- **Windows now drains in-flight requests on an orderly stop.** The shutdown path listened only for
  SIGTERM and an interactive Ctrl+C, so `docker stop`, Ctrl+Break (how a service wrapper stops a
  console process), a closing console and a machine shutdown all bypassed the drain and killed the
  process mid-request.
- **The Windows platform gaps are written down.** [The operations guide](docs/operations.md) now
  states plainly that Unix mode bits do not protect operator-supplied config and secret files or the plugin
  staging directory on Windows (use filesystem ACLs), that a config path must be chosen there (`-c` or
  `BUSBAR_CONFIG`; the default `/etc/busbar/config.yaml` is not a Windows path), and what an
  `env_clear`ed stdio child needs named explicitly.
- **An idle busbar no longer crashes after serving a large body.** On a build without jemalloc's
  background purge threads — macOS, and the static-musl release binaries — busbar runs its own idle
  purge instead, and that purge put every memory arena back to the global setting. The arena that
  holds allocations over 8 MiB runs with a different setting, and forcing the global one onto it made
  the allocator abort. So the first quiet 15 seconds after any request or plugin load over 8 MiB could
  kill the process. This was present in 1.5.5. 1.6.0 runs no idle purge at all (BUSBAR-9010 is
  retired: nothing starts a purge helper on any target), so the abort cannot occur; freed memory
  returns under jemalloc's own decay settings.

## [1.5.5], 2026-08-20

An emergency log-spam hotfix. 1.5.4 is otherwise fine, but if you run Busbar with a durable audit store
(`store: sqlite`/`postgres`) it floods the log with WARN lines — up to ~10 per second — for a condition
that is expected and harmless. There is no config change and no behaviour change; only the log severity
of two durable-audit write-through cases changes.

### Fixed

- **The durable-audit write-through no longer spams the log.** The periodic write-behind flusher
  re-offers the audit tail to the durable store every tick (~10/s), and two of its skip paths logged a
  WARN on every one of those ticks:
  - A recovered durable floor sitting ABOVE a freshly-numbered RAM-ring seq — the normal state right
    after a restart against a durable store — made the write-through skip that already-durable seq and
    WARN each time. This is expected and benign, so it is now logged at DEBUG.
  - A permanent hash-chain gap (a seq pruned from the RAM ring before it could be persisted, which can
    never be backfilled in-process) is a genuine data-loss signal, but it was re-WARNed on every flush
    forever. It now WARNs exactly ONCE for a given gap seq (with the seq), and logs at DEBUG on every
    subsequent flush of the same hole.

## [1.5.4], 2026-08-14

A hotfix. 1.5.3's Docker image does not start, so if you run Busbar in a container, upgrade. There is
no config change and no behaviour change beyond the two fixes below.

### Fixed

- **The Docker image starts again.** `docker run getbusbar/busbar:1.5.3` exited 1 before binding a
  port, with "the overlay backend '/etc/busbar/busbar-overlay.json' is not writable". The image runs as
  an unprivileged user on a read-only `/etc/busbar`, and the documented quickstart mounts your
  `config.yaml` read-only on top of that, so the config overlay 1.5.3 introduced had nowhere to
  write — and 1.5.3 treated that as a reason to refuse to start. It no longer does. Busbar boots,
  serves traffic, warns clearly at startup that it has no durable config overlay, and refuses
  admin-API config changes outright rather than applying them in memory and losing them on restart. If
  you want those changes to persist, point `config.overlay.file` at a writable volume; if you never
  wanted them, `config.locked: true` says so explicitly and silences the warning. A config that
  explicitly sets `config.overlay: false` while remaining mutable still refuses to start, because that
  one is a contradiction you can only reach by writing it down. ([#50])

- **First-party plugins verify on ARM Linux.** `busbar-aarch64-unknown-linux-gnu` shipped without the
  embedded Busbar release public key in 1.5.1, 1.5.2 and 1.5.3, so every correctly signed first-party
  plugin was refused on ARM Linux — and only there — as unsigned. That target was the one platform
  built by cross-compiling inside a container the key never reached; it now builds on a native ARM
  runner. The release build additionally refuses to compile at all without a well-formed key, and
  asserts the key is present in the finished artifact before it is uploaded, so this cannot recur
  silently on any platform. ([#52])

### Changed

- The release pipeline boots the container image and checks `/healthz` before any tag, `latest`
  included, is allowed to point at it. Nothing had ever started the image before publishing it.
- The post-release verifier runs all of its checks and reports every failure, instead of stopping at
  the first. A check that could not reach getbusbar.com from CI was aborting the run before the check
  that boots the published image, which is why the defect above stayed invisible for six days.

[#50]: https://github.com/GetBusbar/busbar/issues/50
[#52]: https://github.com/GetBusbar/busbar/issues/52

## [1.5.3], 2026-08-08

This release reshapes the config file, so give yourself a few minutes for the upgrade.
`busbar --migrate-config <config.yaml>` does most of it for you and tells you what it changed. Busbar
will not start on the old spellings, which is deliberate. Every breaking change below is a config
change; [config at a glance](docs/config-at-a-glance.md) shows the finished shape on one page, and
[Upgrade to 1.5.5](docs/migration-1.6.md#older-releases-to-155) walks the path from 1.4.

### Breaking changes

- **`busbar --validate` now resolves `env:` and `file:` secret references and exits 1 when one
  cannot be resolved.** It previously checked only that the reference was well formed, so a config
  naming an unset variable reported "ok: config valid". A CI job that runs `--validate` without
  production secrets will now go red: give it the variables and files your config names. Boot is
  unchanged. See [the operations guide](docs/operations.md#validating-configuration-busbar---validate).
- **The Redis-protocol store plugin is now Valkey.** Change `store.module: redis` to `valkey` and
  install the `busbar-store-valkey` artifact. Your connection URL does not change; re-pin any version
  pin under the new name and delete the old plugin file.
- **Hooks are defined once by name and attached by name.** Inline definitions and `global_hooks:` no
  longer load: define each hook under the top-level `hooks:` block and list its name under
  `pools.hooks:`. Stage names are now `request`, `candidate`, `routing` and `response`; a pool may not
  be named `hooks`; a hook with no stage list fires at all four stages, so set `phase: [request]` for
  the old behaviour. See [the hooks guide](docs/hooks.md).
- **Identity providers are defined once by name and referenced by name.** Define each under the
  top-level `identity-providers:` block; `auth.chain:` and `auth.admin_auth:` are lists of those
  names. `auth.methods:` is gone, `auth.role_bindings:` is keyed by provider name, and an unstated
  admin trust ceiling is now the most restrictive one — raisable only in the config file, never
  through the admin API.
- **Export sinks are named, and `observability:` is gone.** Write `export:` as
  `<your-name>: {module, settings}` rather than keyed by type, so you can run two sinks of one kind.
  `generic-webhook` is now part of `request-log-webhook`, and `observability.otlp_url` becomes an
  export sink using the `otlp` module. See [the observability guide](docs/observability.md).
- **Response headers are off by default.** Everything Busbar used to add to a response, timing and
  route headers included, must be enabled under `advanced.response_headers`.
  `observability.emit_server_timing` no longer exists.
- **`admin_insecure` is now `admin_require_mtls`, with the meaning reversed** and safe by default.
  A network-exposed admin listener with no client CA still refuses to start; the waiver is
  `admin_require_mtls: false`.
- **Upstream credentials are configured per pool.** `auth.upstream_credentials` moves to
  `pools.upstream_credentials`, and any pool can override it.

### Added

- Identity providers and export sinks can be managed through the admin API, as hooks already were.
  See [the admin API reference](docs/admin-api.md).
- Config changes made through the admin API survive a restart out of the box. Set
  `config.locked: true` to make the file the only way to change configuration.
- Plugins can serve their own HTTP endpoints, and a plugin's own log lines now reach your log sink
  with their level and structured fields intact, filtered by `RUST_LOG` like everything else.
- A guide to pointing Busbar at a local inference server — Ollama, LM Studio, llama.cpp, vLLM. See
  [the providers guide](docs/providers.md).

### Changed

- Operational settings that were environment variables are now config keys under `config:` and
  `advanced:` (`config.overlay.file`, `advanced.worker_threads`, `advanced.upstream_http1_only`,
  `advanced.upstream_h2_prior_knowledge`), and the provider catalog moves to `providers_file:` / the
  `--providers` flag. The old env vars are deprecated and still honored: for `BUSBAR_PROVIDERS`,
  `BUSBAR_WORKER_THREADS`, `BUSBAR_UPSTREAM_HTTP1_ONLY` and `BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE` the
  env var wins when both are set; only `BUSBAR_CONFIG_OVERLAY` is honored the other way, only when
  `config.overlay` is left unset. `BUSBAR_CONFIG` is unchanged.
- The `persist` field on admin config calls is ignored; durability is a property of the deployment.
- The admin hooks API calls the field `module` rather than `plugin`, matching the config file.
  `plugin` is still accepted.
- Every durable store now answers the same way for the same request, where the answer used to depend
  on which store you deployed. Deleting a key that never existed is an error, deleting one already
  deleted is a success, revoking an unknown credential is an error, and an audit write onto an
  occupied position succeeds only if the record is identical. Tooling that read a lenient backend's
  silent success as confirmation should be checked.

### Fixed

- Admin reads returned the raw values of a module's settings, including client secrets and store
  passwords. They now return only the setting names.
- An admin deletion of a user's self-serve key survived only until that user's next login, which
  silently recreated the credential and put every token minted before the deletion back into service.
- Rotating a user's self-serve key and then changing their group's pools left the user holding two
  valid keys, each metering separately, so spend was counted against two buckets and neither
  reflected the real total.
- Deleting or rotating a key could return an error while the key went on working, and flushing the
  authentication cache could return success without revoking anything.
- A hook that could not reach its own dependency read as "no opinion", so a gate configured with
  `on_error: reject` admitted the request instead of refusing it. See [the hooks guide](docs/hooks.md).
- Busbar sent an empty `client_secret` when exchanging a code for a public identity-provider client,
  so a provider could answer `invalid_client` and browser login could fail outright.
- The SSRF guard on an OTLP export sink checked only the literal text of the endpoint, so a hostname
  resolving to a cloud metadata address was allowed through. The endpoint is now resolved and every
  resulting address checked. See [the observability guide](docs/observability.md).
- Budget accounting could allow spend it should have blocked: an exhausted lifetime budget on a group
  with an email-shaped name reset to zero on restart, deleting one principal could reclaim another's
  budget, and deleted groups left invisible budget entries behind.
- Admin config writes could report success without taking effect: an unknown field was accepted then
  dropped at reload, `config.locked` was not enforced on two endpoints, and a write with nowhere to
  persist returned success.
- An identity provider's `max_admin_scope` was ignored, leaving it read-only even when you granted
  more.
- `busbar --migrate-config` could change or drop what you wrote: a hook attached with a single value
  migrated to a pool with no hooks and still passed `--validate`, an unrecognized budget period became
  a lifetime cap, a yearly budget carried onto a monthly window unrescaled, and a provider used on
  both planes could lose one plane's settings.
- Busbar could refuse to start in a writable directory when the config file was named with no
  directory path.
- The request-log file export could grow without bound if the destination stalled, and every webhook
  export shared one queue limit.
- A hook whose settings referenced a secret reported a settings mismatch on every check, forever.
- `advanced.worker_threads: 0` was silently ignored instead of reported.

## [1.5.2], 2026-08-02

### Breaking changes

- **`auth.chain: [keys]` with no way to mint an admin token now refuses to start.** It previously
  booted as a silent open relay admitting anonymous requests. Give `auth.admin_auth` an `admin-tokens`
  entry with a `token:`, or an admin module granting `mint` or `full`, or set an explicit `admin_auth: []`
  for development. See [Upgrade to 1.5.5](docs/migration-1.6.md#older-releases-to-155).

### Changed

- Setting an admin token no longer forces data-plane requests to carry a virtual key, so `chain: []` plus
  an admin token is now an open relay with a protected admin API.

## [1.5.1], 2026-08-02

### Breaking changes

- **Busbar no longer generates a signing key at boot.** If `auth.chain` names the built-in `keys`
  verifier, `auth.signing_key` is required and startup fails without it. Generate one with
  `busbar --generate-signing-key` and point `auth.signing_key` at a file or environment variable. It is
  fleet-shared, so generate once and distribute to every node; rotating it revokes every outstanding key.
  1.5.0 wrote this file itself beside your config, which boot-looped on a read-only mount.

### Added

- `/stats` and `/metrics` report why a lane cannot take a request (at capacity, breaker open, dead, budget
  exhausted), when it might recover, and how many requests are parked. See
  [the observability guide](docs/observability.md).
- `on_exhausted: { queue: { max_ms } }` holds a request for a bounded wait when every pool member is at
  capacity, then dispatches it or falls through to `reject`.

### Changed

- A pool whose members are all at `max_concurrent` now spills or sheds per `on_exhausted` instead of
  queueing to the failover deadline, so a burst against a small pool with a cloud overflow pool spills
  immediately rather than serializing.
- `busbar_lane_at_capacity` is replaced by `busbar_lane_available`. Update dashboards that use it.

### Fixed

- `on_exhausted: least_bad` returned a 503 when the best member was at capacity even though a sibling had a
  free slot.
- `Retry-After` on an exhaustion 503 always said one second under saturation, rather than the real cooldown.
- `limits.max_inbound_concurrent` queued excess requests behind the cap instead of shedding them, so
  clients got no backpressure.

## [1.5.0], 2026-08-01

The config, identity and cost release. The config file changed shape and every 1.4.x virtual key stops
working, so plan the migration and the key rotation together. The data-plane HTTP surface is
unaffected: an application posting to `/v1/chat/completions` gets a byte-identical response after the
upgrade.

### Breaking changes

- **The config file changed shape and a 1.4.x config refuses to start.** Run
  `busbar --migrate-config <old.yaml> > config.yaml`, review every WARNING and TODO it prints, then run
  `busbar --validate`. Read every `allowed_pools: []` carefully: its meaning flipped from all pools to
  no pools.
- **Every 1.4.x virtual key stops working and must be re-minted** through `POST /api/v1/admin/keys`,
  with the new tokens rolled out to callers. Keys are now signed tokens that expire (90 days by
  default) and can be revoked fleet-wide.
- **A durable store is dropped and recreated on first open.** Usage history resets with it.
- **Limits moved off keys and onto groups.** `rpm_limit`, `tpm_limit`, `max_budget_cents` and
  `budget_period` are gone from minting, from `PATCH /keys/{id}` and from key metadata; a key resolves
  to a group and the group carries the limits. The per-key `busbar_key_budget_remaining_cents` gauge
  is gone with them, so use the bucket gauges.
- **The `governance:` block is gone.** `store`, `rate_card`, `per_request_fee`, `groups` and
  `advanced` are top-level, and the admin token is a secret reference on the `admin-tokens` module.
  Handled by `--migrate-config`.
- **Static token auth is gone.** The `tokens` module and `auth.client_tokens` are removed; data-plane
  auth is the built-in `keys` verifier or an identity provider.
- **The top-level `hooks:` registry is gone,** with the hook `global:` and `default:` flags. A hook
  instance is referenced inline in a pool's `hooks:` list or in `global_hooks:`. (Reversed in 1.5.3,
  which restores a named `hooks:` definition map.)
- **`cost_per_mtok` on pool members and `governance.price_per_1k_tokens_cents` are gone.** `rate_card:`
  is the only cost source; `--migrate-config` synthesizes entries and flags them for review.
- **Config aliases are gone, one canonical name each.** `window_s` becomes `window_secs`, `n` becomes
  `consecutive_n`, `deadline_secs` becomes `timeout_secs`, `cap` becomes `max_hops`, `otlp_endpoint`
  becomes `otlp_url`, a member's `target` becomes `model`, `api_key_env` becomes `api_key: { env: ... }`,
  and `auth.mode` becomes `auth.chain` plus `auth.upstream_credentials`.

### Added

- **`groups:` is the one place limits live:** a named tree where requests, tokens, budget and
  concurrency all use one shape. Admission checks every group up the chain and a rejection names the
  bucket that blocked it. A limit can carry `pool: <name>` so a team's spend splits across model tiers,
  and a pool-scoped budget can declare `on_exhaust: downgrade` to route to a cheaper pool instead of
  refusing. See [the configuration guide](docs/configuration.md).
- Groups are editable live over the admin API with no restart, past accrual survives the edit, and
  per-group usage is readable at `GET /api/v1/admin/groups/{name}/usage`.
- `POST /api/v1/admin/keys` can auto-provision a personal group under a parent, and the new `mint`
  admin scope lets a portal issue keys without full admin rights.
  `limits.max_keys_per_principal` caps how many keys one principal may hold.
- `rate_card:` is the only source of cost, priced per model and tier. Omit it and everything prices at
  zero; include it and it must be complete, with a missing model failing startup with a paste-ready
  stub.
- Every secret in the config is a reference: `{ env: VAR }`, `{ file: /path }`, or a secret plugin for
  a vault or cloud secret manager.
- **Durable stores are plugins.** SQLite, Postgres and Valkey ship as signed tarballs you install and
  name in `store.module`; the compiled-in `memory` store is still the zero-setup default. Store,
  secret, identity and hook plugins share one signed artifact format and trust model — unsigned,
  tampered or unknown-publisher plugins are skipped and never loaded, and `trust.allow_unsigned` and
  `trust.allow_third_party` default to off. See [the plugins guide](docs/plugins.md).
- Identity providers are plugins: name one in `auth.chain` and it loads at boot, and one that cannot
  load is a hard startup failure rather than a silently open front door. The bundled `oidc` module is
  the first.
- Hooks are signed plugins loaded in process. `busbar-headroom-hook` compresses prompts before
  dispatch and `busbar-webrequest-hook` forwards to an HTTPS sidecar you run yourself.
- Plugins can be listed, installed, removed, hot-reloaded and rolled back over the admin API with the
  same trust checks boot applies. Changing the store module still needs a restart.
- `GET`/`PUT /api/v1/admin/config/settings` covers every config section, and
  `POST /api/v1/admin/restart` applies the settings that need one — listeners, TLS, store backend —
  without shell access. Admin config changes persist to a Busbar-owned overlay file and your
  `config.yaml` is never written.
- `busbar --validate` covers the whole new surface with paste-ready fixes, and `busbar --list-plugins`
  prints the plugin inventory without loading plugin code.
- Spend, budget-remaining and token metrics are labelled by group and window, and key labels set at
  mint time echo onto per-key series, so a dashboard can sum by team.

### Changed

- The SemVer contract is stated explicitly: the frozen surface is the data-plane HTTP surface and the
  wire protocols. `config.yaml` is an operator artifact outside that freeze and may change between
  releases, always with a migration path and a loud failure on an outdated config.
- Spend is derived, not stored. The store keeps a token ledger and money is computed at read time from
  the current rate card, so correcting a rate is a config edit and a reload with no re-billing.
- `PATCH /keys/{id}` takes `enabled` and `group` only; the 1.4.x cap fields are rejected.
- A hook granted `prompt: ro` or `prompt: rw` now also sees reasoning and thinking text, which reached
  the provider in full but not the hook. Review any path where your hook forwards or logs that
  projection. Opaque redacted reasoning is still never plaintext.

### Fixed

- An exhausted budget could be spent again: a request straddling a window boundary could rewind a live
  budget cell and zero its totals, a store error while loading budgets at boot started with empty
  counters, and a large enough ledger overflowed the derived total to a negative number that read as
  free.
- A caller could escape the `requests` limit by hammering failing requests, because the refund on a
  non-2xx outcome also refunded the admission slot.
- An identity provider could hand a caller a principal id shaped like a real key or group and take
  over that budget bucket.
- A typo in a security-relevant config key was silently ignored, so `client_c:` for `client_ca:`
  disabled mTLS without complaint. Unknown fields now fail startup.
- Concurrent budget flushes could double-count spend against a shared store, the Valkey store wrote
  duplicate audit entries, and store errors could include the connection password.
- An environment variable interpolated into the config could splice extra structure into it, for
  example widening an allowlist.

## [1.4.1], 2026-07-20

### Changed

- The repository moved to [`github.com/GetBusbar/busbar`](https://github.com/GetBusbar/busbar); older links
  redirect. Verify release artifacts with `--repo GetBusbar/busbar`. The Docker Hub image is unchanged.

### Added

- Every tagged release attaches the admin API's OpenAPI document, so you can generate a client or diff the
  API surface without running the gateway.

## [1.4.0], 2026-07-19

### Added

- **Google Vertex AI, Azure OpenAI and Oracle OCI Generative AI, all as configuration rather than code.**
  See [the providers guide](docs/providers.md).
- Two new ways to authenticate outward to a provider: `auth: jwt-bearer` (a signed assertion, which a
  Google service-account JSON satisfies directly) and `auth: oauth-client-credentials`. Both refresh in the
  background before expiry.
- `path_base`, `token_url` and `scope` provider fields, which is what lets the above reach non-standard
  provider URLs without new code.

### Changed

- **The default worker-thread count is one per available core** rather than a cap of four, so throughput
  scales with the machine. It reads the node's core count and cannot see a CPU bandwidth quota, so on a
  Kubernetes pod with a CPU limit it oversubscribes: **pin `BUSBAR_WORKER_THREADS` to your CPU limit
  there**, or to `1` or `2` in a footprint-sensitive sidecar.
- **Memory now falls back toward idle after a burst instead of staying at the peak:** a soak that plateaus
  around 1.2 GB drops to roughly 250 MB within 30 seconds of the load stopping. Windows builds keep the
  system allocator and do not get this.
- A cross-protocol stream whose backend reports usage in a trailing chunk now folds it into the terminal
  frame, so a non-OpenAI client receives real token counts instead of zeros. A Gemini JSON-array client on
  such a stream now receives one extra trailing element carrying that usage.

### Fixed

- **Budgets shared across several nodes no longer clobber each other:** the usage flush writes the delta
  since the last flush rather than an absolute value, so nodes sharing one store sum to the true total.
- The Valkey store's key deletion and credential writes are now atomic, so a partial failure cannot orphan
  an upstream credential behind a deleted key. It also gains reconnect and `rediss://` TLS.
- The token endpoint an OAuth provider posts its client secret to was checked less strictly than the
  provider base URL, so a typo could send the secret to a cloud metadata address. Both self-minting clients
  now also refuse redirects and carry timeouts.
- Health probes were not re-spawned on config reload, so reloaded lanes went unprobed and each reload
  leaked probe tasks.
- A `scope:` configured on a `jwt-bearer` provider was ignored, and a mid-stream transport error billed the
  tokens accumulated before the cut.
- A Cohere backend's pre-tool-call reasoning was dropped on any hop to another protocol, a raw-string tool
  argument was JSON-encoded twice by two writers, and an aborted Gemini JSON-array stream emitted two
  trailing error elements.
- `busbar --validate` reported false errors on a config templating its URLs from environment variables, and
  missed a model whose `context_max` conflicted across pools, so a clean validate could still fail at
  startup.
- A config still carrying the removed `auth.mode:` key now fails with a hint naming its replacement.

## [1.3.3], 2026-07-16

### Added

- `busbar --validate` checks a config file without booting or binding a socket, the `nginx -t` workflow,
  and runs in CI without the runtime environment present.

### Changed

- `BUSBAR_WORKER_THREADS` caps the worker pool, which lowers memory on many-core hosts.

### Fixed

- A slow fire-and-forget hook could grow in-flight work without bound; those spawns are now capped and
  over-cap notifications dropped and counted.
- An unreadable config overlay file was overwritten rather than refused, which could silently discard
  persisted admin state.
- A queued request rewrite that could not be re-applied on failover forwarded the original un-rewritten
  body; the request is now rejected.
- The outbound guard now also blocks the Azure and Oracle Cloud metadata addresses, and the host Busbar
  signs for can no longer differ from the host it dials.

## [1.3.2], 2026-07-14

Maintenance release: CI fixes and dependency bumps only, no change in behaviour.

## [1.3.1], 2026-07-14

Maintenance release: no change in behaviour.

## [1.3.0], 2026-07-13

The API release: anything you could previously do only by editing YAML and restarting, you can now do over
an authenticated, audited API. Hooks and policies are configured differently, so **existing configs need a
one-time update**: see [Upgrade to 1.5.5](docs/migration-1.6.md#from-12x-routing-hooks-and-auth-13). An old-form key reports a
startup error naming exactly what to write instead.

### Breaking changes

- **The management API moved under `/api/v1/admin/`.** The key endpoints at `/admin/keys*` are
  now `/api/v1/admin/keys*`; scripts calling the old paths need a one-line URL update.
- **A network-exposed admin listener refuses to start without client-certificate mTLS.** Set
  `admin_tls.client_ca_file`, keep admin on loopback, or waive it with `admin_insecure: true` if a mesh
  terminates mTLS for you.
- **The inline `policy:` block and transport-named `route:` values.** A pool's `route:` now takes
  a hook name or a built-in policy name (`weighted`, `cheapest`, `fastest`, `least_busy`, `usage`). Each
  removed key reports a startup error with its exact replacement.
- **The embedded Rhai script routing policy (`route: script`),** deprecated in 1.2.1, is gone.
  A compiled hook over a socket or an HTTP webhook does the same job with real process isolation.

### Added

- **The admin API is a full config plane:** read the running config, apply a validated change atomically,
  roll back to a previous version, register hooks, adjust pools, budgets and rate limits. Drive Busbar from
  Terraform, Ansible or CI with no SSH and no restarts. See [the admin API reference](docs/admin-api.md).
- **The admin API is on its own listener, always,** with its own TLS and optional client-certificate mTLS,
  so the control plane binds and is firewalled independently of public traffic. It defaults to loopback.
- Admin credentials are scoped (read-only, hooks-register, full) rather than one shared token, every
  mutation is audited against whoever made it, and the admin auth chain is live-mutable with a guard
  refusing a change that would lock the caller out.
- **Gates, taps and the restrict verb.** A gate can reject a request or restrict which pool members may
  serve it, which is how data residency or a BAA-only lane is expressed without teaching the router about
  compliance. A tap observes and can never delay or fail a request. A request's hooks fire at once, so
  added latency is the slowest hook, not the sum. See [the hooks guide](docs/hooks.md).
- **The rewrite verb:** a trusted gate can replace the request body before dispatch, for context
  compression or redaction, across every protocol at once. A malformed or slow rewrite proceeds with the
  original body, so a broken compressor cannot corrupt a request.
- Hooks are defined once under `hooks:` and referenced by name in a pool's `hooks:` list or in
  `global_hooks:`. One list carries both the ranking strategy and any gates.
- Hook settings can be pushed to a running hook over the admin API, committing only when the hook
  acknowledges, and a restarted hook gets its current settings before any traffic. Its observed settings
  and metrics are readable at `GET /api/v1/admin/hooks/{name}/status`.
- **Per-model and per-key metering at `GET /api/v1/admin/usage`,** reporting the raw token split in daily
  buckets with spend derived at read time, so a consumer with negotiated pricing can reconstruct cost.
- **Authentication is a chain of modules,** each identifying the caller, rejecting, or passing to the next.
  Token auth is the first module and is removable. `group_map:` maps identity-provider groups to admin
  scope and data-plane access in one place, with per-module caps bounding what any module may assert.
- API-applied changes persist to a Busbar-owned overlay file; your hand-written `config.yaml` is never
  touched, so "who set this" is always answerable.
- `POST /api/v1/admin/config/reload` applies your config files atomically. Lane health is carried across by
  model identity rather than list position, so reordering or adding a model never resets what Busbar has
  learned, and that state now survives a restart. `--safe-mode` boots from your base config alone when an
  API-applied change is the problem.

### Changed

### Removed

## [1.2.1], 2026-07-11

### Added

- **A routing hook can run as a compiled binary on a local Unix socket** rather than over HTTP, deciding in
  roughly 8 microseconds. Same wire contract as the webhook. You run the hook process; Busbar connects
  lazily and reconnects across restarts, and requests keep flowing on the pool's fallback if you kill it.
- **A hook can reject a request outright,** and the caller gets an error in its own dialect. With the
  prompt payload below, this is the content-screening primitive: a hook that sees content can stop a
  request before it leaves your network.
- Two per-pool opt-ins extend the hook payload, both off by default: `policy.send_prompt` adds the prompt
  content so a trusted hook can screen for PII, and `policy.send_user` adds caller identity so a hook can
  route by who is asking. The caller's own credential is never in the payload. Each candidate also carries
  the `tags` you declared on it.

### Changed

- **The default hook deadline is 1 ms,** down from 150, because a co-located socket hook decides in about 8
  microseconds. Raise `policy.timeout_ms` if your hook does I/O; on timeout the decision falls back per
  `on_error` and the request proceeds either way.

### Deprecated

- `route: script` (the embedded Rhai interpreter) works behind a build flag but warns at startup. Migrate
  to a compiled socket hook or an HTTP webhook. Removed in 1.3.0.

## [1.2.0], 2026-07-10

Busbar now carries more than chat. Embeddings, moderations, image generation, audio and rerank all
translate across protocols the way chat already did, so a client in one dialect can reach a backend in
another and get its answer back in its own dialect, errors included. Chat itself is byte-for-byte
unchanged.

### Added

- **Embeddings**, routable to OpenAI, Amazon Bedrock, Cohere or Google Gemini from any dialect, with
  vectors, usage accounting and errors surviving the hop.
- **Moderations**, **image generation** (OpenAI, Gemini, Bedrock), **audio** transcription and speech
  (OpenAI, Gemini), and **rerank** (Cohere and Bedrock), all cross-protocol. A backend that lacks an
  operation answers with a clean 404 in the caller's dialect rather than a crash or malformed body.
- **`attempt_timeout_ms` catches a provider that fails by hanging,** where the connection opens and headers
  never arrive, silently eating the whole failover budget on one member. Set it on a model and override per
  pool member. It covers connect and headers only, so it never cuts off a stream that has started.
- Per-token log probabilities cross the OpenAI and Gemini seam both ways, buffered and streaming.
- The reasoning and thinking budget translates between the protocols that model it, **gated by an operator
  flag:** set `reasoning: true` on a model to declare the backend accepts thinking parameters. Without it
  the ask is dropped with a warning, so a non-reasoning model can never fail because of translation.
- An end-user identifier and the parallel-tool-calls switch now translate between OpenAI and Anthropic.

### Changed

- **Busbar is licensed under the Apache License 2.0** from this release onward: permissive,
  commercial-friendly, with an explicit patent grant.
- Error envelopes come back in the caller's own dialect, and usage accounting survives a cross-protocol
  round trip on every operation, not just chat.

### Fixed

- A Gemini backend's streamed reasoning was concatenated into the visible reply for every client in another
  dialect.

## [1.1.1], 2026-07-09

### Added

- **`GET /v1/models` and `GET /v1beta/models`** list every routable name in the caller's dialect. This is
  the first call SDKs and self-hosted UIs make to build a model picker, and it previously returned 404. A
  key restricted by `allowed_pools` sees only what it may reach.

### Fixed

- `/metrics` was empty until the first request arrived, so a freshly booted gateway exposed nothing to
  Prometheus, and direct model lanes with no pool were missing their health gauge.
- `/stats` output and lane ordering are now stable across restarts, so scrapes and dashboards are
  reproducible.

## [1.1.0], 2026-06-30

### Added

- **`upstream_model` separates a model's config key from the id sent on the wire,** which lets the same
  model sit behind two providers in one failover pool, for example Claude via both Anthropic and Bedrock.
  Contributed by [@lguzzon](https://github.com/lguzzon).

## [1.0.1], 2026-06-30

A hardened maintenance release, functionally identical to 1.0.0.

### Added

- Releases ship a CycloneDX SBOM and a build-provenance attestation, so an artifact can be verified with
  `gh attestation verify <file> --repo GetBusbar/busbar`. Dependencies are checked against the RustSec
  advisory database on every change and weekly.

## [1.0.0], 2026-06-21

First stable release. The HTTP API, configuration schema and wire-protocol contracts are stable under
Semantic Versioning from here: no breaking change without a major version bump.

### Changed

- **Migration from rc.7:** `governance.rate_sweep_interval` must now be at least `1`; rc.7 silently
  disabled the sweep on `0`. No other change for a default deployment.
- Structured output, stop reasons, image sources and redacted reasoning survive a cross-protocol hop intact
  rather than passing through as opaque blobs.

### Fixed

- Two Bedrock request shapes returned a 400 on a valid request, Anthropic cache markers were dropped on
  thinking and image blocks, and a streaming refusal could lose content.
- Billing corrections: sub-cent attribution, cancelled mid-stream requests, and no token billing for a
  stream aborted during translation.
- A client could hold a connection open indefinitely by trickling request headers on either listener.

## [1.0.0-rc.7], 2026-06-20

Every request now takes one code path with billing metered from it, and the config surface is cleaned up to
freeze a 1.0 contract. Same-protocol traffic stays byte-exact and just as fast.

### Breaking changes

- **`auth.token` is removed,** and `auth:`, `governance:` and `security:` reject unknown keys, so
  a stale or typo'd security key is a loud startup error rather than a silent default.

### Added

- **A `limits:` block puts every operational limit under operator control** rather than hardcoding it:
  upstream timeout, request body maximum, idle connections per host, hard-down cooldown, upstream error
  body cap, TLS handshake timeout, honored `Retry-After` ceiling, default `max_tokens`, and a new
  `max_inbound_concurrent`. Each defaults to its previous value, so nothing changes unless you set it.
- Grounding and web-search citations survive a cross-protocol hop, streaming and buffered.
- `observability.emit_server_timing` (default off) emits the `Server-Timing: busbar` response header.

### Changed

- **Migration from rc.6.** If `auth.token:` was your only credential, move its value into
  `auth.client_tokens: [...]` or the gateway refuses to start. Fix any typo'd or stale key under `auth:`,
  `governance:` or `security:`, now hard startup errors. Update any script parsing the admin API error
  shape, now the same `{"error":{"message","type"}}` envelope as the proxy endpoints. Prefer the renamed
  keys: `window_s` to `window_secs`, breaker `trip.n` to `consecutive_n`, `failover.cap` to `max_hops`,
  `failover.deadline_secs` to `timeout_secs`; the old names still work, but do not set both spellings.
- **Cache-hit requests on Anthropic and Bedrock backends now bill more than in rc.6,** because their cache
  tokens were previously not counted at all.
- Same-protocol traffic takes the same path as cross-protocol, with a short-circuit that re-emits the
  original bytes when nothing changed. Net effect is a fidelity improvement: most protocols now forward a
  same-protocol request byte for byte, where the old path re-serialized and reordered JSON keys.

### Removed

### Fixed

- Streamed Responses requests reported zero tokens, so they were never billed.
- A Bedrock image sourced from S3 leaked its location as a corrupt payload when translated, and an internal
  redacted-reasoning marker could reach a client wire or be injected by one.
- A Gemini chunk carrying several citations produced one array event that crashed native Anthropic SDKs,
  and a corrupt Bedrock event prelude spliced raw bytes into the client stream.
- Admin key endpoints echoed a fragment of the request body, which carries the key secret, in a parse
  error.
- `observability.max_inflight_webhook_deliveries: 0` silently dropped every delivery; it is floored at 1.

## [1.0.0-rc.6], 2026-06-19

### Added

- **`Server-Timing: busbar;dur=<ms>` reports Busbar's own added latency on every response,** readable in
  browser developer tools or any APM tool against your real traffic.
- Provider-native features survive a cross-protocol hop instead of being silently dropped: sampling
  controls, structured output, reasoning and thinking blocks both ways, Anthropic cache markers against
  their Bedrock equivalent, cache-read token accounting, and Cohere image input. Where a target genuinely
  has no equivalent, the parameter is dropped with a warning rather than in silence.

### Changed

- **Cross-protocol translation of a large payload is roughly twice as fast** (about 186 to 84 microseconds
  on a 32 KB body); small requests are unchanged at the per-request floor of about 33 microseconds. Full
  methodology at [getbusbar.com/benchmark](https://getbusbar.com/benchmark).
- The JSON serializer formats some floats differently, for example `1e26` rather than `1e+26`. This is
  numerically lossless; only an exact string comparison on an exotic numeric passthrough field would notice.

### Fixed

- **A small deeply-nested request body could crash the whole process,** killing every in-flight request for
  every tenant. Bodies nested past 128 levels are now rejected before any value is constructed.
- Temperature clamped to a provider's native range is now reported with a warning rather than silently,
  `top_k` spelling is preserved to Bedrock, `max_completion_tokens` is preserved for OpenAI reasoning
  models, and `max_tokens: 0` is filtered uniformly.
- `busbar_breaker_trips_total` counted some trips twice and others not at all.
- A JSON error is logged as a sanitized breadcrumb rather than the raw library message, which can embed
  fragments of the request body.

## [1.0.0-rc.5], 2026-06-17

### Added

- **Pluggable routing policies.** A pool can declare `route:` to order its members, feeding the existing
  failover loop so a policy can never strand a request. Built in: `weighted` (the default, unchanged),
  `cheapest`, `fastest`, `least_busy`, and `usage`, which steers away from members approaching a provider
  rate limit. Operator-defined logic runs over a `webhook` transport in any language, honoring a per-pool
  `timeout_ms` and falling back per `on_error`, so it can never fail the client request. A pool that omits
  `route:` pays nothing for any of this.
- **Native inbound TLS and optional mutual TLS,** without a reverse proxy. Add a `tls:` block with
  `cert_file` and `key_file`, plus `client_ca_file` to require a client certificate, enforced at the
  handshake before any HTTP or token processing. Omitting `tls:` leaves the plain HTTP path unchanged.
- Four Prometheus gauges refreshed at scrape time, not on the request path: per-key spend, per-key budget
  remaining, per-key tokens, and per-lane circuit-breaker state. Every label comes from your configuration.

### Fixed

- **A pool member set to `weight: 0` still received traffic** carrying an existing session-affinity
  stickiness, so an operator draining a lane could not actually drain it.
- Each incoming TLS handshake has a ten-second cap, so a client cannot park a connection before
  authenticating, and a routing webhook's response is capped at 64 KiB.
- A TLS certificate, key or CA that fails to load aborts startup naming the file; key material is never
  logged.
- The outbound guard now also blocks the Oracle Cloud metadata address.

## [1.0.0-rc.4], 2026-06-16

### Fixed

- **A lane that tripped could be benched permanently or have its recovery probe stolen.** A clean stream
  end no longer records a spurious breaker failure, mid-stream error paths no longer double-record, and a
  failed recovery probe releases its permit instead of benching the lane for good.
- An upstream `Retry-After` is honored as the breaker cooldown floor.
- A large same-protocol response undercounted tokens, because usage past a scan cap was dropped.
- Outbound request guards closed a backslash-based bypass and a redirect vector on the telemetry exporter.

## [1.0.0-rc.3], 2026-06-10

### Breaking changes

- **`/metrics` is no longer unconditionally open.** It goes through the same authentication check
  as `/stats`, because the exposition discloses your lane and pool topology and error rates. Only
  `/healthz` stays open. Update any Prometheus scrape config that assumed otherwise.

### Added

- **Every wire protocol is now first-class ingress.** Previously clients could speak only Anthropic or
  OpenAI; now Responses, Cohere, Gemini and Bedrock clients can point their SDK's base URL at Busbar
  unmodified, with errors in the caller's native shape. See [the protocols guide](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/protocols.md).

### Changed

### Fixed

- Streamed assistant text from a Cohere backend was silently dropped on the read path.
- A Gemini response filtered for safety returned a spurious 500 instead of decoding normally, and an
  OpenAI stream with a usage-only trailing chunk produced a spurious extra event.
- A model named `admin` was reachable at the operator admin surface, making it unreachable to clients and
  bypassing per-model governance. That name is now rejected at config validation.
- A host with a trailing dot, such as `127.0.0.1.`, slipped past the outbound metadata and IP checks and
  resolved to an internal target.
- An Anthropic upstream request could carry two credential headers at once, a shape no native client
  produces.

## [1.0.0-rc.2], 2026-06-04

### Changed

- **Cold start is roughly 30 times faster, about 206 ms down to 6 ms,** so Busbar serves `/healthz` in
  single-digit milliseconds, which is what a container readiness probe needs. In exchange, `/metrics`
  renders empty for a moment after start and the few requests in that window are not counted.

## [1.0.0-rc.1], 2026-06-03

First release candidate for 1.0: feature-complete and API-stable, with the remaining work being operational
validation rather than features. The release binary shrank from about 12 MB to 7.4 MB with a faster hot
path.

## [0.17.4], 2026-06-03

### Fixed

- **An OpenAI-format request omitting `max_tokens` failed on every call against an Anthropic-backed lane,**
  because Anthropic requires the field and OpenAI does not. Busbar now injects one at the translation
  boundary when the target protocol requires it, and a caller-supplied value is always preserved. The new
  per-model `default_max_tokens` sets what gets injected, defaulting to 4096.

## [0.17.3], 2026-05-31

### Fixed

- **Request bodies are now capped at 32 MiB.** They were effectively unbounded, so a multi-gigabyte body
  could exhaust memory, most easily with authentication disabled.
- Token comparison is now proof against a compiler optimization that could reintroduce a timing signal.

## [0.17.2], 2026-05-31

### Fixed

- **A `health:` block written under a provider in `config.yaml` was silently ignored,** exactly as the
  shipped example documents it, so health probing never started for it.

## [0.17.1], 2026-05-31

### Fixed

- **A single upstream 5xx could bench a single-member route for the full cooldown with no active
  recovery,** because probing fired only for fully tripped lanes.
- Reasoning content from an OpenAI-dialect backend was dropped when translated to Anthropic.
- `--help`, `--version` and every startup misconfiguration print a clean error rather than a panic.

## [0.17.0], 2026-05-31

### Changed

- **Logs are now always emitted to stderr,** with the level from `RUST_LOG`. Previously every span and
  warning was dropped unless telemetry export was configured.

### Fixed

- **Three hostile inputs could panic a worker:** a malformed `Authorization` header, an unbalanced brace in
  an upstream body, and an API key containing a control character.
- **A long-running lane spuriously tripped its breaker** on clean recent traffic once old errors aged out.
- Concurrent selections could corrupt the weighted round-robin state and bias distribution across members.
- Session affinity used a randomly seeded hash, so sticky routing did not survive a restart, and cooldown
  jitter only ever lengthened cooldowns.
- Passthrough auth dropped the caller's own token and silently fell back to the lane's static key.
- Degraded routing skipped cross-protocol translation, so it was wrong whenever the chosen lane spoke a
  different protocol.
- The per-key rate-limit map never evicted stale windows, an unbounded memory leak. `/stats` reported
  in-flight requests as always zero, and admin usage double-counted some responses.

## [0.16.2], 2026-05-31

### Fixed

- **The admin token was compared with a non-constant-time comparison,** a timing side channel that could
  let an attacker recover it byte by byte.
- Virtual-key generation now refuses to mint rather than falling back to a predictable, time-derived secret
  if the operating system random source is unavailable.

## [0.16.1], 2026-05-31

### Added

- `error_map` can match a provider's structured error type, not just its numeric code, which is what some
  providers surface. `/stats` reports each lane's client-fault counter alongside its success and error
  counts.

## [0.16.0], 2026-05-31

### Added

- **A lane shared by several pools now carries independent circuit-breaker state per pool,** so one pool's
  traffic tripping a lane no longer benches it for every other pool. A successful health probe recovers the
  lane everywhere, since it tests the one shared upstream. This supersedes the 0.15.0 note deferring it.

## [0.15.0], 2026-05-31

### Added

- **Active health checks.** A provider's `health.mode` can be `none` (passive only, the default), `dead`
  (re-probe only tripped lanes so a recovered upstream is picked up promptly), or `active` (probe every
  lane so a silently dead upstream trips before real traffic hits it).
- **A pool's `breaker:` block now takes effect.** It was parsed then ignored, with the breaker using a
  hardcoded rule. `failover.exclusions` are likewise now enforced, and `affinity.header_name` is honored.

### Fixed

- **A tripped lane never came back.** Its recovery probe could succeed without ever closing the breaker, so
  any lane that tripped once became permanently dead.

## [0.14.0], 2026-05-31

This changelog begins at 0.14.0; earlier history is not recorded here.

### Added

- **Cohere is now a supported wire protocol** at `/v2/chat`, including streaming, with system prompts
  preserved across a cross-protocol hop.
- **Azure OpenAI** is reachable through a per-provider `auth: api-key` style, shipped as a template in
  `providers.yaml`.

### Fixed

- A pool landing on a member in another protocol returned a response with no `model` field.
- Token accounting was not charged on the buffered cross-protocol path, so per-key token limits never
  enforced there.
- The `max_requests` lifetime cap was never enforced and per-lane success counts always read zero.

## [Early development]

Project scaffolding for the open-source release. The project is licensed under the Apache License 2.0 as of
1.2.0.

- 1.6.0 config rulings: planes declare registration maps; core dial/auth/TLS fields and private reach remain scoped to each registration. Retire flat `upstreams` and global `advanced.allow_destinations`. Split A2A cert/key references require an explicit bundled PEM reference; migration refuses and preserves the source rather than guessing.
