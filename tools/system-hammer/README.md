# busbar-system-hammer

A dev load tool that drives the WHOLE gateway: the real `busbar` binary, its real plugins, every
plane and plugin kind, against in-process mock upstreams. It reports per scenario: rps, latency
(p50/p90/p99/p999) under load, added latency (gateway minus mock at c=1), gateway CPU µs per
request, RSS idle/steady/peak/post-load, throughput drift across the load window, and errors by
status. It is a report, not a gate, with one exception: its exit status. A run in which any case
FAILED (the gateway refused its config, did not boot, or a case could not run) exits 3 after the
report is written, so a caller that trains on it (the release PGO and BOLT workload,
`release/pgo-workload.args`) cannot go green on a binary that refuses every scenario. A case
SKIPPED for a missing input (`--plugins-dir`) is not a failure.

A gateway that runs out of room fails the run at once, however many other requests succeeded. One 503 whose body
says `is at capacity` (the audit journal, the plane audit evidence queue, the inbound cap), in the c=1 probe, the
warmup, the load window or the background load, is counted as `capacity 503`, fails its case and ends the run: no
further scenario boots, the report is written, and the exit status is 3. The gateway log is read too, for a full
queue met by an answer already under way, which is cut without a 503.

Reports and console output retain a diagnostic for each unexpected HTTP status, with a static
route label and allowlisted error kind. Response bodies, query strings and unknown error values
are never included. A later 502 therefore stays visible when a capacity 503 was the first failure.
No failure tolerance changes: the sustained gate still rejects every
unexpected response. Open-rate workloads keep their offered rate during the one-connection
probe; `admin-ops` reserves mutation-budget headroom while continuing its normal read traffic.

CI's `sustained-load` job uses `sustained-load.py` with the real default binary and the
`production-mix` scenario. It requires a continuous 60-second measured window, progress in every
second, at least 1,024 successful requests, checked response bodies, successful background admin
traffic, and no request errors or capacity refusals. The report is bound to the binary digest and
source commit. JSON, text, verdict and gateway logs are retained; temporary configuration and
credentials are removed. This is a workload regression gate, not a throughput comparison or a
proof of persistence across restart; journal commit/readback and restart tests cover durability.

The same CI command then runs `--drain` separately for `llm-openai-hot` and `plane-mcp`.
This selects the first OpenAI hot workload and MCP `tools/call`. Each keeps offering 100 requests/s
for 55 seconds: 15 seconds steady, 10 seconds with an additional uncapped closed-loop burst
(128 OpenAI or 32 MCP clients), then 30 seconds at the original nonzero offered rate. No quiet
period or restart separates the burst from recovery. A separate thread samples
`GET /api/v1/admin/audit/head?view=drain` once per second; every snapshot is in the JSON report.

The drain gate requires journal commits and batches in every five-second interval, and MCP plane
evidence commits in every interval too. Recovery must pass the end-of-burst `staged` journal
position and its final five snapshots must each show at most 32 combined intake items, pending
frames and plane reservations. These fixed limits do not grow with configured queue capacities.
Missing, late, non-durable or malformed snapshots, any audit drop/commit error, stopped traffic,
failed response/body assertion or capacity refusal fail the run. `durable` here means journal
backing is active (the scenario uses the real memory store), not persistence across restart.

### Audit pressure on a dedicated ARM64 host

Before training, `pressure.py` starts one ordinary release gateway and one loopback OpenAI mock.
The memory store keeps the journal active. Traffic continues at 100 requests/s for 109 seconds.
After 15 seconds, 256 keep-alive clients offer a further 80,000 requests/s for 64 seconds.
The central 60 seconds are fixed in advance. Each must have at least 75,000 successful, checked
body completions. Scheduled arrivals and late completions cannot fill a missed window.
Every five seconds in the same minute must have at least 375,000 newly acknowledged successful
request records. The counter excludes stamps, controls, admin operations and unsuccessful requests.

The two guard seconds at each end still count for errors and request accounting. Recovery lasts
30 seconds under continuing traffic. A failed response, missing evidence, drop, failed commit,
missed end watermark, or backlog above 32 in the last five samples fails the run. The sanitized
receipt records the binary and source, response completions, commit progress, queue depth and
errors. This is a writer-capacity test. The scored four-core comparison and instrumented PGO
and BOLT workloads have separate qualification requirements.

It is one of the two dev perf tools (owner decision 121): `busbar-plugin-bench` measures one plugin
alone; this measures the product. The onthebench engine stays the source of the website numbers.

## Run

From this directory (it is its own Cargo workspace, outside the product lock):

```sh
cargo run -p busbar-system-hammer --release -- --bin <path/to/busbar> --suite default
cargo run -p busbar-system-hammer --release -- --bin <busbar> --scenario llm-openai-openai --long
cargo run -p busbar-system-hammer --release -- --list
cargo run -p busbar-system-hammer --release -- selftest --concurrency 128
```

- `--suite default` (per commit, short windows: 1 s warmup, 3 s load, 1 s settle), `full` (adds
  the 72-case dialect matrix, h2c/open-loop and the webhook export), `prove`, `stores`, `planes`.
- `--long`: 5 s warmup, 60 s load, 30 s post-load settle, 10 s idle.
- `--plugins-dir <dir>`: tarballs for scenarios that load dynamic plugins (sqlite, postgres,
  valkey, mysql stores, vault, webrequest). They load under `plugins.trust.allow_unsigned`, so
  unsigned dev packs (`busbar-plugin-pack pack --allow-unsigned`) work. Without the tarball the
  scenario is reported `SKIPPED`, never silently dropped.
- Store scenarios start their database with `docker run` (published on a random loopback port; the licensed stores take the plugin licence from the host env `BUSBAR_TEST_LICENCE_KEY`)
  and remove it afterwards.
- `--busbar-sha <sha>`: the source commit when the binary's `--build-info` cannot say (local
  builds print `source-commit=unverified`).

Each run prints a plain-text table and writes `hammer-<time>-<version>-<sha>-<pid>-<sequence>.json` and `.txt`
under `--out` (default `./hammer-reports`): git sha, `--build-info` (incl. `pgo=`), binary sha256,
host (CPU model, cores, load average), the driver ceiling, and every case with its per-second
throughput windows. Both reports are staged before publication; fresh names preserve prior runs, and a failed second publication rolls back the first file.

## Pieces

| module | what |
|---|---|
| `driver` | HTTP/1.1 keep-alive and h2c clients; closed loop (N in flight) and open loop (fixed rate, latency from the scheduled start, no coordinated omission); warmup; HDR histograms; per-second windows; errors by status |
| `mock` | one hyper server (h1 + h2c, plaintext and TLS listeners) on its own runtime. Every far end but the six dialects is data, `far-ends.yaml` (counter, scenario variables, routes, reply: fixed, count, rpc, signed): the six LLM dialects whole/streamed/tool-call (shapes of the oracle mock that `tests/upgrade` vendors), MCP server, A2A agent (JWS-signed card), OAuth/OIDC IdP token endpoint, Vault KV v2, OTLP and webhook sinks, webrequest sidecar, decisions (jev/nanojev), streams session mint |
| `gateway` | boots the binary (work dir, `config.yaml`, `providers.yaml`, `signing.key`, admin token, listener ports held until spawn), waits for `/healthz` from a listener the child itself owns; the shape of the upgrade harness's `Gateway::boot`, to be replaced by it when that lands |
| `procstat` | process CPU time and RSS on Linux (`/proc`) and macOS (`proc_pidinfo`); listening-socket ownership (`/proc`, `lsof`) |
| `scenario` | the data files: `scenarios/*.yaml` (config + setup + cases, or a `matrix`), `scenarios/suites.yaml` |

## Scenario files

```yaml
name: plane-mcp            # = file name
group: planes
config: |                  # busbar 1.6 config (first key `config_version: 1`); {LISTEN} {ADMIN} {MOCK} {WORK} ... are filled in
  ...
config_1_5: |              # optional: the 1.5.x grammar; without it a 1.5 binary SKIPs
providers: |               # providers.yaml
plugins: [busbar-store-sqlite]   # dynamic plugin tarballs needed from --plugins-dir
docker: [{ var: PG_PORT, image: "postgres:16", port: 5432, ... }]
docker:                    # one entry per service; the extras below serve TLS and init-heavy databases
  - var: MG_PORT           # {MG_PORT} = the published loopback port; {MG_CONTAINER} is the container name
    image: "mongo:7.0.48@sha256:..."
    port: 27017
    same_port: true        # publish on the SAME port the hammer reserves (a replica set names its members by address); args can use {MG_PORT}
    opts: ["--platform", "linux/amd64", "--memory", "3g", "-v", "{WORK}/x:/tls:ro"]   # docker run options before the image
    pre: ["..."]           # sh -c in the work dir BEFORE the container starts (a generated CA and certificate)
    init: ["..."]          # sh -c once ready (docker exec {<VAR>_CONTAINER} ... creates the database, user, replica set)
    capture_json: { CA_JSON: "cat {WORK}/x/ca.pem" }   # stdout saved JSON-escaped (quotes included) as {CA_JSON}
    cleanup: ["..."]       # sh -c when the scenario ends, before the container is removed (also if it never got ready); may use {<VAR>_CONTAINER}, not a port docker chose
    timeout_secs: 900      # pull+start, readiness and each command (default 90)
setup:                     # mint_key (+ issue: [sigv4], save_issued), hosted_login, audience_token, http (save fields), rsa_service_account, sleep_ms
  - mint_key: { as: KEY, group: bench, allow: [pools] }   # allowed_pools: ["*"]; `audience:` binds it to a plane
cases:                     # each measured separately against the same booted gateway
  - name: tools/call
    shape: { closed: 32 }  # or { open: 500, connections: 64 }
    proto: h1              # or h2c
    requests: [{ path: /mcp, headers: {...}, body: '...', contains: "ping: hammer", weight: 1 }]
                               # a request may add `sign: { aws_v4: {access_key, secret_key, region, service} }` or `sign: { signed_delivery: {secret, signature_header} }`: signed afresh on every send (src/sign.rs)
    direct: { listener: mock, path: /mcp, body: '...' }    # the upstream request, for added latency
    background: { shape: {...}, requests: [...] }          # e.g. admin ops under load
matrix:                    # generated shaped cases: ingress x egress x stream x pad x function_call
  - { ingress: [openai, anthropic], egress: [openai], stream: [false, true], key: "{KEY}" }
```

No credential is written in a scenario or in `far-ends.yaml`; each run draws its own.
`{RANDOM_AWS_ACCESS_KEY_ID}` and `{RANDOM_AWS_SECRET_KEY}` are an AWS-format key id and secret
(the Bedrock upstream key, the AWS Secrets Manager static keys, the unknown sigv4 signer),
`{RANDOM_KEY_B64}` is a 32-byte webhook secret, and a scenario's `jwt:` block mints its IdP keys
and tokens (src/idp_tokens.rs). A test (`no_secret_shaped_literal_is_in_the_hammer_tree`) refuses
any credential-shaped literal in the tree.

## Known gaps

- Inbound OIDC/JWT (`busbar-auth-oidc`, `-entra`, `-google-workspace`) trains on RS256 tokens minted per
  run: a scenario's `jwt:` block draws the key and signs its tokens, and the mock serves that run's key set
  at the issuer's JWKS route (the key set in far-ends.yaml is only a placeholder that each run replaces;
  issuer `https://idp.example.com`, never fetched: `jwks_url` and the login endpoints are named, so no
  discovery runs). The mock serves its far ends over TLS too
  (`{MOCK_TLS}`, a self-signed leaf pinned by `{MOCK_SPKI}`); the `auth` scenario covers OAuth client
  credentials and JWT bearer on the egress side.
- The fixed vendor hosts (`busbar-auth-entra`: login.microsoftonline.com, graph.microsoft.com; `busbar-auth-google-workspace`: www.googleapis.com, oauth2.googleapis.com, admin.googleapis.com) have no host setting, by design. The scenarios (`auth-entra-*`, `auth-google-workspace-*`) reach them through the engine's own egress path: `HTTPS_PROXY={MOCK_PROXY}` (the mock's CONNECT proxy, which ends every tunnel at the CA-rooted TLS listener whose leaf names those hosts), `outbound.proxy_resolution: proxy`, and the mock CA (`{MOCK_CA_ROOT_PEM_JSON}`) in `outbound.tls.trust_anchors`. They read the example-private licence from the gateway's env `BUSBAR_PLUGIN_LICENCE`.
- `request-log-webhook` only dials `https` public hosts: `export-webhook` (suite `full`) measures the sink on the request path but nothing is delivered to the mock.
- `stub-plugins` is the core floor (open auth, memory store, no hooks/exports, instant upstream,
  plus `/healthz`): core's neutral stub plane refuses every data op today.
- The driver and mocks share the host with the gateway; every report carries the driver ceiling
  (echo) and the hammer's own CPU per request so a driver-bound number is visible.
