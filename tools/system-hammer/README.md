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
