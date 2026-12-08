# `testing/conformance/cases.toml`: format `busbar.conformance.cases/1`

The data a plugin repository hands the engine's conformance runner. Nothing in it is code. The runner
(`busbar-plugin-conformance`, engine crate `crates/busbar-plugin-conformance`) admits the plugin's built library
through the engine's own loader and drives it with the engine's own kind suites, using the values below. This file
is the reference for the format; the parser is `src/cases.rs` and `src/cases_more.rs`, the runner `src/run.rs` and
`src/scenario.rs`.

## Usage

```
busbar-plugin-conformance --image target/release/libbusbar_secret_env.dylib --kind secret \
                          --cases testing/conformance/cases.toml --out target/conformance/kind
```

| flag | |
|---|---|
| `--image` | required: the plugin's built library (`.so`, `.dylib`) |
| `--kind` | required: `store`, `secret`, `auth`, `hook`, `export`, `plane` or `transport` |
| `--cases` | required: the cases file |
| `--out` | required: a directory (created if absent) that receives `verdict.json` and `report.txt` |
| `--wipe-proved-elsewhere` | optional switch, no value; off Linux only: defers every wipe observation to the Linux leg (see "the wipe proof"). Refused on Linux |

A flag may be written `--flag value` or `--flag=value`; giving one twice, an unknown flag or a missing value is a
usage error. `--wipe-proved-elsewhere` takes no value. `-h` / `--help` prints the usage line and exits 0.
(`--case <id>` is internal: the parent re-runs itself once per case.)

Exit codes:

- **0**: every case passed and the kind suite was met (below).
- **1**: a case failed or was not run, or the cases file is wrong (unreadable, not TOML, an unknown key, a format or
  kind mismatch, `--kind` not a plugin kind), or the kind suite was not met; or
  `--wipe-proved-elsewhere` was given on Linux (the usage is printed, nothing runs, no verdict is written).
- **2**: called wrongly (usage), or `--out` cannot be created or written.

`verdict.json` is `busbar.conformance.verdict/1` with suite id `kind-<kind>`, `status` `pass` or `fail`, `armed`
true, `standard` `busbar plugin <kind> kind suite`, `spec_version` the cases format, a `reason`, and the run's
facts:

| field | |
|---|---|
| `host_os` | the OS the runner ran on (`linux`, `macos`, ...) |
| `wipe_proved_elsewhere` | `true` when `--wipe-proved-elsewhere` was given, else `false`. A `true` verdict proves no wipe observation: CI pairs it with a Linux verdict for the same image commit |
| `deferred` | one `{ "case": "<id>", "observation": "wipe", "reason": "deferred: proved on the Linux leg" }` per case whose wipe observation the switch deferred; `[]` without it |

`report.txt` has one block per case: its status (`PASS`, `FAIL`, `NOT RUN`), id, name and duration, then the case's
output (the tail, 16 KiB at most) with each `{env:NAME}` value replaced by its token. A case whose wipe observation
`--wipe-proved-elsewhere` deferred carries the line `wipe: deferred: proved on the Linux leg`.
A failing case's output is the suite's assertion message, or the expectation that did not hold.

Each case runs in its own child process of the runner, so a panic, abort or hang in one never takes another with
it. The per-case budget is `timeout_s`; a case that overruns is killed and fails.

## Parsing rules

The parser is strict. An unknown key anywhere is an error that names its path (`open[2].setings: unknown key`), so
a typo never passes silently. A table or key of the wrong TOML type is an error at its path. Integers must be
non-negative where a count, code, mask or tag is read.

Every `{env:` token anywhere in the file text (a comment included) is checked as described under "Job values" before
the file is parsed.

### Value conventions

- **settings** (`settings`, `bag`, `migrate.expect.settled.config`): a TOML table or any non-string value is
  rendered as JSON, keys in file order. A **string** is used as the JSON text verbatim, so a malformed bag can be
  stated (`settings = "{ not json"`). Absent means `{}`. A float must be finite.
- **bytes** (`value`, `body`, `reference`, `key`, `identity`, `password`, `input` pieces, `lines`, `contents`, ...):
  a string is its UTF-8 bytes; `{ hex = "00 ff 10" }` is hex (whitespace ignored); `{ json = <value> }` is that
  value rendered as JSON (`{ json = { name = "db" } }` is the bytes `{"name":"db"}`). A table with both, neither
  or any other key is an error. Absent bytes are empty.
- **codes** (`code`, `rejected`, `refused`, `failed`): an integer, or a name: `R_UNSUPPORTED` `R_INVALID`
  `R_NOT_FOUND` `R_DENIED` `R_CONFIG` `R_CONFLICT` `R_AUTH_REQUIRED` `R_BAD_CREDENTIAL` `R_EXPIRED`
  `R_RATE_LIMITED` `R_BUDGET` `R_NO_ROUTE` `R_POLICY` `R_CONNECT_REQUIRED` `R_REPLAYED` `R_NOT_TRUSTED` `R_VERSION`,
  `F_UNAVAILABLE` `F_TIMEOUT` `F_PROTOCOL` `F_INTERNAL` `F_LIMIT` `F_BUSY` `F_UPSTREAM`, the auth verdicts
  `NOT_MINE` `BAD_CREDENTIAL` `EXPIRED` `SECURITY_CHECK` `KEYS_STALE`, and `OK` (0). Any other name is an error.
- **pairs** (`headers`, `fields`, `query` in a redirect expectation): `[["name", <bytes>], ...]`; each pair has
  exactly two elements.
- **text substitutions**: see `{canary}`, `{file:<name>}` / `{dir}`, `{env:NAME}` and `{instance}` / `{instance_index}` below, and `{jwt:<name>}` / `{jwks:<keys>}` under `[[jwt]]`.

## Top level

| key | | meaning |
|---|---|---|
| `format` | required | `"busbar.conformance.cases/1"` |
| `kind` | optional | must equal `--kind` when stated |
| `timeout_s` | optional | per-case budget in seconds, 1..=86400, default 300 |
| `[image]` | optional | `former_names`, `deployment` (below) |
| `[describe]` | optional | facts the admitted image must state (below) |
| `[source]` | optional | the R131 source scan (below) |
| `[[files]]` | any number | file fixtures (below) |
| `[[jwt]]` | any number | bearer tokens minted for the run, and the JWKS that verifies them (below) |
| `[[open]]` | any number | one settings fixture and the outcome core must see |
| `[[<kind>]]` | at least one | one run of the kind's suite; only the `--kind`'s array is allowed (a login-only auth image: below) |
| `[[migrate]]` | any number | one run of the migration suite (any kind) |
| `[[deliver]]` | any number | export kind only |
| `[[login]]` | any number | auth kind only |
| `[[resolve]]` | any number | secret kind only |
| `[[echo]]` | any number | transport kind only |

A `[[deliver]]`, `[[login]]`, `[[resolve]]` or `[[echo]]` in a file for another kind, or a `[[<other kind>]]` array
for a kind other than `--kind`, is an error naming that key.

### Case order and ids

Cases run in this order, each in its own process, with these ids: `admit`, `scan` (only with `[source]`),
`describe` (only with `[describe]`), `open.N`, `suite.N` (or `login-only`, below), `migrate.N`, `deliver.N`,
`login.N`, `echo.N`, `resolve.N`. `N` is the position in the file. If `admit` fails nothing else runs: every other
case is reported `NOT RUN` and the run fails.

`admit` is always present. It runs the loader's own `admit` over the image: stamp scan, core and kind fingerprints
and contract numbers, kind revision, manifest match, staging, `dlopen`, header bounds, and `former_names`. Then it
admits the image into a registry (describe, name checks, error book). Every case also requires the image's stamped
kind to equal `--kind`. Trust is "this image": the runner signs a manifest for exactly these bytes with a key it
makes for the run (publisher `busbar-plugin-conformance`) and trusts that key for this plugin name only. Nothing
else is waived.

The run passes only when no case failed, none was not run, at least one passed, and the kind suite was met.

### The kind suite is required

Every file must meet its kind suite; there is no exemption. A file meets it with a `[[<kind>]]` case, with one
exception for login-only auth images:

- An auth file with no `[[auth]]` case runs the case `login-only` in the suite slot (after `open.N`, where
  `suite.N` would be). It admits the image and reads the methods word of its describe, as core reads it: it passes
  only when the image declares login (`M_LOGIN`) and no verify (neither `M_VERIFY` nor `M_VERIFY_IO`). An image that
  declares verify fails it ("the image declares verify ... state an [[auth]] case").
- Such a file must also hold at least one `[[login]]` case that completes a login: a step that expects an identity
  (`expect = { subject = "..." }`) or a grant (`expect = "grant"`). That case runs like any other and must pass.
  With none, the run fails ("no [[login]] case completes a login").
- On a pass, the verdict's reason and the report carry a note that the `[[login]]` cases stood for the auth suite.

Any other file with no `[[<kind>]]` case fails the run ("the cases file states no [[<kind>]] case").

## `[image]`

| key | meaning |
|---|---|
| `former_names = ["word", ...]` | the header's `former_names` words; the first is the alias word (what `plugin!(..., former_names: "...")` states). The runner signs a manifest carrying them, and admission refuses an image whose header states other words. Absent: the alias is the plugin's own name and no words are stated. |
| `deployment` | the host's deployment id, exactly 16 bytes: a 16-byte string, or `{ hex = "...32 hex digits..." }`. It is stamped into the host before any call in every case, as a booted core does (export sinks that answer BUSY until it is stamped). Any other length is an error. |

## `[describe]`

| key | meaning |
|---|---|
| `name` | the stamp's plugin name (identity) |
| `version` | the stamp's version |
| `schema` | `true`/`false`: the describe states (or does not state) a D_SCHEMA |
| `methods` | integer bit mask that must all be set in the describe's methods word |
| `facts` | integer bit mask that must all be set in the describe's facts word |
| `[[describe.items]]` | `tag = <u16>`, optional `body = <bytes>`: an item with that tag (and exactly that body, when stated) is present |
| `exact` | `true`: a stated `methods` / `facts` must equal the describe's word exactly, and the describe may state no item beyond those in `items` (an `items` entry with a `body` matches only that body). Default `false`. |
| `absent_items` | `[tag, ...]` (each u16): none of these tags may be stated |

Every mismatch found is reported in one failure.

## `[source]`

```toml
[source]
dir = "../.."      # the repository (or crate) root, relative to this cases file's directory; must hold a Cargo.toml
```

Case `scan`: the engine's R131 scan (`busbar_contract::abi_scan`) over every test-reachable file under `dir`
(`tests/`, `benches/`, `examples/`, and modules reached only under `cfg(test)` or `feature = "test-support"`). Any
`unsafe` token or raw back door fails the case, listing file and line. A `dir` without a `Cargo.toml` fails the
case. The path is joined to the directory that holds the cases file, so it resolves from the repository checkout.

## `[[files]]`

```toml
[[files]]
name = "secret.txt"
contents = "{canary}\n"        # bytes
```

Per case, the runner writes each file into a fresh scratch directory (under the OS temp directory, removed when the
case ends) before the image is admitted. `name` is a plain file name: non-empty, no `/` or `\`, not starting with
`.`. In `settings`, `migrate` `bag`, and `[[resolve]]` `reference` / expected `value`, `{file:<name>}` is replaced by
the file's path and `{dir}` by the scratch directory. Files exist for every kind and every case.

## `[[open]]`

| key | | meaning |
|---|---|---|
| `name` | required | the case's name in the report |
| `settings` | | the bag (default `{}`) |
| `instance` | | instance name (default `conformance`) |
| `call` | | `check` (DRY_RUN, `--validate`), `open`, or `both` (default: check, then open) |
| `expect` | required | `ok`, `config` (the plugin refused the settings), `failed` (the plugin failed the open), `refused` (core refused: the registry or describe; a binder refusal of the settings is `config` with `code = "R_CONFIG"`) |
| `code` | config/failed only | the plugin's code |
| `text` | any but `ok` | a substring of the answer's text (for `refused`, of core's refusal text) |
| `error` | config/failed only | the plugin's declared error code, `BUSBAR-<plugin>-<nnnn>` |
| `field` | refused only | core's refusal field (e.g. `config`, `schema`) |
| `[open.needs]` | | scripted Needs (below) |
| `observe` | | what core saw (below) |
| `port` | | facts of the opened port (below) |

With `call = "both"` each call is judged against the same expectation. A key that does not apply to the stated
`expect` is an error.

`port` needs `call = "open"` or `"both"`:

- `streams = <mask>`: an export port's stream mask, exactly (`1 << STREAM_*`).
- `cred_headers = ["authorization"]`: an auth port's credential header names, exactly, in order.

A `port` fact stated for another kind's port fails.

## `[<kind>.needs]`, `[open.needs]`, `[migrate.needs]`, ...: what core's Needs answer

`needs` is accepted on `[[open]]`, `[[migrate]]`, `[[deliver]]`, `[[login]]`, `[[resolve]]` and on every `[[<kind>]]`
suite case except `[[transport]]` (the transport suite scripts its conns in its cases).

| key | meaning |
|---|---|
| `scrubbing = true` | custody registers every resolved secret for scrubbing before handing it over |
| `secrets = [{ pointer = "/token", value = <bytes> }]` | the value custody resolves for the secret the settings hold at that JSON pointer (D_SECRET_PATH), or the value written at a D_REF_PATH reference. `{canary}` and `{env:NAME}` are replaced in the value. |
| `fetch = [{ method = "GET", url = "...", status = 200, headers = [[n, v]], body = <bytes> }]` | one FETCH answer each, matched by method (default `GET`) and URL, used once, in order. `status` is required. `{canary}` and `{env:NAME}` are replaced in `body`. |
| `conns = [{ dest = "host:port", script = [{ expect = <bytes> }, { reply = <bytes> }, { eof = true }, { reset = true }] }]` | one scripted connection per OPEN to `dest` (or `unix:<path>`). Each step table holds exactly one of `expect`, `reply`, `eof`, `reset`; `eof` and `reset` are `true` or absent. |
| `deny = ["host"]` | every OPEN/FETCH to that host is Denied |
| `grants = [{ subject, grant }]`, `rendezvous = [{ offer, answer }]`, `issued = [{ kind, id, value }]`, `channels = [{ upstream, key, script }]`, `trust = [{ party, item, verdict }]` | kernel answers for plane and auth intents (`value` is bytes, `verdict` an integer, `script` as in `conns`) |
| `records = [{ instance, key, value, plugin? }]` | RECORD rows present before the case (`plugin` defaults to the image's name) |
| `park = { method, url }` | one FETCH that never answers (below); `[[deliver]]` and `[[login]]` only |
| `fetch_live = ["https://127.0.0.1:8200"]` | the loopback origins whose FETCHes go to the real server (below); `{env:NAME}` is replaced |
| `[...needs.sockets]` | real loopback socket targets (below) |

### `sockets`: transport targets for database stores and network clients

```toml
[store.needs.sockets]
limits = { connect_ms = 2000, io_ms = 5000, live = 4, idle = 2, idle_lifetime_ms = 30000, read = 65536 }
targets = [
  { instance = "store-info", addr = "127.0.0.1:5432" },
  { instance = "store-tls", addr = "127.0.0.1:6380", tls = { server_name = "localhost", alpn = ["redis"], roots_pem = "-----BEGIN CERTIFICATE-----..." } },
]
```

`limits` is required and states all six keys; each must be non-zero. `targets` each state `instance` and `addr`
(a `SocketAddr`); an address must be loopback with a non-zero port, and a target may not be repeated. `tls` takes
`server_name` (required), `alpn` (optional list), exactly one of `trust_pointer` (a bound D_TRUST_PATH anchor) or
`roots_pem`, and optional `client_pointer` (a bound client identity). A socket target and a `conns` script may not
name the same address.

### `fetch_live`: FETCHes to a live service

```toml
[[secret]]
name = "a KV v2 read from the service leg, its private CA bound"
settings = { addr = "{env:BUSBAR_TEST_VAULT_ADDR}", token = { module = "fixture-source", settings = { name = "t" } }, ca_cert_pem = "{env:BUSBAR_TEST_VAULT_CA_PEM}" }
known = [{ reference = { json = { path = "secret/data/busbar-conformance#api_key" } }, value = "..." }]
absent = [{ json = { path = "secret/data/busbar-suite-no-such-secret#api_key" } }]
[secret.needs]
secrets = [{ pointer = "/token", value = "{env:BUSBAR_TEST_VAULT_TOKEN}" }]
fetch_live = ["{env:BUSBAR_TEST_VAULT_ADDR}"]
```

Each origin is `http://` or `https://`, a loopback IP literal and its port (`https://127.0.0.1:8200`, `http://[::1]:8200/`),
stated once; anything else (a host name, another address, no port, a path) fails the case naming `needs.fetch_live`.
A FETCH whose URL has one of these origins (same scheme, address and port) leaves the test host for the real server
through the engine's own FETCH transport (busbar-core-connector): its one-connection HTTP exchange (no redirect
followed, no credential added, no retry, core's header and body caps, the call's deadline) and its TLS client, which
trusts the bundled public roots, or, when the plugin names a `$trust` handle, only the anchor bound for it. That
anchor is read from the settings' PEM at the D_TRUST_PATH by the kernel's own reader when the settings are bound, so a
PEM core refuses fails the open (`R_CONFIG`, "is not PEM certificates"). The one route admitted is the origin's own
address (it stands in for the destination guard's judgement of a service leg's loopback port); the class rules core
holds a FETCH to still apply, and a client certificate is not carried. Every live FETCH is in `observe.fetches` and
`observe.seen` like a scripted one. Every other FETCH stays scripted; a `fetch` or `park` on a live origin fails the
case (a URL is live or scripted, never both). Secrets for a live case belong in the job (`{env:..}` in
`needs.secrets`), not in the file. A FETCH to a live origin passes core's transport gate first: `http://` needs the
instance's `accept: plaintext`, as in core.

### `park`: cancelled at a parked FETCH

```toml
[[login]]
name = "cancelling the token exchange wipes the callback and form owners"
settings = { client_id = "client", client_secret = { name = "gh" } }
needs.secrets = [{ pointer = "/client_secret", value = "{canary}" }]
needs.park = { method = "POST", url = "https://github.com/login/oauth/access_token" }
observe = { wipe = true }

[[login.steps]]
begin = { redirect_uri = "https://app.test/callback" }
expect = { redirect = { present = ["state"] } }

[[login.steps]]
complete = { callback_query = "code=c1&state=conformance-state", redirect_uri = "https://app.test/callback" }
expect = "cancelled"
```

`needs.park = { method (default GET), url }`: that FETCH, after any scripted ones for the same method and URL, never
answers. A step with `expect = "cancelled"` (`[[deliver]]` and `[[login]]` steps only) is driven until it reaches the
parked FETCH and is then dropped through the loader's real cancellation path (`cancel_at_fetch`). The step fails
unless the call entered the parked FETCH and was cancelled there; a `"cancelled"` step with no `needs.park`
fails, and `needs.park` on any other kind of case fails. With `observe.wipe` it proves a cancelled call wipes what it
held. The request it made is in `observe.fetches` like any other.

## `[[migrate]]` (any kind)

| key | | meaning |
|---|---|---|
| `name` | required | report name |
| `bag` | | the older settings (default `{}`) |
| `purpose` | | `convert-unstamped` (default) or `canonical` |
| `legacy` | | `["/pointer", ...]`: 1.5.5 values at D_SECRET_PATH pointers the migration marker names |
| `expect` | required | exactly one of `{ settled = { config = <settings>?, core_cfg = [{ section = <u32>, name = "...", value = <bytes> }] } }` or `{ refused = <code> }`. `config` absent: settings unchanged. |
| `[migrate.needs]` | | scripted Needs |
| `observe` | | `{ wipe = true }` only |

The suite then re-opens the settled CONFIG (it must be a fixed point) and requires data marked newer than the
plugin to be refused R_VERSION. The migration runs with the harness's default instance limits.

## The kind suites: one example each

The auth and export examples are the engine's own reference images (they run in the runner's CI test). In the
others the settings keys and values are illustrative: state your plugin's own.

Every `[[<kind>]]` case takes `name` (required), `settings` (default `{}`), `observe` (`{ wipe = true }` only: the
suite owns its harness) and, except for transport, `needs`. Each key below is in addition.

### store

```toml
format = "busbar.conformance.cases/1"
kind = "store"

[image]
former_names = ["memory"]

[describe]
name = "busbar-store-memory"

[[open]]
name = "a negative capacity is refused"
settings = { max_entries = -1 }
expect = "config"
code = "R_CONFIG"
text = "max_entries"

[[store]]
name = "empty dataset per instance"
# `{instance}` in the settings is replaced by each opened instance's name (a file-backed store writes it into its path),
# `{instance_index}` by its ordinal in the suite's open order, from 1 for the check, never 0 (stores sharing one server isolate by it).
settings = { path = "target/conformance/{instance}.db" }
```

The store suite: C-STORE-INFO (cached info, clock authority), the persistence conformance slot-row cases (commit,
read, scan, predicates, atomic commit when FB_ATOMIC_COMMIT), C13, C20; every case opens a fresh instance. The store
suite alone replaces `{instance}` and `{instance_index}`; other cases and kinds do not.

### secret

```toml
format = "busbar.conformance.cases/1"
kind = "secret"

[image]
former_names = ["env"]

[[secret]]
name = "environment prefix"
settings = { prefix = "CONFORMANCE_" }
known = [{ reference = { json = { name = "db" } }, value = "s3cret" }]
absent = [{ json = { name = "nothing-by-this-name" } }]   # at least one, well-formed for this plugin
```

`known = [{ reference = <bytes>, value = <bytes> }]` and `absent = [<bytes>]`; `absent` must hold at least one
reference. The secret suite: check/open, every `known` resolves to its value repeatedly and concurrently, every
`absent` is REFUSED R_NOT_FOUND, malformed references are R_INVALID, no secret value in refusal texts or logs, no
network on a resolve the plugin can answer locally. (A reference that does not start with `{` is wrapped as
`{"name": ..}`.)

### auth

```toml
format = "busbar.conformance.cases/1"
kind = "auth"

[image]
former_names = ["ref-auth"]

[[auth]]
name = "hmac over parts"
settings = { key = "Jefe", subject = "reference-caller" }

[[auth.cases]]
method = "POST"                     # defaults: GET, "/", "", authority "example", now_s 1000
path = "/hook"
headers = [["x-ref-id", "what do ya want "], ["x-ref-signature", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"]]
body = "for nothing?"
expect = { subject = "reference-caller" }

[[auth.cases]]
headers = [["x-ref-id", "what do ya want "]]
expect = "not-mine"
```

Request fields of an `[[auth.cases]]`: `method` (`GET`), `path` (`/`), `query` (empty), `authority` (`example`),
`headers`, `peer` (empty), `tls_peer_cert` (bytes, empty), `body`, `now_s` (1000). `expect` is required:
`"not-mine"`, `"keys-stale"`, `{ subject = "..." }`, `{ subject = "...", replay = { key = <bytes>, ttl_s = n } }`,
`{ rejected = <code> }`, `{ issued_wanted = "id" }` (raw one-call ISSUED_WANTED), or
`{ responded = { status = 200, fields = [["name", <bytes>]] } }` (a responder image; `status` optional). A table
states one of `subject`, `rejected`, `issued_wanted`, `responded`; `replay` goes with `subject`.

An auth suite on migrated settings states `migrate = { bag = ..., purpose = ..., legacy = [...], expect = { settled = {...} } }`
instead of `settings` (stating both is an error); the suite runs on the settings the bag settles to.

### hook

```toml
format = "busbar.conformance.cases/1"
kind = "hook"

[[hook]]
name = "default ranking"
settings = { weights = { latency = 1 } }
```

The hook suite: describe (members, projections), open/refuse, every declared member over sample candidates,
messages carry no plugin error code.

### export

```toml
format = "busbar.conformance.cases/1"
kind = "export"

[image]
former_names = ["ref-export"]

[[export]]
name = "the reference sink"
# optional: lines = [<bytes>, ...] (at least one): the batch the suite delivers
```

The export suite: junk settings refused, never faulted; every declared stream delivered and counted; confirm and
render where declared. Its batch is the one line `{"suite":"line"}` unless the case states `lines`; the first record
stream must take it. A sink that takes only some lines states them: a content-only sink (STREAM_CONTENT alone) refuses
any line that is not a `busbar.content.v1` line, so its case supplies content lines.

### plane

```toml
format = "busbar.conformance.cases/1"
kind = "plane"

[[plane]]
name = "one upstream exchange"
settings = { upstream = "https://api.example.test" }

[[plane.cases]]
route = 0                       # defaults: 0, flags 0, auth 0, GET, "/", request_id 1
method = "POST"
path = "/v1/answer"
headers = [["content-type", "application/json"]]
body = '{"q":1}'
upstream = [["HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n", '{"ok":true}']]   # pieces per scripted exchange
lookups = [["key", "value"]]    # records present before the request
status = 200                    # required: the status core must answer
```

Other request fields: `query` (empty), `identity` (bytes: ID_* records), `carrier` (0), `work` (empty),
`ticket_record` (bytes). `upstream` is an array of exchanges, each an array of byte pieces; `lookups` an array of
`[key, value]` pairs.

### transport

```toml
format = "busbar.conformance.cases/1"
kind = "transport"

[[transport]]
name = "client stream"
settings = {}

[[transport.cases]]
role = "client"                 # required: "client", "server", or the number
alpn = "h2"
input = [{ hex = "000000040000000000" }]
streams = 1                     # streams the suite must see (default 0)
# optional: flags = "upgraded" (CONN_UPGRADED, a server conn adopted from an UPGRADE) or a number, head = <bytes> (the
# adopted head records), leftover = <bytes>, dial_head = <bytes> (a client's own E_HEAD records)
```

A transport suite takes no `needs` (its conns are scripted by the cases). `{canary}` and `{env:NAME}` in an `input`
piece are replaced.

## `[[deliver]]` (export)

```toml
[[deliver]]
name = "two lines, two exact POSTs"
settings = { url = "https://hooks.example/ingest" }
needs.secrets = [{ pointer = "/auth_header/value", value = "tok-123" }]
needs.fetch = [
  { method = "POST", url = "https://hooks.example/ingest", status = 200 },
  { method = "POST", url = "https://hooks.example/ingest", status = 200 },
]

[[deliver.steps]]
stream = 1                     # required: STREAM_LOGS
delivery = 41                  # default 1; also the call's request id
attempt = 1                    # default 1
lines = ['{"a":1}', '{"b":"two"}']
expect = { acked = 2 }         # or { acked = N, custody = <level> }, { append = N, dest = D },
                               #    { refused = <code>, text = "..." }, { failed = <code>, text = "..." }, "cancelled"

[[deliver.observe.fetches]]
method = "POST"
url = "https://hooks.example/ingest"
headers = [["authorization", "Basic dXNlcjpwQHNz"], ["content-type", "application/json"], ["idempotency-key", "b2bd...-0000000000000029-0"]]
body = '{"a":1}'
```

Keys: `name`, `instance` (default `conformance`), `settings`, `needs`, `steps` (at least one), `observe`. The export
instance is opened once; steps run in order on it. `expect` is required: `{ acked = N }` with optional `custody`,
`{ append = N }` with optional `dest`, `{ refused = <code> }`, `{ failed = <code> }` (these take `text`, a substring of
the answer's text, and `failed` takes the outage facts below), or `"cancelled"`. A retryable answer is
`{ failed = "F_UPSTREAM" }` / `{ failed = "F_BUSY" }`.

## `[[login]]` (auth)

```toml
[[login]]
name = "PKCE login"
settings = { client_id = "client", client_secret = { name = "gh" } }
needs.secrets = [{ pointer = "/client_secret", value = "s3cret" }]
needs.fetch = [
  { method = "POST", url = "https://github.com/login/oauth/access_token", status = 200, body = '{"access_token":"t"}' },
  { method = "GET", url = "https://api.github.com/user", status = 200, body = '{"login":"ada","id":1}' },
]
pkce = true                    # S256(code_verifier sent in a FETCH body) == the redirect's code_challenge

[[login.steps]]
begin = { redirect_uri = "https://app.test/callback", state_key = "k1", nonce = "n1" }   # return_to, connect, scope optional
expect = { redirect = { prefix = "https://github.com/login/oauth/authorize", query = [["client_id", "client"]], present = ["code_challenge", "state"], absent = ["client_secret"] } }

[[login.steps]]
complete = { callback_query = "code=c1&state=k1", redirect_uri = "https://app.test/callback", nonce = "n1" }
# `state` omitted = the STATE the previous redirect answered (core seals it and hands it back); state = <bytes> forges one
expect = { subject = "ada" }   # or { refused = "SECURITY_CHECK" }, { failed = "F_UNAVAILABLE" }, "grant", "cancelled"

[login.observe]
seen = [{ op = "fetch", dest = "https://github.com/login/oauth/access_token" }, { op = "fetch", dest = "https://api.github.com/user" }]
```

Keys: `name`, `instance` (default `conformance`), `settings`, `needs`, `steps` (at least one), `pkce` (default false),
`observe`. The auth instance is opened once; each step runs in order. A step holds exactly one action, plus `expect`
(required):

- `begin = { redirect_uri (required), return_to ("/"), state_key ("conformance-state"), nonce ("conformance-nonce"), connect, scope }`
- `complete = { callback_query (required), redirect_uri (required), state, nonce ("conformance-nonce"), connect }`.
  With no `state`, the step uses the STATE the last redirect answer returned; with none yet it fails.
- `credential = { username (required), password (bytes, empty) }`: the CREDENTIAL step.

`expect`: `"grant"`, `"cancelled"`, `{ subject = "..." }`, `{ refused = <code>, text? }`, `{ failed = <code>, text?, ...outage facts }`,
or `{ redirect = { prefix, query, present, absent, fresh } }`. For a redirect, `prefix` is a URL prefix, `query` is
`[[name, value]]` that must be present (percent-decoded, values are text), `present` / `absent` are parameter names
that must or must not appear, and `fresh` is below. "Fails before any FETCH" is `observe.seen = []`.

`pkce = true` additionally requires: the last redirect carries a `code_challenge` (and `code_challenge_method` is
`S256` if stated); some FETCH body carries a `code_verifier` of 43..=128 characters; and the challenge is the
base64url S256 of that verifier.

A login-only image (it declares login and no verify) meets the auth suite with these cases: at least one must complete a
login (`expect = { subject }` or `"grant"`), and the `login-only` case checks its describe. See "The kind suite is
required".

## `[[resolve]]` (secret)

```toml
# secret-file: the resolved value is the file's bytes; once the answer is released no copy may remain.
[[files]]
name = "token"
contents = "{canary}"

[[resolve]]
name = "a resolved file is wiped before it is freed"
settings = { root = "{dir}" }
observe = { wipe = true }

[[resolve.steps]]
reference = '{"path":"{file:token}"}'       # the SourceReference JSON, verbatim
expect = { value = "{canary}" }               # or { refused = <code>, text = ".." }, { failed = <code>, ... }
```

Keys: `name`, `instance` (default `conformance`), `settings`, `needs`, `steps` (at least one), `observe`. A secret
instance is opened with `settings`, then each step's `reference` is resolved once in order, the value compared
exactly (a mismatch reports lengths, never the value). `expect` holds one of `value = <bytes>`, `refused = <code>`,
`failed = <code>` (with `text` and, for `failed`, the outage facts). `{canary}`, `{env:NAME}`, `{file:..}` and
`{dir}` are replaced in `reference` and `value`. Every answer is released before the observations and the wipe
proof.

## `[[echo]]` (transport)

```toml
[[echo]]
name = "text, binary, fragments"
settings = { "limits.request_body_max_bytes" = 67108864 }
path = "/"                     # the upgrade's path (default "/")
upgrade_head = [               # the request head's header lines after the request line and Host, sent verbatim
  "Upgrade: websocket",
  "Connection: Upgrade",
  "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==",
  "Sec-WebSocket-Version: 13",
]
accept_header = "Sec-WebSocket-Accept"     # the header the 101 answer must carry (name matched without case)
accept = "ICX+Yqv66kxgM0FcWaLWlFLwTAI="     # its exact value (RFC 6455 §4.2.2: the accept value of the key above, an all-zero test nonce)
connections = 2                # 1..=16, default 1
messages = [{ text = "hello" }, { binary = { hex = "00ff10" } }, { text = "" }]
```

Keys: `name`, `settings`, `path`, `upgrade_head`, `accept_header`, `accept` (the three required), `connections`,
`messages` (at least one; each exactly one of `text`, which must be UTF-8, or `binary`). There is no `needs` or
`observe`. The runner knows no protocol's words; the upgrade is the case's:

- `upgrade_head`: at least one `Name: value` line (a token name, no CR or LF, not `Host`). The runner sends
  `GET <path> HTTP/1.1`, `Host: <address>`, then these lines in order, each ended by CRLF, then the blank line.
- `accept_header`: a header name (a token). A `101` answer without it fails the case.
- `accept`: the header's value, compared exactly after trimming the answer's spaces (not empty, no CR or LF, no
  surrounding spaces). Another value fails the case, naming both.

A missing or malformed one is a cases-file error at its key; there is no default. A host target that adopts the
upgrade without writing a head (the plugin speaks frames at once) is accepted, as core adopts it.

The image is served on the engine's native message-stream host target (kernel not present) over the HTTP upgrade;
the runner's built-in RFC 6455 framing client (masked frames, ping/pong, fragments) sends each message and needs
it back exactly, on each connection, and the host target must end clean. Then the same against the corrupting
mutant (the first nonempty echo per connection altered): the client must catch it, or the case fails as blind.

### `ws-target`

For a repository's third-party Autobahn legs, the runner serves the same host target on a loopback listener:

```
busbar-plugin-conformance ws-target <linked|signed-drop-in> IMAGE READY STOP REPORT <normal|mutant>
```

`READY`, `STOP` and `REPORT` are paths that must not exist yet. It admits `IMAGE` as the cases run do, writes the
listener's address to `READY`, serves until `STOP` exists, the first failure, or two hours, then writes the report
JSON to `REPORT` and exits 0 if the run was clean. Both modes serve the admitted library and the mode is not
read (there is no other image outside the plugin's own build). Its settings come from the environment:
`BUSBAR_CONFORMANCE_WS_SETTINGS` (default `{}`) and `BUSBAR_CONFORMANCE_FORMER_NAMES` (comma-separated header words).
`{env:NAME}` and the cases file do not apply here.

### `ws-client`

The Autobahn fuzzing server drives the same admitted image in its client role. The runner opens a single
WebSocket exchange to a numeric loopback address and echoes complete text and binary messages through the
transport. For `/getCaseCount` it prints the case count returned by the server. The harness requests each
case and asks Autobahn to write the report that grades the client.

```
busbar-plugin-conformance ws-client IMAGE ADDRESS PATH
```

It uses the same settings and former names as `ws-target`.

## `observe`

Accepted as an inline table or `[open.observe]` / `[deliver.observe]` / `[login.observe]` / `[resolve.observe]` on
`[[open]]`, `[[deliver]]`, `[[login]]` and `[[resolve]]`. On `[[<kind>]]` suite cases and `[[migrate]]` only `wipe`
is accepted (any other key is an error naming it); `[[echo]]` takes none. Every stated key must hold; an absent key
is not checked. Every mismatch is reported in one failure.

| key | asserts |
|---|---|
| `fetches = [{ method, url, headers = [[n, v], ...], body = <bytes> }]` | the exact FETCH requests the plugin made, in order (count included); `method` defaults to `GET`; `headers` (same count, order, names and values) and `body` compared exactly when stated |
| `logs = [{ level = "warn", contains = "...", code = "BUSBAR-x-0001", count = 1 }]` | log lines: `level` is `error`/`warn`/`info`/`debug`/`trace` (or 1..5), `contains` a message substring, `code` the declared code; each stated field must match; `count` is exact, default at least one |
| `only_logs = true` | no line beyond those `logs` names |
| `undeclared_errors = 0` | exactly this many error numbers the plugin raised that its describe did not declare |
| `scrub_slots = 0` | exactly this many resolved secrets custody registered for scrubbing (`needs.scrubbing = true`) |
| `records = [{ instance, key, value }]` | the RECORD rows held at the end, as a set (`records = []`: none) |
| `settled = false` | whether the open wrote settled settings back to core |
| `seen = [{ op = "fetch", dest = "https://..." }]` | the exact OPEN/FETCH destinations in order (`op` is `open` or `fetch`; `seen = []`: no network) |
| `endpoints = [{ op = "fetch", dest = "...", flags = 0x... }]` | the exact endpoints the check declared, in order; `flags` optional |
| `wipe = true` | the wipe proof, below |

## `{canary}` and the wipe proof

```toml
[[open]]
name = "the resolved token is wiped when the instance closes"
settings = { token = { name = "api" } }          # a D_SECRET_PATH reference
expect = "ok"
needs.secrets = [{ pointer = "/token", value = "{canary}" }]
observe = { wipe = true }

[[files]]                                         # or plant it in a file the plugin reads
name = "secret.txt"
contents = "{canary}\n"
# settings = { path = "{file:secret.txt}" }
```

`{canary}` is replaced by a fresh random ASCII canary payload (128 bytes, a 32-character canary inside), drawn
once per case and held only in wiped buffers. It is planted wherever it appears in:

- a `needs.secrets` `value`, stated as the **whole** value (the runner finds a canary in a secret only when the value
  is exactly `{canary}`);
- `[[files]]` `contents` (anywhere);
- **settings bags**: `settings` of any case (`[[open]]`, `[[<kind>]]`, `[[deliver]]`, `[[login]]`, `[[resolve]]`,
  `[[echo]]`) and `[[migrate]]` `bag`, anywhere in the text (a literal in a legacy bag, a password inside a URL, a
  classifier input). In an auth suite's own `migrate.bag` it is replaced, but it does not by itself count as a
  canary the case planted; state it in a `needs` value, a file or the suite's `settings` too;
- **scripted FETCH answer bodies**: `needs.fetch = [{ ..., body = '{"access_token":"{canary}"}' }]`;
- **transport conn input**: `[[transport.cases]] input = ["...{canary}..."]`;
- **`[[resolve]]`** `reference` and expected `value`.

A case that states `{canary}` and has no canary to plant fails. Keep the canary out of URLs and header names
(those are recorded as plain text by the runner).

`observe = { wipe = true }` is accepted on `[[open]]`, `[[deliver]]`, `[[login]]`, `[[resolve]]` and, `wipe` only,
on `[[<kind>]]` suite cases and `[[migrate]]` (the suite owns that harness). After the case's calls, and after the
instance, harness and every Need core held are dropped, the process memory is scanned (busbar-contract `WipeProof`:
a live sentinel and an unwiped dropped positive control must both be found, so the scan is never blind) and **no
copy of the canary may remain**: the plugin wiped every copy it made (stack, heap, scratch, error texts, logs). The
proof covers every copy in the process, the plugin's and core's. A canary in a settings bag also tests core's
settings path; if core (not the plugin) keeps a copy, the case fails the same way, and the report says only "copies
of the canary are still in process memory", so a failure there needs locating before it is called a plugin fault. A
sink that keeps its settings in an unwiped map is the runner's negative control for this form.

`observe.wipe` with no `{canary}` planted in the case's needs, files, settings or inputs fails ("needs a secret or
file stating {canary}"). A job value (`{env:NAME}`) is never a wipe canary: the process environment always holds it.

**Linux only.** The scan reads `/proc/self/mem`. On another platform a `wipe` case **fails** ("not provable"); it is
never passed. Plugins with wipe cases need the Linux conformance leg (the runner built for `aarch64`/`x86_64`
Linux).

**`--wipe-proved-elsewhere`** (a switch, off Linux only) is how another platform's leg runs the same cases file
without passing a proof it cannot make. With it, each wipe observation is not run: the case's every other assertion
still runs (its calls, expectations and other observations, with the canary still planted), and the wipe observation
is reported, not passed or failed: `wipe: deferred: proved on the Linux leg` in the case's block of `report.txt`, a
`WIPE` header line, and one `deferred` entry per such case in `verdict.json`, whose `wipe_proved_elsewhere` is
`true` and whose `reason` counts the deferred observations. A deferred observation does not fail the run. Without
the switch the case fails as above. On Linux the switch is refused (exit 1, with the usage), so the Linux leg always
proves every wipe observation; CI pairs a `wipe_proved_elsewhere: true` verdict with the Linux verdict for the same
image commit.

Not observable through the ABI: allocation COUNTS of a plugin's internal functions (`Watch::armed_here` "decided
without allocating", "reads into one buffer"). A dropped-in image allocates through its own allocator, which the
runner cannot count without interposing malloc. Those stay plugin unit tests.

## `[[jwt]]`: bearer tokens minted for the run

A file commits no bearer token, signature or key. It states each token by its claims, and the runner mints it with an
RSA-2048 key drawn fresh for the run through the engine's crypto; the private half never leaves the process. The
file's text is rendered before it is parsed: every `{jwt:<name>}` becomes the compact JWS of the token `<name>`, and
every `{jwks:<key>[,<key>...]}` the JWKS document (`{"keys":[{"kty":"RSA","kid":..,"use":"sig","alg":"RS256","n":..,"e":..}]}`)
serving those keys in that order. Place `{jwks:..}` in a literal string (`'...'`): the document carries double quotes.

```toml
[[jwt]]
name = "valid"            # {jwt:valid}; [A-Za-z0-9_-]+, unique
key = "k1"                # the signing key (default "k1"), drawn on first use; the default header's kid
claims = '{"iss":"https://idp.example.com","aud":"api://busbar","sub":"user-1","exp":1900000000}'   # verbatim JSON object
header = '{"alg":"RS256","kid":"k1","crit":["exp"]}'   # optional; default {"alg":"RS256","typ":"JWT","kid":"<key>"}
tamper = "signature"      # optional: the signature's last byte flipped, so it does not verify

[auth.needs]
fetch = [{ url = "https://idp.example.com/keys", status = 200, body = '{jwks:k1}' }]

[[auth.cases]]
headers = [["authorization", "Bearer {jwt:valid}"]]
```

A token signed by a key no `{jwks:..}` serves is how a file states an unknown signer (`keys-stale`). Each case runs
in its own child process, which renders the file once: every placeholder in it comes from the same keys. Placeholders are
rendered anywhere in the text, comments included (as `{env:..}` is checked). An unknown token name, a duplicate
name, a missing `name` or `claims`, or claims or a header that are not a JSON object are errors at `jwt`; a key only
`{jwks:..}` names is drawn and served all the same. The minting code is `src/jwt.rs`, which is used by the conformance runner.

## Job values: `{env:BUSBAR_TEST_*}`

CI service legs export values a cases file cannot spell: endpoints, users, passwords, a CA PEM path, a dev-signed
test licence (from a masked CI variable). Write `{env:NAME}`:

```toml
[[store]]
name = "postgres from the service leg"
settings = { url = "{env:BUSBAR_TEST_PG_URL}", ca = "{env:BUSBAR_TEST_PG_CA_PEM_PATH}", licence = { name = "lic" } }
needs.secrets = [{ pointer = "/licence", value = "{env:BUSBAR_TEST_LICENCE}" }]

[store.needs.sockets]
limits = { connect_ms = 5000, io_ms = 10000, live = 4, idle = 2, idle_lifetime_ms = 30000, read = 65536 }
targets = [{ instance = "store-info", addr = "{env:BUSBAR_TEST_ORACLE_TCPS_ADDR}", tls = { server_name = "{env:BUSBAR_TEST_ORACLE_TLS_NAME}", roots_pem = "{env:BUSBAR_TEST_ORACLE_CA_PEM}" } }]
```

Where it is replaced:

- the settings of any case, and `[[migrate]]` `bag` (and an auth suite's `migrate.bag`);
- `needs.secrets` values, `needs.fetch` bodies, `[[files]]` `contents`, `[[transport.cases]]` `input` pieces, and
  `[[resolve]]` `reference` and expected `value`;
- `needs.fetch_live` origins;
- `needs.sockets` targets: `addr`, `tls.server_name`, `tls.roots_pem` and `tls.trust_pointer`. (`instance`, `alpn`
  and `tls.client_pointer` are literal.)

Elsewhere (request fields, URLs, headers, observations, login steps) the token is left as written.

- Only names matching `^BUSBAR_TEST_[A-Z0-9_]+$` are allowed. Any other name, or a token with no closing `}`, refuses
  the whole file at parse, wherever the token appears in the file (a comment too), so a cases file cannot read
  arbitrary CI variables.
- The value is read from the runner's environment when the case runs and planted into the same wiped buffers as
  `{canary}`.
- An unset variable fails the case, naming it ("the job must export NAME for this case"); it is never read as an empty
  string. A variable that is set but empty is substituted as empty.
- The value is never shown: every case's output in `report.txt` (and so the verdict) has each non-empty value replaced
  by its `{env:NAME}`, longest value first. An `observe` expectation that must name the value (an endpoint) states it
  literally, which shows it; do not do that with a secret.
- A job value is not a wipe canary: the process environment always holds it, so a wipe case needs a real `{canary}`.

## Outage facts and fresh BEGINs

Any `failed` expectation (`[[deliver]]`, `[[login]]`, `[[resolve]]`) also takes `retry_after_s = N` and
`backend_status = N`: the FAILED answer's FACT_RETRY_AFTER_S and FACT_BACKEND_STATUS, compared exactly when stated.

A login redirect expectation takes `fresh = ["code_challenge", "state"]`: each named query parameter must be present
and differ from its value in every earlier redirect answer of the same `[[login]]` ("each BEGIN draws a fresh
verifier").

## Not expressible as data

Each of these stays a plain plugin unit test:

- Allocation counts of a plugin's own functions (`Watch` armed scopes): see the wipe proof above.
- Scripted RECORD failures (`script_record`).
- Custom `InstanceLimits` on a migrate case (the default limits are used).
