# RC3-DESIGN: Busbar 1.6.0 on a ground-up 35k core

RC3-ARCH, Sun 6 Dec 2026. This document is the owner's morning review and also the build spec for `mr/rw-rc3-core` (see §4.0 for the branch name).

## What rc3 is (owner definition, binding)

rc3 is the same 1.6.0 product as rc1. Everything from the plugin ABI up is unchanged:
- ABI 2.2, once Engine !3932 (the recut of !3894) lands on dev;
- the same ~50 plugin repos at the same revs;
- the same 1.6.0 spec, Console, Marketing and on-disk formats.

Only the core under the ABI changes. It becomes a new ground-up core of **35,000 lines or fewer** (rc1's core is about 200k).

rc2 (`mr/rc2-rw`, 82–89k) is dropped. It is not a base, and no line is copied or trimmed from it, from rc1 or from corev3. Those trees are read as behaviour references and test oracles only.

### Inputs and the facts they established
- **CORE-HUNT:** no 35k core has ever existed. 35k was always a target, and every measured candidate came in at 82–89k.
- **REWRITE.md R16 ceilings** (binding here): engine 14,000, host 7,500, config 7,000, admin 5,000, core 1,000, errors 500. Total 35,000.
- **ABI state on dev `250ce477` (measured this session):**
  - dev is at **ABI 2.1**: `abi.pin` has `generic.minor 1 0xf437a64c212d7a55` and `BB_CORE_MINOR 1`.
  - ABI 2.2 is **Engine !3932**, open (`mr/host-cbc-pbkdf2-v4`). !3894 was closed as superseded.
  - The 2.2 change is additive: host crypto alg 33 (PBKDF2-HMAC-SHA512) and alg 100/101 (raw AES-256-CBC); `CORE_MINOR` 1→2; generic fingerprint `0xc6e4ff8cd1b32340`; "stamping follows use". There is no struct, entry or kind layout change.
  - It still needs the owner-signed Owner-Ruling for the abi-frozen guard.
- **Hindsight (past record):** corev2 and ABI-FINAL set the target shape: a locked six-step pipeline, a pointer-call ABI, a host-owned arena, and sans-IO NEED/resume. That ABI is what is on dev today, as `busbar-plugin-sdk` (feature `host` = core's side) and `busbar-ffi`.
- **My previous design** (RC3/DESIGN.md, Sat 19:37): 9 crates. This document **replaces it with the R16 six-crate layout**. The six names are exactly the ones the existing busbar-ci corev3 profile builds, lints and tests (`CV3_CRATES`). That gives rc3 a lean CI profile today with **no busbar-ci change and no owner MR** (§3.3).

---

## 1. Architecture

### 1.1 Crates, budgets and what each owns (sum = 35,000)

The counting rule starts from ci-checks `core_lines` (`tools/ci-checks/src/core_lines.rs`, the rule behind rc1's `ci/size/core-lines.tsv`):
- it counts `*.rs` files under `src/`;
- it skips `tests.rs`, `*_tests.rs` and `*_test.rs`, `#[cfg(test)]` items, blank lines and `//` lines.

**rc3's rule is stricter in one way: `build.rs` and every generator count.** rc1's rule skips build.rs, and rc3 must not be able to hide code in generators. Generated `OUT_DIR` output does not count.

| crate | budget | owns | modules (budget) |
|---|---:|---|---|
| `busbar-errors` | 500 | every refusal code, status and text on every surface | `build.rs` 430: one row emitter over `errors.toml`, 4 surfaces · `lib.rs` 70 |
| `busbar-core` (the `busbar` bin) | 1,000 | the process | `cli.rs` 300: one lexopt pass; `--version`, `--build-info`, `--validate`, `--plugins`, `--config-only`, `--stdio` as a (flag, fn) table; rc1 text and exit codes · `boot.rs` 400: the frozen boot typestate (I-2) and runtime topology · `shutdown.rs` 150 · `build.rs` 150: linked-plugin table from the dist manifest |
| `busbar-host` | 7,500 | everything that touches a plugin image or the OS | `image.rs` 400: linked images, ABI stamp check through the SDK, signature verify via artifact-verifier, host-fn table · `image/dir.rs` 650: `plugins:` dir policy, scan, inventory, install/inspect/remove/rollback · `image/fetch.rs` 150 · `instance.rs` 1,200: describe/agree/check/open/settle, reopen, quarantine, health, drain, fault breaker · `kinds.rs` 1,450: typed calls per kind over `busbar_plugin_sdk::host_side`, plus the **one** client transport session (upstream, FETCH and plugin fetch share it) · `needs.rs` 1,400: the one NEED driver (conn pool and deadlines, secret custody with wipe after open, trust store and pin, declared needs) · `carriers.rs` 1,000: tcp/unix listeners (SO_REUSEPORT), TLS/mTLS, UDP/DTLS, one child spawner · `egress.rs` 350: the SSRF judge · `crypto.rs` 150: the host crypto bodies over `busbar-crypto`, **including the ABI 2.2 arms 33/100/101** · `lib`/`disk`/`net` 750 |
| `busbar-config` | 7,000 | config text to a validated `Settled` value, and every mutation | `build.rs` 150 + `grammar.rs` 350: `config-schema.toml` generates structs and defaults · `load.rs` 250: the 8 load steps as one sequence that collects every refusal in rc1 order and text · `rules.rs` 750: the `{code, fn}` cross-field table in `errors.toml` order · `manual.rs` 650 · `planes.rs` 250 · `tables.rs` 250 · `member_sets.rs` 1,050 · `providers.rs` 450 · `export.rs` 200 · `edit.rs` 600: **the one** comment-preserving text patcher · `stamp.rs` 700 · `overlay.rs` 250 · `txn.rs` 570: the one mutation choke point · `lib.rs`/`source.rs` 280 · `advice.rs` 80 |
| `busbar-engine` | 14,000 | the six locked steps, money, audit and stored formats | `exchange`/`snapshot`/`pipeline`/`admit`/`refusal` 1,800 · `authn`+`govern`+`principal` 2,400 · `plane`+`intents` 3,000: `plane-intents.toml` generates the `take` dispatch · `hooks` 800 · `route`+`upstream` 1,400 · `audit`+`ledger` 1,700: `audit-ledger.toml` row shapes drive one encoder · `store`+`records`+`directory` 1,700: byte-exact rc1 framing and seal · `port` 600: the AdminPort keys verbs · `export` 600 |
| `busbar-admin` | 5,000 | the admin listener and the OAuth 2.1 issuer | `gate.rs` 700: auth, scope from method+path, mutation budget, If-Match, Idempotency-Key, envelope · `dispatch.rs` 300: `admin-routes.toml` (86 routes) table interpreter with generic CRUD families · `ops.rs` 1,700 · `streams`+`probes` 400 · `issuer/*` 1,900: authorize+PKCE, token, refresh, PAR, device, token exchange, DCR/CIMD, hosted login and consent, delegated mint |
| **total** | **35,000** | | No reserve. Moving lines between crates takes a MAIN-signed change that lowers one ceiling by what it raises another, keeping the total ≤ 35,000. Only the owner can raise the total. |

Layering is enforced by the CI arch guard; `->` means "may depend on":
```
errors <- host <- engine <- admin <- core
   ^        ^        ^
   +---- config -----+        (config -> errors, host::net only; engine -> config)
```

### 1.2 Outside the budget: the ABI and what sits above it, reused byte-identical
Owner rule: these crates are "identical from the ABI up". rc3 links them from the same tree and changes **zero bytes** in them.
- `busbar-plugin-sdk`: the ABI and its one codec. Its `host` feature is the core's side of the interface (IF §10): answers, buffer pool, NEED driver glue, entry guard, host-table glue, scrubber.
- `busbar-ffi`: all `unsafe`.
- `busbar-crypto` and `busbar-crypto-backend`.
- `busbar-artifact-metadata` and `busbar-artifact-verifier`.
- `busbar-seal`.
- `busbar-contract`: **only its PLUGIN INTERFACE modules.** Its own header marks `auth`, `auth_calls`, `conn`, `host_records`, `observation` and `services` as HOST-SIDE, meaning core code. rc3 does **not** use them, and a CI grep enforces that, so core code cannot hide in a reused crate.
- The plugins, Console, Marketing, SDKs and OpenAPI document. `dist/corev3` links the **same plugin rows** as `dist/default`; a guard byte-compares the rows.
- The 1.5.5 migrator `busbar-migrate` stays rc1's crate and ships as a separate binary that rc3 execs at boot step 0 (owner decision D3, §5).

**Counting caveat for the owner.** The SDK `host` feature is about 15k lines of host-side code. rc1 already counts it as ABI, not core. It is frozen and plugin-visible, so rc3 reuses it instead of rewriting it. That reuse is a large part of why 35k is reachable. If the owner counts it as core, 35k is not reachable at parity (§5, decision O1).

### 1.3 How ABI 2.2 is satisfied byte-identically
1. **Same bytes.** rc3 depends on `crates/busbar-plugin-sdk` and `crates/busbar-ffi` by path, from the same tree. The CI guard `abi-untouched` fails the build if the diff from the dev merge base touches any of these:
   - `crates/busbar-plugin-sdk/**`, `crates/busbar-ffi/**`, `crates/busbar-crypto*/**`, `crates/busbar-artifact-*/**`, `crates/busbar-seal/**`, `crates/busbar-contract/**`;
   - `abi.pin`, `unsafe.yaml` or `include/busbar/*.h`.
   So the C headers, the struct layouts, the fingerprints in `abi.pin` and the SDK's own `abi_frozen`/`fingerprint`/`c_header` tests are rc1's own.
2. **Same admission.**
   - A linked image is its `pub static PLUGIN: LinkedPlugin`, a `#[repr(C)]` header plus a 272-byte stamp. rc3 reaches it as `<crate>::PLUGIN`, from a table its build.rs generates out of the dist manifest. Admission goes through `busbar_plugin_sdk::ffi::image::Admitted::linked` (no direct busbar-ffi dependency, per unsafe.yaml).
   - rc3 then judges the stamp with the **SDK's own constants**: magic and format, `stamp::CORE`/`CORE_MINOR`, `fp::GENERIC_FP`, `fp::KIND_FP`, `versions::{abi_of, minor_of, revision_of, min_revision_of}`, `stamp::target_now()`, and crypto "host".
   - It keeps no version table of its own, so moving the SDK to 2.2 moves rc3's admission with it.
   - A dev rc3 admits the 2.1 line that non-2.2 images still stamp ("stamping follows use"). A release rc3 admits only `pins/core.pin` lines, exactly as rc1 does (M8).
   - The host table is `busbar_plugin_sdk::host_side::host::<RcCrypto>()`. rc3 supplies only the `HostCrypto` bodies over `busbar-crypto`.
3. **Same host services.**
   - The only core-side code ABI 2.2 adds is three `crypto_body` arms: alg 33 (PBKDF2-HMAC-SHA512, iterations 1..=10,000,000, 64-byte output), and alg 100/101 (AES-256-CBC with a raw 32-byte key, a 16-byte IV in `aux`, whole blocks, no padding). Unknown numbers stay INVALID.
   - In rc3 these are about 30 lines in `host/crypto.rs`, each one a `busbar-crypto` facade call.
   - **rc3 merges dev once !3932 lands.** Until then rc3 is at 2.1 and the arms are written against !3932's constants.
4. **Same plugin view.** The plugin conformance suites run with rc3 as the host (§3.1 L3). A plugin cannot tell rc1's host from rc3's.

### 1.4 Memory model
- **Per-request arena.** Each `Exchange` owns a bump arena plus the SDK's host-owned out-buffers (`host_side::out_bufs`, the per-class bounded pool).
  - Every buffer a plugin borrows is a slice of the arena or the pool.
  - The arena is reset (not freed) when the exchange ends.
  - Merge-blocking target: **zero heap allocations per request beyond the arena** on the openai>openai path, checked by a counting-allocator test.
- **Snapshot.** Config, keys, grants, routes, member sets and rate cards are compiled **once** into a read-only `Snapshot` behind `ArcSwap`.
  - The hot path does one atomic load per request and never re-validates.
  - Reload builds a new snapshot off-path and swaps it in.
- **No per-piece `dyn`.** Plane records dispatch by table index, from the generated `take` match.
- **Streaming is zero-copy.** Upstream bytes pass through the plane as borrowed slices (ABI PASS) into the transport's out-buffer.
- **Secrets** are `Secret<T>`: redacted `Debug`, zeroized on drop. Plugin secret settings are wiped after `open`, through the SDK scrubber.
- **Bounded everything.** Every queue and buffer has the rc1 limit from `edge-limits.tsv`. Defaults: body cap 32 MiB, inbound concurrency 8,192 (shed with 503), fd-headroom cap.
- **Allocator:** jemalloc (the rc1 fork pin), with rc1's purge-on-idle.
- **Targets:** steady RSS ≤ rc1's and ≤ 1.0× of 1.5.5 on the same host; binary ≤ 20 MB with the default plugins (rc1 68 MB).

### 1.5 Concurrency model
- **Thread-per-core data plane.** N workers, each with its own current-thread tokio runtime and its own `SO_REUSEPORT` listener socket.
  - An exchange lives on one worker from accept to the last byte. There are no cross-thread hops, which keeps rc1's `ci/hop` rule: no thread hop around a plugin entry.
  - Plugin calls are synchronous `step()` calls on that worker.
- **sans-IO NEED/resume.** When a plugin returns a NEED (dial, store, secret, fetch), the worker performs the IO asynchronously through `host::needs` and resumes the plugin with the token.
- **One control runtime** for the admin listener, issuer, reload, exporters and the single audit writer.
- **Audit and money.**
  - Workers send rows to the single writer over a bounded channel.
  - Where rc1 waits for durable acknowledgement, rc3 waits on a oneshot. Everywhere else the hot path never waits on the store.
  - The money hold happens before effects. Settle happens in the audit step. Exactly one monetary admission per original request.
- **Shared state** is only: the `Snapshot` (ArcSwap), per-(pool, destination) breakers (atomics), rate and fleet counters (sharded atomics), and the store client.
  - There are no global mutexes on the request path.

### 1.6 Request path (one exchange, openai>openai)
1. **Accept.** The `host::carriers` listener accepts on the worker. TLS is via rustls, through `busbar-crypto`. Deadlines: 30 s to first header, plus the write deadline.
2. **Transport plugin** (`busbar-transport-http`) frames the bytes into a request record (transport kind, through `host::kinds`).
3. **Exchange.** A new arena is created and the request id assigned. Admit's body cap applies while the body is read.
4. **Authenticate.** The auth chain is walked through auth-kind calls (`verify`/`verify_io`). The engine checks the key table, expiry, revocation and generation. Anonymous is the last chain member. `authorization`, `proxy-authorization` and `cookie` are withheld from planes.
5. **Verify.** A plane session is opened on `busbar-plane-models`. Its `PlaneOut` is decoded by the SDK `host_side` codec, and the generated `take` dispatches each intent. A violation produces a refusal and a charge.
6. **Approve.**
   - Grants are judged for **every** route-walk member, never just the arrival (I-1).
   - Then role bindings, rate limits and budgets.
   - Then the hook stage calls (ranking, complexity), each with its budget and `on_error`.
7. **Admit.** Inbound concurrency, then the money hold (once), then fleet cells.
8. **Route.** Member choice, then the breaker, then the upstream dial as a NEED through `host::egress` (the name is judged before resolution and every address after it), then the client transport session. Failover and retry use the Retry-After clamp.
9. **Response.** Upstream pieces go to the plane, then out through the transport (PASS where possible). The held final piece is released once the plane settles it.
10. **Audit.** The row is enqueued and money settled (units × member rate card under the grant). Exporters see it off-path.

---

## 2. What the core does NOT do

| concern | lives in |
|---|---|
| wire protocols (HTTP/1, h2, gRPC, WS, TCP, stdio, WebRTC) | transport plugins (bytes in and out only) |
| provider dialects and protocol translation (1.5.5 had 16k of `proto`/`ir`) | plane plugins (`plane-models` and the other planes) |
| credential styles (OIDC, SigV4, LDAP, header, GitHub, webhook signature, CORS, admin tokens) | auth plugins |
| guardrails, complexity, headroom, ranking strategies, web requests | hook plugins (core only calls the stage) |
| storage engines (memory, sqlite, postgres, mysql, valkey, oracle) | store plugins (core only frames keys and values in rc1's format) |
| secret backends (env, file, vault, c) | secret plugins |
| metrics, trace and log formats (prometheus, otlp, file, webhook) | export plugins (core keeps one registry and the pumps) |
| plugin signing, packaging and conformance running | busbar-release and plugin repos |
| the 1.5.5 config migration | `busbar-migrate` as its own binary (rc1 crate, unchanged) |
| the admin OpenAPI document | `tools/openapi-gen` at build time, plus `dist/default/openapi.json` (rc3 serves it byte-equal) |
| every refusal text, admin route, config key, intent family and audit row shape | data tables (`errors.toml`, `admin-routes.toml`, `config-schema.toml`, `plane-intents.toml`, `audit-ledger.toml`, `edge-limits.tsv`), each row cited to rc1 and generated at build time |

The core also never does:
- a second HTTP client;
- a second limiter;
- a second text patcher;
- a second URL/TLS parser;
- re-validation after load;
- any plugin-specific code (the composition root names no plugin; the linked table is manifest data).

---

## 3. Proof plan

### 3.1 Parity with rc1 (correctness)
The oracle is frozen at the rc1 candidate: Engine dev `250ce477` (story !3930). It is re-pinned if MAIN re-freezes rc1.

| layer | suite | how it runs against rc3 | gate |
|---|---|---|---|
| L1 | **bundled root suite**: `dist/default/tests`, 230 files, about 3,079 tests; rc1 is at 3,073/3,079 per RC1-ENGINE 22:44 | busbar-ci job `core-default-corev3`: the same test archive, with `BUSBAR_TEST_PRODUCT_BIN` set to the rc3 binary, in 4 partitions. `busbar-ci-checks corev3-filter` prints the rows enabled so far from `ci/rc3/scoreboard.toml`. | Per milestone: every listed row green. Ratchet: a row that was green never goes red. |
| L1 caveat | **33 of the 230 files test rc1's internal crates in-process** (they import `busbar_kernel`, `busbar_core_connector` and so on, and never exec the binary), for example `money_one_function_equivalence`, `net_guard_one_judge` and `native_dial_*` | Each one gets a black-box twin that execs the rc3 binary, or an owner-ruled `retire` row naming its replacement (R17). | `scoreboard.toml` refuses an in-process row unless it carries `twin =` or `owner =`. |
| L2 | **the signed 1,987 suite** (1,987 claims plus 24 gates; harness busbar-release !1285 `mr/x-1987-suite`, `signoff/suite/compare.cjs`, jobs `suite-1987-compare` and `suite-1987-compare-runs`) | Its inputs are not a binary. They are `ENGINE_SHA`, `CONSOLE_SHA` and `SITE_URL`, and the run needs a **signed DEV Engine enrolled in a Console DEV deployment**. So rc3 needs a signed, Console-enrolled build of its sha (the rehearsal sign path, which is protected and needs MAIN/owner). The same frozen list, harness revision, shards and profile then run on rc3, and `compare.cjs` gives MATCH / CHANGED / FAIL / OUT_OF_SCOPE per row. **The rc1 baseline is not frozen yet** (RC1-RELEASE has not posted "PARITY BASELINE FROZEN"; producer `parity-dev-signed-pinned` on `mr/parity-rc1-producer`). | Release gate: 1,987/1,987 MATCH, or owner-ruled `divergences.md` rows (target zero). |
| L3 | **plugin conformance**: `conformance/registry.toml` (about 12 third-party suites, each run by its plugin repo against `engine-green`) and `busbar-plugin-conformance`, the per-kind runner | The per-kind runner admits a plugin **through rc1's plugin-loader**, so as it stands it tests the plugin, not rc3. For rc3, the runner's admission is pointed at `busbar-host::image::admit` behind the same signature (M6). The repo suites run against an rc3 engine-green equivalent at cutover. Note !3885 moves the runner to busbar-release. | every suite gives the same verdict as on rc1 |
| L4 | **on-disk fixtures, both directions** | An rc1-written data dir (money ledger, audit journal, rate history, issuer store, overlay, fleet cells, plugin floor, a torn journal) opens on rc3 with identical reads, and rc3-written dirs open on rc1 (rollback). `busbar-audit-verify` at rc1's sha accepts rc3 output. | every MR that touches engine or config |
| L5 | **contract goldens** | Served `/admin` OpenAPI byte-equal to `dist/default/openapi.json`; `--help`, `--version` and refusal text goldens. | every MR |

Security invariants I-1 to I-15 are carried over unchanged from RC3/DESIGN.md §6: authz on every route member, frozen boot order with the floor check before dlopen, plugin trust, authn fails closed, admin, egress, secrets, audit integrity, money, limits, TLS, isolation, issuer, at-rest seal and supply chain. Each invariant's test is pushed red first, before the code it guards.

### 3.2 Performance (reported, not gating, per MAIN)
- **Tool:** onthebench openai>openai via GetBusbar/benchmarking, with the mock OpenAI-compatible upstream.
- **Runs:** rc3 vs rc1 (and 1.5.5 as the reference) on the **same CI host class**, median of 3 interleaved rounds, compared by ratio.
- **Measures:**
  - throughput: rps at p99 ≤ 1 ms, and rps at c=32;
  - **p99 latency** at c=32 and the added p99 at c=1;
  - CPU-µs per request;
  - **RSS** idle, steady and peak;
  - binary size.
- **Where it runs today:**
  - busbar-ci `templates/rc2-perf.yml` (`rc2-perf-build`, `rc2-bench` on linux-arm, `tools/system-hammer ab`, W1 = `llm-openai-openai --long`, built-in mock upstream, 3 interleaved reps).
  - It is manual and runs only on MR pipelines for `mr/corev3`, `mr/rc2-rw` and `mr/corev3-perf`. **Running it on rc3 needs one busbar-ci rule change** adding `mr/rw-rc3-core`, which is busbar-ci main and so needs owner approval (decision O8).
  - It also has **no rc1 side**: rc1 numbers on that host are unmeasured. RC2-PERF records that rc1's core refuses the rc2 bench config with BUSBAR-3121, so the bench config must be one that boots on rc1 too.
- **Reference numbers:**
  - published 1.5.5: 62,231 rps at p99 ≤ 1 ms (c=32), added p50/p99 78/89 µs, 68.7 CPU-µs/req, steady RSS 21.5 MiB;
  - same-host 1.5.5 control: 61,644–62,456 rps.
- **Real-OpenAI smoke** run capped at $50. It is blocked today: there is no OpenAI key in OpenBao/CI, and the paid-guard applies (owner queue).
- **Two deterministic merge-blocking checks:**
  - zero hot-path allocations beyond the arena;
  - steady RSS ≤ rc1 on the CI hammer.
- **Targets:** ≥ 1.0× rc1 rps, p99 ≤ 1.0× rc1, RSS ≤ 1.0× of 1.5.5 (27.7 MiB steady). These are targets only.

### 3.3 CI-enforced per-crate line budget (fails the build)
- **Branch.** rc3 runs on the existing busbar-ci corev3 profile (templates/corev3.yml). Its MR source regex `^mr/(corev3|rc2-rw|rw)(-[a-z0-9]+)*$` matches `mr/rw-rc3-core`.
  - The profile **switches every rc1 engine job off** and runs only: `cv3-fmt-deny`, `cv3-clippy` and `cv3-unit` over exactly the six crate names above, `cv3-guards`, `cv3-build` (dist/corev3), `cv3-build-linux`, `cv3-root-build`, `core-default-corev3` and `cv3-red-proof`.
  - No busbar-ci MR is needed, so there is no owner approval and no load on the full rc1 pipeline.
- **The guard.** `cv3-guards` runs `busbar-ci-checks corev3-arch` (tools/ci-checks/src/corev3_arch.rs). rc3 implements it fresh: it is tooling, not core. It fails the job when:
  1. any crate's `core_lines` count is over its row in `ci/rc3/budgets.tsv`;
  2. the six-crate total is over 35,000;
  3. `budgets.tsv` itself sums to more than 35,000;
  4. `abi-untouched` (§1.3) or the plugin-rows equality fails;
  5. a core crate lacks `#![forbid(unsafe_code)]`, carries `#[allow(...)]`, or depends on `busbar-ffi`, or on a contract HOST-SIDE module;
  6. the layering DAG is violated.
- **Ratchet.** Budgets only go down, except through a MAIN-signed move that keeps the total ≤ 35,000. The guard's own tests are pushed RED first (M1).

---

## 4. Build plan (milestones, each green in CI; no time estimates)

### 4.0 Mechanics
- **Branch.** `mr/rw-rc3-core` off dev, with one draft MR into dev labelled `ci::run`. It is never merged; the cutover is an owner decision.
  - MAIN asked for `mr/rc3-core`, but that name falls outside the corev3 profile regex, so every push would run the **full rc1 engine pipeline**: XL kernel builds, competing with rc1 for runners.
  - `mr/rw-rc3-core` gets the lean profile with no CI change. It does not touch `mr/rc2-rw`.
- **Lockfiles.** No local cargo is allowed (not even resolution), so the M1 lockfiles are derived by hand from `dist/default/Cargo.lock` and the root `Cargo.lock`:
  - `dist/corev3` keeps dist/default's dependency set, plus the six crates;
  - unused rc1 crates are compiled but never linked.
  - Pruning the lock is an M-late task, done once CI can regenerate it.
- **Commits.** fmt only locally. RED/fix pairs for every behaviour (the RED commit changes tests only). Pushes are batched per milestone, because rc1 has runner priority until it reaches QA at 12:00. Commits use the agents SA identity, with no AI attribution.

### 4.1 Milestones

| # | milestone | done when (CI green on the MR pipeline) |
|---|---|---|
| **M1** | **Skeleton + budget gate.** The six crates exist (each with `#![forbid(unsafe_code)]`), plus `dist/corev3` linking the same plugins. `busbar-core` boots, admits **one linked plugin (`busbar-store-memory`) through the SDK host side** (stamp check, describe, open), and makes one store call round trip. `corev3-arch` enforces `ci/rc3/budgets.tsv` (35,000) with RED-first guard tests. | cv3-fmt-deny, cv3-clippy, cv3-unit (including the dist_tests load test), cv3-guards and cv3-build all green; `busbar --version` matches rc1 |
| M2 | **CLI and config load.** `errors.toml` generator, `config-schema.toml` generator, `load` and `rules`; `--validate` and `--config-only` | L1: `cli_validate` (70) and the boot-refusal rows |
| M3 | **The hot path.** Carriers, transport-http, auth chain with the key table, plane-models session and `take`, route and upstream through egress, the request path end to end. **The openai>openai bench config boots and serves.** | L1: authenticate, plane and route stage rows for the llm plane; the first onthebench rc3 vs rc1 run |
| M4 | **Money and audit.** Store framing and seal, money journal with crash custody, ledger, the audit writer, settle | L4 fixtures; I-8 and I-9 rows; `busbar-audit-verify` |
| M5 | **Admin.** Gate, route table, ops, SSE, probes; OpenAPI byte-equal | admin e2e rows; L5 |
| M6 | **Remaining planes and intents** (mcp, a2a, decisions, streams), hooks, export, child carriers, DTLS | the remaining plane rows; L3 conformance |
| M7 | **Issuer** (OAuth 2.1, DCR/CIMD, hosted login, delegated mint) | OAuth rows |
| M8 | **Plugin directory** (fetch, signature, floor, rollback), config txn/overlay/edit, reload, 1.5.5 boot migration (exec) | dir and plugin rows, `a_1_5_5_*`, config_rollback |
| M9 | **Full parity.** L1 all rows, with the 33 in-process twins; L2 1,987/1,987 MATCH; L3; perf report; ABI 2.2 merged from dev | release gate, then one Engine story MR for the owner |

### 4.2 Feasibility against Sun 6 Dec 18:00 (honest read)
- **CI throughput.**
  - Engine pipelines on dev took about 20–40 min wall today (p91165 21 min, p91299 36 min).
  - The last measured corev3-profile MR pipeline (p90873 on mr/rc2-rw) took **60 min**. Its `cv3-root-build` alone took 42 min; the 4 root shards took 3–5 min each.
  - Expect **about 60 min per green-or-red push**, plus queueing behind rc1.
  - rc1 has priority until 12:00.
  - That gives roughly **5–8 pipeline runs** between now and 18:00, most after 12:00. Each milestone needs at least one red/fix round trip, and hand-made lockfiles may cost an extra one.
- **What CAN be true at 18:00:** M1 green (skeleton + budget gate) is **likely**. M2 is **likely**. M3 (bench config serving openai>openai, first rc3-vs-rc1 bench numbers) is **possible**, not likely. The root suite would be a **small fraction**: the CLI, validate and boot rows plus, if M3 lands, the llm-plane happy-path rows. That is on the order of 5–10% of about 3,079 tests, not a parity claim.
- **What CANNOT be true at 18:00:** full L1, the 1,987 suite, L3 conformance or L4 rollback fixtures.
- **Full parity plus the benchmark realistically needs M4–M9.** That is about 7 more milestones, each a multi-thousand-line crate slice. corev4 had 13 lanes and about 3 days, and reached 87% of the root suite by trimming existing code. Building fresh is slower per line.
  - With 3 build helpers and the 6–10 pushes/day CI budget, the honest range is **several days to about 2 weeks**: about 4–6 days if the lanes go wide (more parallel helpers and their own MRs), longer at today's 3-helper cap.
  - I give no single date.
- **Size risk (unchanged from my Sat estimate).** Full parity in 35k is possible but not likely: the most likely landing is 42–50k. The gate makes any overrun a visible number tied to named rows, put to the owner. It never silently raises a ceiling.

---

## 5. Risks and open owner decisions

### Risks
1. **The 35k is very tight.** 1,628 product claims at about 20 lines each is about 32k before plumbing. It closes only with:
   - the generators (5 tables) absorbing about 12–15k of what would otherwise be hand code;
   - SDK `host_side` reuse (§1.2);
   - generic CRUD for most admin routes.
   Watch items: engine intents over 3.0k, admin ops over 1.7k, store formats over 1.7k.
2. **The root suite is not fully black-box** (33 in-process files). Without twins, "rc3 == rc1 on L1" is unprovable for those rows.
3. **Lockfiles without local cargo.** The hand-derived locks may be rejected by `--locked`. The fix is one more CI round trip per mistake.
4. **CI contention with rc1 and rc2** on shared Mac XL runners. Mitigation: batched milestone pushes, and the profile's `DISPATCH_PRIORITY 10`.
5. **ABI 2.2 timing.** If !3932 changes again before it lands, rc3's crypto arms follow it. Nothing else in rc3 moves.
6. **Interface churn between lanes** cost corev4 the most. The engine/host/config seams are frozen at M1 and change only through one ARCH commit.

### Open owner decisions (recommendation first)
- **O1 Counting scope.** Recommend: the SDK `host` feature, busbar-ffi, busbar-crypto, the artifact crates, busbar-seal and contract's plugin-interface modules stay outside the 35k, as in rc1's own core-lines accounting. Contract's HOST-SIDE modules count if used, and rc3 does not use them. If the owner counts the SDK host side as core, the target is not reachable at parity.
- **O2 Branch name.** Recommend `mr/rw-rc3-core` (lean CI profile, no busbar-ci change). The alternative is `mr/rc3-core` plus a busbar-ci main MR adding `rc3` to the corev3 regex, which needs the owner's approval.
- **O3 The 18:00 target.** Recommend redefining it as "rc3 skeleton + config + (stretch) the bench path serving", with full parity as a later date set from measured milestone velocity after M3.
- **O4 The 1.5.5 migrator.** Recommend that it stays rc1's `busbar-migrate` as a separate binary execed at boot (D3). Folding it in costs about 10k lines.
- **O5 Over-budget at parity.** Recommend: if a crate hits its ceiling with named rows still red, stop and bring the exact number and rows to the owner. Never raise a ceiling silently.
- **O6 In-process root tests.** Recommend black-box twins for all 33, written by rc3 lanes and reviewed against rc1. Retire only by owner ruling.
- **O8 Perf job on rc3.** Recommend one busbar-ci MR adding `mr/rw-rc3-core` to `templates/rc2-perf.yml`'s branch list, plus an rc1 side for that job, folded into the next owner MR batch. Without it, rc3-vs-rc1 numbers need a hand run on the AWS bench box.
- **O9 Signed rc3 build for the 1,987 suite.** Recommend that M9 uses the rehearsal sign path for the rc3 sha, the same way rc1's baseline is produced. That is a MAIN/owner action.
- **O7 Helper cap.** Recommend raising the cap from 3 to about 6 build lanes after M3 (one per crate), if full parity in days rather than weeks matters more than CI load.

## Sources
- Engine dev `250ce477` (shallow clone): `crates/busbar-plugin-sdk/abi.pin`, `include/busbar_plugin.h`, the Cargo workspace, `dist/default/{Cargo.toml,tests}`.
- Engine !3932 and !3894 (API).
- busbar-release `pipeline/engine.yml@live`; busbar-ci `templates/{engine,corev3,corev2,base,macos-engine,red-proof,inputs}.yml@main`.
- reports/CORE-HUNT.md, ARCH/RW-PASS2.md, `corev3/w-rw/blueprint/REWRITE.md` (R16), RC3/DESIGN.md, reports/RC2-PROOF.md.
- Hindsight pages "corev2: new core written fresh on the plugin ABI" and "ABI-FINAL" (past record).
