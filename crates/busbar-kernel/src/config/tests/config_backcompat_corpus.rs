// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CONFIG BACK-COMPAT CORPUS GATE — the resolved BILLING/LIMITS surface is byte-stable.
//!
//! WHAT THIS GUARDS. An operator's `config.yaml` says what their deployment charges and caps:
//! the per-token `rate_card`, the per-model and global token defaults, the `reasoning_effort_budgets`
//! ladder, the flat `per_request_fee`, and the `groups:` limit tree (every `tokens_*`/`budget`/
//! `requests`/`concurrent` cap, its window, its pool scope, its downgrade rule). `config::resolve`
//! lowers that YAML into the effective settings the cost model and governance actually enforce. This
//! gate SNAPSHOTS that resolved surface for a corpus of representative 1.5.x-style configs and pins
//! each snapshot to a blessed golden.
//!
//! WHY IT EXISTS NOW. 1.6.0's M3 config-noun eviction moves the PARSING of `rate_card` / `models` /
//! `limits` out of busbar-core and into the plane crate that owns them. The whole promise of that move is that it changes
//! WHERE the config is parsed, not WHAT an operator's YAML resolves to. This baseline — blessed from
//! the CURRENT behavior — is that promise written down: after the eviction, every golden here
//! must still be byte-identical. A refactor that quietly drops a cache tier, reorders a group's
//! limits, flips a default, or rounds a rate turns this RED before it can ship.
//!
//! WHAT THE SNAPSHOT CAPTURES, and what it deliberately does NOT. It renders ONLY the billing/limits
//! projection of the resolved `RootCfg`, in a stable, sorted, timestamp-free text form:
//!   * `per_request_fee`,
//!   * `pools.limits.default_max_tokens` and the four `reasoning_effort_budgets` rungs, as written,
//!   * `rate_card` — every model's four per-token tiers (a `BTreeMap`, already ordered),
//!   * `models.*` — the resolved per-model caps (`default_max_tokens`, `max_requests`, `max_concurrent`),
//!   * `groups.*` — each group's `enabled`/`parent` and its ordered limits (metric, amount, window,
//!     pool scope, on-exhaust behavior, downgrade target) plus any `child_default` template.
//!
//! ROOT-TERM-CUT: the corpus is written in the 1.6.0 shape the upgrade moves a 1.5.x file to: root
//! `models:`, `rate_card:` and `per_request_fee:` sit inside the plane's `pools:` block (lanes
//! priced by `units.<tier>`, the fee as `fees.per_request`). The snapshot reads each from where it
//! now lives and renders it in the SAME text, so every golden is byte-identical to its 1.5.x
//! baseline.
//!
//! It does NOT capture listen addresses, auth, providers, TLS, or anything else — narrowing the
//! snapshot to the money surface is what makes a RED here MEAN "billing/limits resolution changed"
//! rather than "some unrelated field moved".
//!
//! ADDING A CORPUS MEMBER. Drop a `*.yaml` in `tests/backcompat-corpus/`; the test discovers it.
//! Bless its golden with `BLESS_BACKCOMPAT_CORPUS=1 cargo test -p busbar-kernel config_backcompat`.
//! Bless ONLY when the change to the resolved output is intended and reviewed — an unexplained
//! re-bless is the exact regression this gate is here to stop.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::{DeployCfg, ProviderDef};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/config/tests/backcompat-corpus")
}

fn corpus_configs() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(corpus_dir())
        .expect("read the back-compat corpus directory")
        .map(|entry| {
            entry
                .expect("read a back-compat corpus directory entry")
                .path()
        })
        .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
        .collect();
    v.sort();
    v
}

/// The admitted provider plane serving `proto-a`, the dialect every corpus provider resolves to here,
/// keeping its members in its `pools:` block where the plane declares them.
fn corpus_plane() -> crate::plane_driver::provider_catalog::ProviderPlane {
    crate::tests::pools_plane(crate::tests::LLM, &["proto-a"])
}

fn defs_for(deploy: &DeployCfg) -> HashMap<String, ProviderDef> {
    deploy
        .providers
        .keys()
        .map(|name| {
            let def: ProviderDef = busbar_contract::yaml::from_str(
                "{ protocol: proto-a, base_url: \"https://provider.invalid\" }",
            )
            .expect("the fixed ProviderDef literal parses");
            (name.clone(), def)
        })
        .collect()
}

/// The corpus members are 1.5.x operator configs, which spell credentials `{ env: … }`. Since
/// db6f4149aa core declares no source shorthand itself: an admitted secret source owner declares
/// it. Read the corpus as a deployment whose admitted source declares that word (the snapshot
/// excludes providers, so the credential spelling never reaches the golden).
fn corpus_sources() -> busbar_contract::secret_ref::Sugars {
    use busbar_contract::plugin_settings::sugar_words::{
        REWRITE_SUGAR, REWRITE_SUGAR_ROLE, SUGAR_ROLE_FILL,
    };
    let mut sources = busbar_contract::secret_ref::Sugars::default();
    sources
        .declare(
            "corpus-source",
            &[
                (REWRITE_SUGAR, "env".into(), "slot".into()),
                (REWRITE_SUGAR_ROLE, "env".into(), SUGAR_ROLE_FILL.into()),
            ],
        )
        .expect("the corpus source declares one shorthand");
    sources
}

/// A lane's unit rate in micro-units, spelled as the 1.5.x float rendering spelled the same figure
/// (`3`, `0.3`, `3.75`, `0.075`); a unit the lane does not price is `unpriced`.
fn rate(
    units: &std::collections::BTreeMap<String, busbar_kernel_ledger::cost::UnitRate>,
    class: &str,
) -> String {
    let Some(rate) = units.get(class) else {
        return "unpriced".to_owned();
    };
    let nanos = rate.nanos_per_unit();
    let (whole, frac) = (nanos / 1_000, nanos % 1_000);
    if frac == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{frac:03}")
            .trim_end_matches('0')
            .to_owned()
    }
}

fn snapshot(cfg: &super::RootCfg, deploy: &DeployCfg) -> String {
    use busbar_contract::yaml::{MappingExt as _, ValueExt as _};
    use std::fmt::Write as _;
    let mut s = String::new();

    let fee = cfg
        .plane_fees
        .get(crate::tests::LLM)
        .map_or(0, |fees| fees.per_request);
    let _ = writeln!(s, "per_request_fee = {fee}");
    // The token limits are the plane's own (`pools.limits`, ROOT-TERM-CUT): rendered as its
    // block hands them to the plane, `-` where unwritten (the plane applies its own default).
    let block = crate::tests::pools_block(deploy);
    let limit = |path: &[&str]| {
        path.iter()
            .try_fold(&block, |value, key| value.get(*key))
            .and_then(|value| value.as_u64())
            .map_or_else(|| "-".to_string(), |v| v.to_string())
    };
    let _ = writeln!(
        s,
        "pools.limits.default_max_tokens = {}",
        limit(&["limits", "default_max_tokens"])
    );
    let rung = |name: &str| limit(&["limits", "reasoning_effort_budgets", name]);
    let _ = writeln!(
        s,
        "pools.limits.reasoning_effort_budgets = minimal={} low={} medium={} high={}",
        rung("minimal"),
        rung("low"),
        rung("medium"),
        rung("high")
    );

    s.push_str("rate_card:\n");
    // The resolved card: the plane's lanes, composed under its plane.
    let lanes = cfg.rate_card.iter().flatten().filter_map(|(key, entry)| {
        let (plane, lane) = busbar_kernel_ledger::cost::split_plane_lane(key);
        (plane == crate::tests::LLM && !lane.is_empty()).then_some((lane, entry))
    });
    let mut absent = true;
    for (model, r) in lanes {
        absent = false;
        let _ = writeln!(
            s,
            "  {model}: input={} output={} cache_read={} cache_write={}",
            rate(&r.units, "input"),
            rate(&r.units, "output"),
            rate(&r.units, "cache_read"),
            rate(&r.units, "cache_write"),
        );
    }
    if absent {
        s.push_str("  <absent>\n");
    }

    s.push_str("models:\n");
    let mut model_names: Vec<String> = block
        .get("models")
        .and_then(|models| models.as_mapping())
        .into_iter()
        .flat_map(|models| models.keys())
        .filter_map(|name| name.as_str().map(str::to_owned))
        .collect();
    model_names.sort();
    for name in model_names {
        let m = crate::tests::pools_model(deploy, &name);
        let dmt = m
            .params
            .get("default_max_tokens")
            .and_then(busbar_contract::yaml::ValueExt::as_u64)
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        let mc = m
            .max_concurrent
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        let _ = writeln!(
            s,
            "  {name}: default_max_tokens={dmt} max_requests={} max_concurrent={mc}",
            m.max_requests,
        );
    }

    s.push_str("groups:\n");
    for (name, g) in &cfg.groups {
        let parent = g.parent.as_deref().unwrap_or("-");
        let _ = writeln!(s, "  {name}: enabled={} parent={parent}", g.enabled);
        for l in &g.limits {
            s.push_str("    limit: ");
            s.push_str(&render_limit(l));
            s.push('\n');
        }
        if let Some(cd) = &g.child_default {
            for l in &cd.limits {
                s.push_str("    child_default.limit: ");
                s.push_str(&render_limit(l));
                s.push('\n');
            }
        }
    }

    s
}

fn render_limit(l: &super::LimitCfg) -> String {
    let per = l.per.map_or("-", |w| w.as_str());
    let scope = l
        .scope
        .as_ref()
        .map_or_else(|| "-".to_string(), |s| format!("{}:{}", s.kind, s.value));
    let on_exhaust = match l.on_exhaust {
        None => "-",
        Some(super::groups::OnExhaust::Block) => "block",
        Some(super::groups::OnExhaust::Downgrade) => "downgrade",
    };
    let downgrade_to = l
        .downgrade_to
        .as_ref()
        .map_or_else(|| "-".to_string(), |s| format!("{}:{}", s.kind, s.value));
    format!(
        "metric={} amount={} per={per} scope={scope} on_exhaust={on_exhaust} downgrade_to={downgrade_to}",
        l.metric.as_str(),
        l.amount,
    )
}

fn snapshot_for(config_path: &Path) -> String {
    // A 1.5.5 limit's `pool:` scope key is the llm plane's declared scope kind: bind that plane, as
    // a boot that admits plane-llm does, before any limit is read.
    crate::tests::bind_llm_plane();
    let yaml = std::fs::read_to_string(config_path)
        .unwrap_or_else(|e| panic!("read corpus config {}: {e}", config_path.display()));
    let grammar = crate::tests::with_pools_plane(
        crate::config::Grammar::new(corpus_sources(), Default::default(), Vec::new()),
        crate::tests::LLM,
    );
    let deploy = crate::config::deploy_from_yaml_str(&yaml, &grammar)
        .unwrap_or_else(|e| panic!("parse corpus config {}: {e}", config_path.display()));
    let defs = defs_for(&deploy);
    // A real boot resolves against the admitted provider planes (41ba31d8d2): admit the one plane that
    // serves the corpus's provider dialect, as production admits that plane.
    let cfg = super::resolve_with_provider_planes(&deploy, &defs, &[corpus_plane()])
        .map(|resolved| resolved.config)
        .unwrap_or_else(|errs| {
            panic!(
                "resolve refused corpus config {}:\n  - {}",
                config_path.display(),
                errs.join("\n  - ")
            )
        });
    snapshot(&cfg, &deploy)
}

fn golden_path(config_path: &Path) -> PathBuf {
    config_path.with_extension("snap")
}

/// A 1.5.5-shaped `limits:` config still parses and resolves after the pre-release limits and
/// drain keys were removed: none of them existed in 1.5.5, so its operator's surface is unchanged.
#[test]
fn a_1_5_5_limits_config_parses_and_resolves_after_the_pre_release_key_removal() {
    let snap = snapshot_for(&corpus_dir().join("03_limits_and_effort_budgets.yaml"));
    assert!(
        snap.contains("pools.limits.default_max_tokens = 2048\n"),
        "{snap}"
    );
    assert!(
        snap.contains(
            "pools.limits.reasoning_effort_budgets = minimal=512 low=2000 medium=10000 high=50000\n"
        ),
        "{snap}"
    );
}

#[test]
fn resolved_billing_and_limits_config_is_byte_stable() {
    let configs = corpus_configs();
    assert!(
        configs.len() >= 5,
        "the back-compat corpus looks empty or truncated ({} configs). It should hold the \
         representative billing/limits configs in tests/backcompat-corpus/.",
        configs.len()
    );

    let bless = std::env::var("BLESS_BACKCOMPAT_CORPUS").as_deref() == Ok("1");
    let mut failures: Vec<String> = Vec::new();

    for config in &configs {
        let name = config
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let got = snapshot_for(config);
        let golden = golden_path(config);

        if bless {
            std::fs::write(&golden, &got)
                .unwrap_or_else(|e| panic!("bless {}: {e}", golden.display()));
            continue;
        }

        let want = match std::fs::read_to_string(&golden) {
            Ok(w) => w,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                failures.push(format!(
                    "[{name}] NO GOLDEN at {}. Bless it with \
                     BLESS_BACKCOMPAT_CORPUS=1 after confirming the resolved output is correct.\n\
                     --- resolved billing/limits snapshot ---\n{got}",
                    golden.display()
                ));
                continue;
            }
            Err(error) => panic!("read golden {}: {error}", golden.display()),
        };

        if got != want {
            failures.push(format!(
                "[{name}] RESOLVED BILLING/LIMITS CONFIG CHANGED.\n\
                 An operator's YAML now resolves to DIFFERENT effective settings than the blessed \
                 baseline. If this change is INTENDED and reviewed, re-bless with \
                 BLESS_BACKCOMPAT_CORPUS=1; otherwise it is a back-compat regression (M3's config \
                 eviction must preserve this surface byte-for-byte).\n\
                 --- expected (golden) ---\n{want}\n--- got (current resolve) ---\n{got}"
            ));
        }
    }

    assert!(
        !bless,
        "goldens re-blessed from current behavior; unset BLESS_BACKCOMPAT_CORPUS and re-run to verify."
    );
    assert!(
        failures.is_empty(),
        "{} corpus config(s) resolved to a DIFFERENT billing/limits surface than their blessed \
         baseline:\n\n{}",
        failures.len(),
        failures.join("\n\n========================================\n\n")
    );
}
