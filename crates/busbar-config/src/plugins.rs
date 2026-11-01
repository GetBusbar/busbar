// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Parses `plugins:` policy and referenced module names into `busbar_host::image::dir::Plugins`.

use crate::load::refuse;
use busbar_host::errors::Refusal;
use busbar_host::image::dir::{Plugins, DEFAULT_DIR};
use busbar_host::image::fetch::FetchSpec;
use busbar_plugin_sdk::yaml::prelude::*;

const DOWNLOAD_HOST: &str = "https://getbusbar.com/download";
const RELEASE_HOST: &str = "https://github.com";

fn parse_fetch_entry(i: usize, entry: &Value) -> Result<FetchSpec, Refusal> {
    let at = format!("plugins.fetch[{i}]");
    let bad = |m: &str| refuse(format!("{at}: {m}"));
    let pairs = entry
        .as_mapping()
        .ok_or_else(|| bad("must be a mapping (`release:`, `url:`, or `env:`)"))?;
    for (k, _) in pairs {
        let k = k.as_str().ok_or_else(|| bad("non-string key"))?;
        if !matches!(
            k,
            "release" | "url" | "env" | "sha256" | "filename" | "file" | "repo" | "version"
        ) {
            return Err(refuse(format!("{at}: unknown field `{k}`")));
        }
    }
    let fname_opt = text(entry, "filename").or_else(|| text(entry, "file"));
    let pin = |v| hex64(v).ok_or_else(|| bad("`sha256` must be a quoted 64-digit hex string"));
    let mut sha256 = entry.get("sha256").map(pin).transpose()?;
    let tail = |u: &str| {
        u.split(['?', '#'])
            .next()
            .unwrap_or(u)
            .rsplit('/')
            .next()
            .unwrap_or("plugin.tar.gz")
            .to_owned()
    };
    let (url, def) = if let Some(rel) = text(entry, "release") {
        let (rp, tag) = rel
            .trim()
            .split_once('@')
            .ok_or_else(|| bad("release expects `org/repo@tag`"))?;
        let (own, repo) = rp
            .split_once('/')
            .ok_or_else(|| bad("release expects `org/repo@tag`"))?;
        if !own.eq_ignore_ascii_case("GetBusbar")
            || repo.is_empty()
            || repo.contains('/')
            || repo.contains("..")
            || tag.is_empty()
            || tag.contains('/')
            || tag.contains("..")
        {
            return Err(bad("release expects `GetBusbar/<repo>@<tag>`"));
        }
        let f = fname_opt
            .clone()
            .unwrap_or_else(|| format!("{repo}.tar.gz"));
        (format!("{DOWNLOAD_HOST}/{repo}/{tag}/{f}"), f)
    } else if let Some(u) = text(entry, "url") {
        let f = tail(&u);
        (u, f)
    } else if let Some(var) = text(entry, "env") {
        let raw = std::env::var(var.trim()).map_err(|_| bad("env variable is not set"))?;
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(bad("env variable is empty"));
        }
        let (u, s) = match raw.rsplit_once('@') {
            Some((u, s)) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
                (u.to_owned(), Some(s.to_ascii_lowercase()))
            }
            _ => (raw.to_owned(), None),
        };
        sha256 = sha256.or(s);
        let f = tail(&u);
        (u, f)
    } else if let (Some(repo), Some(ver)) = (text(entry, "repo"), text(entry, "version")) {
        let f = fname_opt
            .clone()
            .unwrap_or_else(|| format!("{}.tar.gz", repo.rsplit('/').next().unwrap_or(&repo)));
        let pre = if ver.starts_with('v') { "" } else { "v" };
        let url = format!("{RELEASE_HOST}/{repo}/releases/download/{pre}{ver}/{f}");
        (url, f)
    } else {
        let why = "entry has no source; write `release: org/repo@tag`, `url:`, or `env:`";
        return Err(bad(why));
    };
    Ok(FetchSpec {
        url,
        sha256,
        filename: fname_opt.unwrap_or(def),
    })
}

impl_one! {
    fn hex64(value: &Value) -> Option<String> { value.as_str().map(|s| s.trim().to_ascii_lowercase()).filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())) }
    fn text(value: &Value, key: &str) -> Option<String> { value.get(key).and_then(Value::as_str).map(str::to_owned) }
    fn flag(value: Option<&Value>, key: &str) -> bool { value.and_then(|v| v.get(key)).and_then(Value::as_bool) == Some(true) }
}

fn seq(value: Option<&Value>) -> &[Value] {
    value
        .and_then(Value::as_sequence)
        .map_or(&[], Vec::as_slice)
}

fn map(value: Option<&Value>) -> &[(Value, Value)] {
    value.and_then(Value::as_mapping).map_or(&[], Vec::as_slice)
}

fn words(value: Option<&Value>) -> Vec<String> {
    seq(value)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// The document's plugin facts. 1.5.5's `allow_unsigned` and `allow_third_party`, both on, read as the
/// `allow_untrusted: true` the upgrade writes for them.
pub(crate) fn read(doc: &Value) -> Result<Plugins, Refusal> {
    let block = doc.get("plugins");
    let trust = block.and_then(|b| b.get("trust"));
    let allow_untrusted = match trust.and_then(|t| t.get("allow_untrusted")) {
        Some(value) => value.as_bool().unwrap_or(false),
        None => flag(trust, "allow_unsigned") && flag(trust, "allow_third_party"),
    };
    let publishers = seq(trust.and_then(|t| t.get("publishers")))
        .iter()
        .map(|p| {
            let keys = seq(p.get("keys")).iter().map(|k| {
                let r = k.get("revoked");
                let revoked = !matches!(r, None | Some(Value::Null | Value::Bool(false)))
                    && !matches!(r, Some(Value::Text(s)) if s.eq_ignore_ascii_case("false"));
                (text(k, "public_key").unwrap_or_default(), revoked)
            });
            let name = text(p, "name").unwrap_or_default();
            (name, words(p.get("plugins")), keys.collect())
        })
        .collect();
    // An unquoted `1.10` reads as the number 1.1, a lower floor than the one written: a version is text or refused.
    let floor = |(name, version): &(Value, Value)| match (name.as_str(), version.as_str()) {
        (Some(name), Some(version)) => Ok((name.to_owned(), version.to_owned())),
        _ => {
            let name = name.as_str().unwrap_or("<a name that is not text>");
            let why = format!("plugins.min_versions.{name} must be a version written as text; quote it, such as \"1.10\"");
            Err(refuse(why))
        }
    };
    let min_versions = map(block.and_then(|b| b.get("min_versions")))
        .iter()
        .map(floor)
        .collect::<Result<_, _>>()?;
    let identity: Vec<(String, String)> = map(doc.get("identity-providers"))
        .iter()
        .filter_map(|(n, d)| {
            let name = n.as_str()?;
            let m = text(d, "module").unwrap_or_else(|| name.to_owned());
            Some((name.to_owned(), m.trim().to_owned()))
        })
        .collect();
    // A chain member names an identity provider (its module answers) or a module itself.
    let chain = seq(doc.get("auth").and_then(|a| a.get("chain")))
        .iter()
        .filter_map(|e| e.as_str().map(str::to_owned).or_else(|| text(e, "module")))
        .map(|w| {
            identity
                .iter()
                .find(|(n, m)| *n == w && !m.is_empty())
                .map_or(w, |(_, m)| m.clone())
        })
        .collect();
    let hooks = map(doc.get("hooks"))
        .iter()
        .filter_map(|(n, h)| {
            text(h, "module")
                .or_else(|| text(h, "plugin"))
                .or_else(|| n.as_str().map(str::to_owned))
        })
        .collect();
    let mut fetch = Vec::new();
    if let Some(raw_fetch) = block.and_then(|b| b.get("fetch")).filter(|v| !v.is_null()) {
        let items = raw_fetch
            .as_sequence()
            .ok_or_else(|| refuse("plugins.fetch: must be a list".into()))?;
        for (i, entry) in items.iter().enumerate() {
            fetch.push(parse_fetch_entry(i, entry)?);
        }
    }
    let dir = block
        .and_then(|b| text(b, "dir"))
        .unwrap_or_else(|| DEFAULT_DIR.to_owned());
    let fips_strict = match trust
        .and_then(|t| t.get("fips_strict"))
        .filter(|v| !v.is_null())
    {
        Some(v) => v
            .as_bool()
            .ok_or_else(|| refuse("plugins.trust.fips_strict: expected a boolean".into()))?,
        None => busbar_host::is_fips_active(),
    };
    Ok(Plugins {
        enabled: flag(block, "enabled"),
        dir,
        allow_untrusted,
        fips_strict,
        publishers,
        min_versions,
        store: doc.get("store").and_then(|s| text(s, "module")),
        chain,
        identity,
        hooks,
        fetch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugins(text: &str) -> Plugins {
        crate::load::read(text).expect("settles").plugins
    }

    #[test]
    fn an_absent_block_is_disabled_in_the_default_dir() {
        let p = plugins("auth: {chain: [anonymous]}\n");
        assert!(!p.enabled && !p.allow_untrusted);
        assert_eq!(p.dir, DEFAULT_DIR);
        assert_eq!(p.chain, ["anonymous"]);
    }

    #[test]
    fn the_1_5_5_opt_ins_read_as_allow_untrusted_only_together() {
        let both = "plugins: {enabled: true, dir: d, trust: {allow_unsigned: true, allow_third_party: true}}\n";
        let p = plugins(both);
        assert!(p.enabled && p.allow_untrusted);
        assert_eq!(p.dir, "d");
        let one = "plugins: {trust: {allow_unsigned: true}}\n";
        assert!(!plugins(one).allow_untrusted);
    }

    #[test]
    fn module_words_are_read_from_every_section() {
        let p = plugins(
            "store: {module: kv}\nidentity-providers:\n  corp: {module: oidc}\nauth: {chain: [corp, keys]}\n\
             hooks:\n  audit: {kind: tap, module: webrequest}\n\
             plugins:\n  trust:\n    publishers:\n      - {name: acme, plugins: [a], keys: [{public_key: ab, revoked: true}]}\n",
        );
        assert_eq!(p.store.as_deref(), Some("kv"));
        assert_eq!(p.chain, ["oidc", "keys"]);
        assert_eq!(p.identity, [("corp".to_owned(), "oidc".to_owned())]);
        assert_eq!(p.hooks, ["webrequest"]);
        assert_eq!(
            p.publishers,
            [(
                "acme".to_owned(),
                vec!["a".to_owned()],
                vec![("ab".to_owned(), true)]
            )]
        );
    }

    #[test]
    fn non_boolean_revoked_fails_closed_and_numeric_min_version_is_refused() {
        let p = plugins(
            "plugins:\n  min_versions:\n    foo: \"1.6\"\n  trust:\n    publishers:\n      - {name: acme, plugins: [a], keys: [{public_key: ab, revoked: \"true\"}]}\n",
        );
        assert_eq!(p.publishers[0].2, vec![("ab".to_owned(), true)]);
        assert_eq!(p.min_versions.get("foo").map(String::as_str), Some("1.6"));
        let doc = busbar_plugin_sdk::yaml::from_str("plugins: { min_versions: { foo: 1.10 } }");
        assert!(
            read(&doc.expect("a document")).is_err(),
            "1.10 would be read as 1.1"
        );
    }

    #[test]
    fn plugins_fetch_supports_release_url_env_and_refuses_unknown_shapes() {
        let sha = "a".repeat(64);
        std::env::set_var(
            "BUSBAR_TEST_SB08_URL",
            format!("https://cdn.example.com/custom.tar.gz@{sha}"),
        );
        let p = plugins(&format!(
            "plugins:\n  enabled: true\n  trust:\n    fips_strict: true\n  fetch:\n\
             \x20   - release: \"GetBusbar/store-sqlite@v1.6.0\"\n      sha256: \"{sha}\"\n\
             \x20   - url: \"https://example.com/p.tar.gz\"\n\
             \x20   - env: \"BUSBAR_TEST_SB08_URL\"\n"
        ));
        assert!(p.fips_strict);
        assert_eq!(p.fetch.len(), 3);
        assert_eq!(
            p.fetch[0].url,
            "https://getbusbar.com/download/store-sqlite/v1.6.0/store-sqlite.tar.gz"
        );
        assert_eq!(p.fetch[0].filename, "store-sqlite.tar.gz");
        assert_eq!(p.fetch[0].sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(p.fetch[1].url, "https://example.com/p.tar.gz");
        assert_eq!(p.fetch[2].url, "https://cdn.example.com/custom.tar.gz");
        assert_eq!(p.fetch[2].sha256.as_deref(), Some(sha.as_str()));
        assert!(crate::load::read("plugins:\n  fetch:\n    - bogus: \"nope\"\n").is_err());
        assert!(crate::load::read("plugins:\n  fetch:\n    - release: \"bad-no-at\"\n").is_err());
        assert!(
            crate::load::read("plugins:\n  fetch:\n    - release: \"OtherOrg/repo@v1.0.0\"\n")
                .is_err()
        );
        assert!(crate::load::read(
            "plugins:\n  fetch:\n    - release: \"GetBusbar/repo@v1/evil\"\n"
        )
        .is_err());
        assert!(crate::load::read("plugins:\n  trust:\n    fips_strict: \"yes\"\n").is_err());
    }

    #[test]
    fn fix1_a_fetch_digest_that_is_not_a_hex_string_is_refused_never_dropped() {
        let fetch = |sha: &str| {
            crate::load::read(&format!(
                "plugins:\n  fetch:\n    - {{url: \"https://cdn.example/p.tar.gz\", sha256: {sha}}}\n"
            ))
        };
        for bad in ["{env: SHA}", "[a]", "1234", "null", "\"\"", "\"abc\""] {
            let refused = fetch(bad).expect_err(bad);
            assert!(refused.text.contains("sha256"), "{}", refused.text);
        }
        let sha = "ab".repeat(32);
        let settled = fetch(&format!("\"{sha}\"")).expect("a quoted digest");
        assert_eq!(settled.plugins.fetch[0].sha256, Some(sha));
    }
}
