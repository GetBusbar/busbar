// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `plugins:` block and the module words a document names that a dropped-in plugin may have to supply
//! (`store.module`, `auth.chain`, `identity-providers`, the `hooks:` registry), read into the plugins directory's
//! own value (busbar-host `image::dir`), which judges them.

use busbar_host::image::dir::{Plugins, DEFAULT_DIR};
use busbar_host::image::fetch::FetchSpec;
use busbar_plugin_sdk::yaml::prelude::*;

const RELEASE_HOST: &str = "https://github.com";

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn flag(value: Option<&Value>, key: &str) -> bool {
    value.and_then(|v| v.get(key)).and_then(Value::as_bool) == Some(true)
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
pub(crate) fn read(doc: &Value) -> Plugins {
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
    let min_versions = map(block.and_then(|b| b.get("min_versions")))
        .iter()
        .filter_map(|(k, v)| {
            let f = match v {
                Value::Text(s) => Some(s.clone()),
                Value::Integer(n) => Some(i128::from(*n).to_string()),
                _ => v.as_f64().map(|n| n.to_string()),
            }?;
            Some((k.as_str()?.to_owned(), f))
        })
        .collect();
    let identity: Vec<(String, String)> = map(doc.get("identity-providers"))
        .iter()
        .filter_map(|(n, d)| {
            let m = text(d, "module").unwrap_or_default();
            Some((n.as_str()?.to_owned(), m.trim().to_owned()))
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
        .filter_map(|(_, h)| text(h, "module").or_else(|| text(h, "plugin")))
        .collect();
    let fetch = seq(block.and_then(|b| b.get("fetch")))
        .iter()
        .filter_map(|entry| {
            let fname_opt = text(entry, "filename").or_else(|| text(entry, "file"));
            let url = if let Some(u) = text(entry, "url") {
                u
            } else if let (Some(repo), Some(ver)) = (text(entry, "repo"), text(entry, "version")) {
                let f = fname_opt.clone().unwrap_or_else(|| {
                    format!("{}.tar.gz", repo.rsplit('/').next().unwrap_or(&repo))
                });
                let pre = if ver.starts_with('v') { "" } else { "v" };
                format!("{RELEASE_HOST}/{repo}/releases/download/{pre}{ver}/{f}")
            } else {
                return None;
            };
            let filename = fname_opt.unwrap_or_else(|| {
                let c = url.split(['?', '#']).next().unwrap_or(&url);
                c.rsplit('/').next().unwrap_or("plugin.tar.gz").to_owned()
            });
            let sha256 = text(entry, "sha256").map(|s| s.trim().to_ascii_lowercase());
            Some(FetchSpec {
                url,
                sha256,
                filename,
            })
        })
        .collect();
    let dir = block
        .and_then(|b| text(b, "dir"))
        .unwrap_or_else(|| DEFAULT_DIR.to_owned());
    Plugins {
        enabled: flag(block, "enabled"),
        dir,
        allow_untrusted,
        publishers,
        min_versions,
        store: doc.get("store").and_then(|s| text(s, "module")),
        chain,
        identity,
        hooks,
        fetch,
    }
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
    fn non_boolean_revoked_fails_closed_and_numeric_min_version_is_preserved() {
        let p = plugins(
            "plugins:\n  min_versions:\n    foo: 1.6\n  trust:\n    publishers:\n      - {name: acme, plugins: [a], keys: [{public_key: ab, revoked: \"true\"}]}\n",
        );
        assert_eq!(p.publishers[0].2, vec![("ab".to_owned(), true)]);
        assert_eq!(p.min_versions.get("foo").map(String::as_str), Some("1.6"));
    }
}
