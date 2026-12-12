// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `plugins:` block and the module words a document names that a dropped-in plugin may have to supply
//! (`store.module`, `auth.chain`, `identity-providers`, the `hooks:` registry), read into the plugins directory's
//! own value (busbar-host `image::dir`), which judges them.

use busbar_host::image::dir::{Plugins, DEFAULT_DIR};
use busbar_host::image::fetch::FetchSpec;
use busbar_plugin_sdk::yaml::prelude::*;

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn flag(value: Option<&Value>, key: &str) -> bool {
    value
        .and_then(|v| v.get(key))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn words(value: Option<&Value>) -> Vec<String> {
    let items = value.and_then(Value::as_sequence).into_iter().flatten();
    items.filter_map(Value::as_str).map(str::to_owned).collect()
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
    let publishers = trust.and_then(|t| t.get("publishers"));
    let publishers = publishers
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten();
    let publishers = publishers
        .map(|p| {
            let keys = p.get("keys").and_then(Value::as_sequence).into_iter();
            let keys = keys.flatten().map(|k| {
                let key = text(k, "public_key").unwrap_or_default();
                (key, flag(Some(k), "revoked"))
            });
            let name = text(p, "name").unwrap_or_default();
            (name, words(p.get("plugins")), keys.collect())
        })
        .collect();
    let floors = block.and_then(|b| b.get("min_versions"));
    let min_versions = floors.and_then(Value::as_mapping).into_iter().flatten();
    let min_versions = min_versions
        .filter_map(|(k, v)| Some((k.as_str()?.to_owned(), v.as_str()?.to_owned())))
        .collect();
    let providers = doc.get("identity-providers").and_then(Value::as_mapping);
    let identity: Vec<(String, String)> = providers
        .into_iter()
        .flatten()
        .filter_map(|(name, def)| {
            let module = text(def, "module").unwrap_or_default();
            Some((name.as_str()?.to_owned(), module.trim().to_owned()))
        })
        .collect();
    // A chain member names an identity provider (its module answers) or a module itself.
    let chain = doc.get("auth").and_then(|a| a.get("chain"));
    let chain = chain.and_then(Value::as_sequence).into_iter().flatten();
    let chain = chain
        .filter_map(|e| e.as_str().map(str::to_owned).or_else(|| text(e, "module")))
        .map(|word| {
            let defined = identity.iter().find(|(n, m)| *n == word && !m.is_empty());
            defined.map_or(word, |(_, module)| module.clone())
        })
        .collect();
    let hooks = doc.get("hooks").and_then(Value::as_mapping);
    let hooks = hooks
        .into_iter()
        .flatten()
        .filter_map(|(_, h)| text(h, "module").or_else(|| text(h, "plugin")))
        .collect();
    let fetch = block
        .and_then(|b| b.get("fetch"))
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let filename_opt = text(entry, "filename").or_else(|| text(entry, "file"));
            let url = if let Some(u) = text(entry, "url") {
                u
            } else if let (Some(repo), Some(ver)) = (text(entry, "repo"), text(entry, "version")) {
                let fname = filename_opt.clone().unwrap_or_else(|| {
                    format!("{}.tar.gz", repo.rsplit('/').next().unwrap_or(&repo))
                });
                let tag = if ver.starts_with('v') {
                    ver
                } else {
                    format!("v{ver}")
                };
                const RELEASE_HOST: &str = "https://github.com";
                format!("{RELEASE_HOST}/{repo}/releases/download/{tag}/{fname}")
            } else {
                return None;
            };
            let filename = filename_opt.unwrap_or_else(|| {
                let clean = url.split(['?', '#']).next().unwrap_or(&url);
                clean
                    .rsplit('/')
                    .next()
                    .unwrap_or("plugin.tar.gz")
                    .to_owned()
            });
            let sha256 = text(entry, "sha256").map(|s| s.trim().to_ascii_lowercase());
            Some(FetchSpec {
                url,
                sha256,
                filename,
            })
        })
        .collect();
    Plugins {
        enabled: flag(block, "enabled"),
        dir: block
            .and_then(|b| text(b, "dir"))
            .unwrap_or_else(|| DEFAULT_DIR.to_owned()),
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
