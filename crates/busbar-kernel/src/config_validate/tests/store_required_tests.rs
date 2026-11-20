// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A `store:` block that IS written must name its module. UD-09 (owner; RULES D12, G) replaced the
//! earlier "every stamped config names a store" refusal (AGREED QM2): config is literal, a config with
//! no `store:` has no store and is judged in `literal_store.rs`. A block written with an empty module
//! is still refused, with its code page.

use super::validate;

#[test]
fn a_store_block_with_an_empty_module_is_refused_with_its_code_page() {
    let deploy = crate::config::deploy_from_yaml_str(
        "config_version: 1\nlisten: 127.0.0.1:8080\nproviders: {}\nstore:\n  module: \"\"\n",
        &crate::config::Grammar::empty(),
    )
    .expect("a stamped document with an empty store module parses; validation refuses it");
    assert!(deploy.store.is_some());
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("resolve the config");
    let errors = validate(&cfg).expect_err("an empty store module is refused");
    let page = format!("{}BUSBAR-3120", crate::diagnostics::ERROR_DOCS_BASE);
    let refusal = errors
        .iter()
        .find(|line| line.starts_with("BUSBAR-3120: "))
        .unwrap_or_else(|| panic!("BUSBAR-3120 among the refusals: {errors:?}"));
    for part in ["store.module must be non-empty", page.as_str()] {
        assert!(refusal.contains(part), "{part}: {refusal}");
    }
}
