// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R18 (a compiled-in plugin is a dropped-in plugin): a `secrets.<module>` block is judged by what
//! the secret image declares of its module-level settings, never by how the image arrived. One
//! stub image, admitted linked and admitted dropped in, gets the identical verdict and text.

use busbar_contract::secret::{SecretAxis, SecretBytes, SecretCalls};
use busbar_contract::secret_ref::{SecretRef, Sugars};

const MODULE: &str = "schema-stub";

/// One stub secret image: `linked` is how it arrived; `settings` whether it declares module-level
/// settings.
struct Stub {
    linked: bool,
    settings: bool,
}

impl SecretAxis for Stub {
    fn declares_module_settings(&self, module: &str) -> bool {
        self.settings && module == MODULE
    }

    fn sugars(&self) -> Sugars {
        Sugars::default()
    }

    fn answers(&self, module: &str) -> bool {
        module == MODULE
    }

    fn linked(&self, module: &str) -> bool {
        self.linked && module == MODULE
    }

    fn resolves_offline(&self, module: &str) -> bool {
        self.linked && module == MODULE
    }

    fn shared(&self, module: &str) -> Result<std::sync::Arc<dyn SecretCalls>, String> {
        Err(format!("the stub opens no instance of '{module}'"))
    }

    fn open(
        &self,
        module: &str,
        _settings: Option<&busbar_contract::plugin_settings::Settings>,
        _resolve: &dyn Fn(&SecretRef) -> Result<SecretBytes, String>,
    ) -> Result<std::sync::Arc<dyn SecretCalls>, String> {
        Err(format!("the stub opens no instance of '{module}'"))
    }
}

fn verdict(axis: &dyn SecretAxis) -> Vec<String> {
    let mut errors = Vec::new();
    super::module_level_secret_refusals(Some(axis), [MODULE], "`key`", &mut errors);
    errors
}

#[test]
fn a_secret_image_without_module_settings_is_refused_the_same_linked_or_dropped_in() {
    let linked = verdict(&Stub {
        linked: true,
        settings: false,
    });
    let dropped = verdict(&Stub {
        linked: false,
        settings: false,
    });
    assert!(
        !dropped.is_empty(),
        "an image that declares no module-level settings refuses a `secrets.{MODULE}` block, \
         whatever its arrival: {dropped:?}"
    );
    assert_eq!(
        linked, dropped,
        "the verdict and its text do not depend on how the image arrived"
    );
    assert!(
        !dropped.iter().any(|line| line.contains("built-in")),
        "the text names no arrival: {dropped:?}"
    );
}

#[test]
fn a_secret_image_that_declares_module_settings_takes_its_block_linked_or_dropped_in() {
    for linked in [true, false] {
        let errors = verdict(&Stub {
            linked,
            settings: true,
        });
        assert!(
            errors.is_empty(),
            "an image that declares module-level settings takes its `secrets.{MODULE}` block \
             (linked: {linked}): {errors:?}"
        );
    }
}
