// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The member-set config vocabulary every plane shares, as neutral words. A member's own keys are
//! read by the kernel's one member reader (`busbar_kernel::config::member_sets`).

/// Controls whose credential reaches the provider through `upstream_credentials` (the sdk's).
pub use busbar_plugin_sdk::config::UpstreamCreds;

pub mod outbound_styles;

/// Why [`outbound_owner`] found no single owner for an outbound style word (IF §12.10 item 3, §12.18).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerRefusal {
    /// No admitted auth plugin declares the word as a D_OUTBOUND_STYLE item.
    None,
    /// Several do, in admission order.
    Several(Vec<Box<str>>),
}

impl OwnerRefusal {
    /// Core's CONFIG text for the binding `binding` (operator vocabulary, e.g. `auth.<p>-outbound`).
    #[must_use]
    pub fn text(&self, binding: &str, word: &str) -> String {
        match self {
            Self::None => format!(
                "`{binding}`: no admitted auth plugin implements the outbound style `{word}`; write `module:`"
            ),
            Self::Several(owners) => format!(
                "`{binding}`: several admitted auth plugins implement the outbound style `{word}`: {}; write `module:`",
                owners.join(", ")
            ),
        }
    }
}

/// The owner of an outbound style word: the unique admitted auth plugin (identity, in admission order) whose
/// D_OUTBOUND_STYLE items contain `word`. The one pure function K9's `resolve_styles` and K6's implicit
/// bindings share (IF §12.18); core keeps no style-to-plugin table.
pub fn outbound_owner<'s, 'w, S: AsRef<[&'w str]>>(
    styles: &[(&'s str, S)],
    word: &str,
) -> Result<&'s str, OwnerRefusal> {
    let mut owners = styles
        .iter()
        .filter(|(_, words)| words.as_ref().contains(&word))
        .map(|(identity, _)| *identity);
    match (owners.next(), owners.next()) {
        (Some(only), None) => Ok(only),
        (None, _) => Err(OwnerRefusal::None),
        (Some(first), Some(second)) => Err(OwnerRefusal::Several(
            [first, second]
                .into_iter()
                .chain(owners)
                .map(Box::from)
                .collect(),
        )),
    }
}
