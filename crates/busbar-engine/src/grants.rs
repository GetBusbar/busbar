// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Deny-by-default caller grant evaluation across planes (`allowed_<term>`).
//!
//! `["*"]` grants every name on a plane; `*` mixed with other entries grants nothing. Admin keys hold no
//! data-plane grants.

use busbar_plugin_sdk::yaml::{self, prelude::*};

/// Wildcard granting every name on a plane when it is the sole entry.
pub const ALL: &str = "*";
const FIELD: &str = "allowed_";
/// Reserved term for `allow_caller_credential`; hyphen prevents collision with plane root terms (`[a-z][a-z0-9_]`).
pub const CALLER: &str = "caller-credential";

/// Per-plane allowlists for a principal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants(Vec<(String, Vec<String>)>);

enum Reach {
    All,
    Listed,
    None,
}

impl Grants {
    /// Builds grants from `(field, names)` pairs (`allowed_<term>` or `allow_caller_credential`).
    pub fn stated<'f>(fields: impl IntoIterator<Item = (&'f str, Vec<String>)>) -> Self {
        let mut out = Vec::new();
        for (field, names) in fields {
            if field == busbar_config::CALLER_GRANT {
                out.push((CALLER.to_owned(), names));
            } else if let Some(term) = field.strip_prefix(FIELD).filter(|t| !t.is_empty()) {
                out.push((term.to_owned(), names));
            }
        }
        Self(out)
    }

    /// Parses grants from a minted key's JSON-encoded field values.
    pub fn of_key(fields: &[(String, String)]) -> Self {
        let pairs = fields.iter().map(|(f, l)| (f.as_str(), names(l)));
        Self::stated(pairs)
    }

    /// Per-plane union across roles; malformed role entries contribute nothing.
    pub fn union(roles: impl IntoIterator<Item = Self>) -> Self {
        let roles: Vec<Self> = roles.into_iter().collect();
        let mut seen: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for role in &roles {
            for (term, names) in &role.0 {
                match role.reach(term) {
                    Reach::None => {}
                    Reach::All => {
                        out.retain(|(t, _)| t != term);
                        out.push((term.clone(), vec![ALL.to_owned()]));
                    }
                    Reach::Listed => {
                        let at = out.iter().position(|(t, _)| t == term).unwrap_or_else(|| {
                            out.push((term.clone(), Vec::new()));
                            out.len() - 1
                        });
                        if let Some((_, held)) = out.get_mut(at) {
                            if !held.iter().any(|h| h == ALL) {
                                for name in names {
                                    if seen.insert((term, name)) {
                                        held.push(name.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Self(out)
    }

    pub fn listed(&self) -> &[(String, Vec<String>)] {
        &self.0
    }

    /// Serializes grants as JSON-encoded `(field, value)` pairs for minted keys.
    pub fn fields(&self) -> Vec<(String, String)> {
        self.0
            .iter()
            .map(|(term, names)| {
                let quoted: Vec<String> = names
                    .iter()
                    .map(|n| busbar_host::errors::quote(n))
                    .collect();
                let field = if term == CALLER {
                    busbar_config::CALLER_GRANT.to_owned()
                } else {
                    format!("{FIELD}{term}")
                };
                (field, format!("[{}]", quoted.join(",")))
            })
            .collect()
    }

    fn names<'a>(&'a self, term: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0
            .iter()
            .filter(move |(t, _)| t == term)
            .flat_map(|(_, names)| names.iter().map(String::as_str))
    }

    fn reach(&self, term: &str) -> Reach {
        let (mut count, mut all) = (0usize, false);
        for name in self.names(term) {
            count += 1;
            all |= name == ALL;
        }
        match (count, all) {
            (0, _) => Reach::None,
            (1, true) => Reach::All,
            (_, true) => Reach::None,
            (_, false) => Reach::Listed,
        }
    }

    impl_one! {
        /// Returns whether `term` permits `name`.
        pub fn permits(&self, term: &str, name: &str) -> bool { !term.is_empty() && !name.is_empty() && self.reaches_any(term, |n| n == name) }
        /// Returns whether any grant exists for `term`.
        pub fn holds(&self, term: &str) -> bool { !term.is_empty() && !matches!(self.reach(term), Reach::None) }
    }

    /// Returns whether any granted name on `term` satisfies `held` (`["*"]` matches unconditionally).
    pub fn reaches_any(&self, term: &str, held: impl Fn(&str) -> bool) -> bool {
        match self.reach(term) {
            Reach::All => true,
            Reach::Listed => self.names(term).any(held),
            Reach::None => false,
        }
    }
}

// Any non-string element rejects the entire list so malformed input cannot widen grants.
fn names(list: &str) -> Vec<String> {
    yaml::from_str::<Value>(list)
        .ok()
        .and_then(|value| {
            value
                .as_sequence()?
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(fields: &[(&str, &str)]) -> Grants {
        let fields: Vec<(String, String)> = fields
            .iter()
            .map(|(f, l)| ((*f).to_owned(), (*l).to_owned()))
            .collect();
        Grants::of_key(&fields)
    }

    #[test]
    fn a_list_grants_its_names_and_a_star_every_name() {
        let listed = key(&[("allowed_pools", r#"["e2e"]"#)]);
        assert!(listed.permits("pools", "e2e"));
        assert!(!listed.permits("pools", "other"));
        assert!(!listed.permits("streams", "e2e"));
        let all = key(&[("allowed_pools", r#"["*"]"#)]);
        assert!(all.permits("pools", "anything"));
        assert!(all.holds("pools") && !all.holds("tools"));
    }

    #[test]
    fn absent_empty_and_mixed_lists_grant_nothing() {
        assert!(!Grants::default().holds("pools"));
        assert!(!key(&[("allowed_pools", "[]")]).holds("pools"));
        let mixed = key(&[("allowed_pools", r#"["*", "e2e"]"#)]);
        assert!(!mixed.permits("pools", "e2e"));
        assert!(!key(&[("pools", r#"["*"]"#)]).holds("pools"));
    }

    #[test]
    fn the_union_of_roles_is_per_plane() {
        let one = key(&[("allowed_pools", r#"["a"]"#)]);
        let two = key(&[("allowed_pools", r#"["b"]"#), ("allowed_tools", r#"["*"]"#)]);
        let union = Grants::union([one, two]);
        assert!(union.permits("pools", "a") && union.permits("pools", "b"));
        assert!(!union.permits("pools", "c"));
        assert!(union.permits("tools", "x"));
        assert!(union.reaches_any("pools", |n| n == "b"));
        assert!(!union.reaches_any("pools", |n| n == "z"));
    }

    #[test]
    fn malformed_non_string_entry_never_widens_wildcard_grant() {
        let bad = key(&[("allowed_pools", r#"["*", 123]"#)]);
        assert!(!bad.holds("pools"));
        assert!(!bad.permits("pools", "e2e"));
    }
}

#[cfg(test)]
mod caller_tests {
    use super::*;

    #[test]
    fn the_caller_credential_grant_is_its_own_kind() {
        let grants = Grants::stated([
            ("allowed_pools", vec!["*".to_owned()]),
            ("allow_caller_credential", vec!["byok".to_owned()]),
        ]);
        assert!(grants.permits(CALLER, "byok"));
        assert!(!grants.permits(CALLER, "other"));
        let plane_only = Grants::stated([("allowed_pools", vec!["*".to_owned()])]);
        assert!(
            !plane_only.holds(CALLER),
            "no plane grant reaches a passthrough set"
        );
        assert!(grants.fields().contains(&(
            "allow_caller_credential".to_owned(),
            r#"["byok"]"#.to_owned()
        )));
    }
}
