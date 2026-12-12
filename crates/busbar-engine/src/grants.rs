// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve (RC3-DESIGN §1.6 step 6): the one judgement of a caller's grant, identical for every plane (rc1's
//! `plane_grants::grant`). KEY ACCESS IS DENY BY DEFAULT: a principal reaches only what its grant names. Per plane,
//! `allowed_<root term>` (the term exactly as the plane declares it): a list is those names, `["*"]` every name the
//! plane serves, `[]` or absent none. `*` beside other names grants nothing of that plane. Across a principal's roles
//! the union is per plane. An admin key carries no data-plane grant.

use busbar_plugin_sdk::yaml::{self, prelude::*};

/// The name that grants every name of its plane, when it is the plane's only one.
pub const ALL: &str = "*";
/// The prefix of every grant field.
const FIELD: &str = "allowed_";
/// The grant term `allow_caller_credential` is held under: the member sets whose callers may bring their own upstream
/// key. No plane's root term can be it (a root term is `[a-z][a-z0-9_]`), so no plane grant reaches it.
pub const CALLER: &str = "caller-credential";

/// One principal's grant: per plane root term, the names its list holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants(Vec<(String, Vec<String>)>);

enum Reach {
    All,
    Listed,
    None,
}

impl Grants {
    /// The grant `fields` state (`allowed_<term>` and its names; any other field grants nothing).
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

    /// A minted key's grant: each field with its list as JSON text.
    pub fn of_key(fields: &[(String, String)]) -> Self {
        Self::stated(
            fields
                .iter()
                .map(|(field, list)| (field.as_str(), names(list))),
        )
    }

    /// The union of `roles`, per plane: each plane reaches what any role reaches of it (`*` from one role stands
    /// alone). A role whose list of a plane is malformed adds nothing for it.
    pub fn union(roles: impl IntoIterator<Item = Self>) -> Self {
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for role in roles {
            for (term, names) in &role.0 {
                match role.reach(term) {
                    Reach::None => {}
                    Reach::All => {
                        out.retain(|(t, _)| t != term);
                        out.push((term.clone(), vec![ALL.to_owned()]));
                    }
                    Reach::Listed => {
                        let at = match out.iter().position(|(t, _)| t == term) {
                            Some(at) => at,
                            None => {
                                out.push((term.clone(), Vec::new()));
                                out.len() - 1
                            }
                        };
                        if let Some((_, held)) = out.get_mut(at) {
                            if !held.iter().any(|h| h == ALL) {
                                for name in names {
                                    if !held.contains(name) {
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

    /// Per plane root term, the names its list holds.
    pub fn listed(&self) -> &[(String, Vec<String>)] {
        &self.0
    }

    /// The grant as a key's fields: each plane's `allowed_<term>` and its names as a JSON list (what a self-serve
    /// key minted from it holds).
    pub fn fields(&self) -> Vec<(String, String)> {
        self.0
            .iter()
            .map(|(term, names)| {
                let quoted: Vec<String> = names
                    .iter()
                    .map(|name| busbar_errors::quote(name))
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

    /// Whether the grant reaches `name` of the plane whose root term is `term`.
    pub fn permits(&self, term: &str, name: &str) -> bool {
        if term.is_empty() || name.is_empty() {
            return false;
        }
        match self.reach(term) {
            Reach::All => true,
            Reach::Listed => self.names(term).any(|n| n == name),
            Reach::None => false,
        }
    }

    /// Whether the grant reaches any name of the plane `term` at all (judged before the plane is asked).
    pub fn holds(&self, term: &str) -> bool {
        !term.is_empty() && !matches!(self.reach(term), Reach::None)
    }

    /// Whether the grant names some name `held` holds (`["*"]` reaches every one): a list naming none of a plane's
    /// names reaches nothing there, whatever the request asks for.
    pub fn reaches_any(&self, term: &str, held: impl Fn(&str) -> bool) -> bool {
        match self.reach(term) {
            Reach::All => true,
            Reach::Listed => self.names(term).any(held),
            Reach::None => false,
        }
    }
}

/// The names of one JSON list (anything else names none).
fn names(list: &str) -> Vec<String> {
    yaml::from_str::<Value>(list)
        .ok()
        .and_then(|value| {
            value.as_sequence().map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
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
