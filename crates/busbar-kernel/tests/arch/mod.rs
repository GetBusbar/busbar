// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared support for the architecture checks (CORE-ARCHITECTURE-DIET §5 and §7).

mod escapes;
pub mod git_history;
mod lints;
pub mod scan;

use std::path::Path;
use std::process::Command;

/// `git` in the workspace, or `None` when it fails.
pub fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// The revision the ratchet compares against: the merge base with the target branch.
///
/// In a merge-request pipeline the qualifier fetches the current `dev` head, so `FETCH_HEAD` is
/// an ancestor of the candidate and is the base. On `dev` itself the base is the first parent,
/// which covers the whole merged change. `BUSBAR_LOC_BASE` names a base explicitly.
pub fn base_revision(root: &Path) -> Option<String> {
    let head = git(root, &["rev-parse", "HEAD"])?;
    let mut candidates = Vec::new();
    if let Ok(explicit) = std::env::var("BUSBAR_LOC_BASE") {
        candidates.push(explicit);
    }
    candidates.extend(
        ["FETCH_HEAD", "refs/remotes/origin/dev", "refs/heads/dev"]
            .into_iter()
            .map(str::to_string),
    );
    for candidate in candidates {
        let Some(commit) = git(
            root,
            &[
                "rev-parse",
                "--verify",
                "-q",
                &format!("{candidate}^{{commit}}"),
            ],
        ) else {
            continue;
        };
        if let Some(base) = git(root, &["merge-base", "HEAD", &commit]) {
            if base != head {
                return Some(base);
            }
        }
    }
    git(root, &["rev-parse", "--verify", "-q", "HEAD^1"])
}

/// What the clone says about the comparison base: `HEAD`, the named base, the target tip and the
/// commits around them. Gathered from Git; [`choose_base`] decides from it alone.
#[derive(Debug, Default, Clone)]
pub struct BaseFacts {
    /// `HEAD` as a commit.
    pub head: String,
    /// The named base (`BUSBAR_LOC_BASE`) as a commit, and whether it is an ancestor of `HEAD`;
    /// `None` when none is named or it is no commit in this clone.
    pub explicit: Option<(String, bool)>,
    /// The target tip, `refs/remotes/origin/dev`; `None` when it does not resolve.
    pub target: Option<String>,
    /// The merge base of `HEAD` and the target tip.
    pub merge_base: Option<String>,
    /// `HEAD`'s first parent.
    pub first_parent: Option<String>,
}

/// The chosen comparison base, and the target tip when the escapes ratchet also compares against it.
#[derive(Debug, PartialEq, Eq)]
pub struct Base {
    pub base: String,
    pub tip: Option<String>,
}

/// The base resolution as it stands: the named base when it resolves, then the merge base with the
/// target, then `HEAD^1`.
pub fn choose_base(explicit: Option<&str>, facts: &BaseFacts) -> Result<Base, String> {
    let _ = explicit;
    if let Some((commit, true)) = &facts.explicit {
        if *commit != facts.head {
            return Ok(Base {
                base: commit.clone(),
                tip: None,
            });
        }
    }
    if facts.target.is_some() {
        if let Some(merge_base) = &facts.merge_base {
            if *merge_base != facts.head {
                return Ok(Base {
                    base: merge_base.clone(),
                    tip: None,
                });
            }
        }
    }
    facts
        .first_parent
        .clone()
        .map(|base| Base { base, tip: None })
        .ok_or_else(|| "no base revision".to_string())
}

/// A tracked file as it was at `revision`, or `None` when it did not exist there.
pub fn file_at(root: &Path, revision: &str, path: &str) -> Option<String> {
    git(root, &["show", &format!("{revision}:{path}")])
}

#[cfg(test)]
mod base_choice {
    use super::{choose_base, BaseFacts};

    const HEAD: &str = "1111111111111111111111111111111111111111";
    const PARENT: &str = "2222222222222222222222222222222222222222";
    const TIP: &str = "3333333333333333333333333333333333333333";
    const MERGE_BASE: &str = "4444444444444444444444444444444444444444";
    const BEFORE: &str = "5555555555555555555555555555555555555555";
    const ZEROS: &str = "0000000000000000000000000000000000000000";

    /// A branch off origin/dev (or a qa/main head carrying its own commits): the merge base is
    /// below HEAD.
    fn off_the_line() -> BaseFacts {
        BaseFacts {
            head: HEAD.to_string(),
            explicit: None,
            target: Some(TIP.to_string()),
            merge_base: Some(MERGE_BASE.to_string()),
            first_parent: Some(PARENT.to_string()),
        }
    }

    /// HEAD on origin/dev's line: a dev push or schedule, or a qa/main/tag head that is a dev commit.
    fn on_the_line() -> BaseFacts {
        BaseFacts {
            merge_base: Some(HEAD.to_string()),
            target: Some(HEAD.to_string()),
            ..off_the_line()
        }
    }

    fn named(commit: &str, ancestor: bool, facts: BaseFacts) -> BaseFacts {
        BaseFacts {
            explicit: Some((commit.to_string(), ancestor)),
            ..facts
        }
    }

    #[test]
    fn the_base_is_chosen_from_the_named_base_and_the_refs_that_resolve() {
        // (row, BUSBAR_LOC_BASE, facts, Ok((base, tip)) or Err(a word of the refusal))
        let rows: Vec<(
            &str,
            Option<&str>,
            BaseFacts,
            Result<(&str, Option<&str>), &str>,
        )> = vec![
            (
                "unset, off the line",
                None,
                off_the_line(),
                Ok((MERGE_BASE, Some(TIP))),
            ),
            (
                "unset, on the line: the first parent",
                None,
                on_the_line(),
                Ok((PARENT, None)),
            ),
            (
                "empty is unset",
                Some(""),
                off_the_line(),
                Ok((MERGE_BASE, Some(TIP))),
            ),
            (
                "blank is unset",
                Some("  "),
                on_the_line(),
                Ok((PARENT, None)),
            ),
            // A tag, a schedule or a branch's first push: GitLab's before-sha is forty zeros.
            (
                "40 zeros are unset",
                Some(ZEROS),
                off_the_line(),
                Ok((MERGE_BASE, Some(TIP))),
            ),
            (
                "40 zeros on the line",
                Some(ZEROS),
                on_the_line(),
                Ok((PARENT, None)),
            ),
            (
                "a real ancestor: the previous dev head",
                Some(BEFORE),
                named(BEFORE, true, on_the_line()),
                Ok((BEFORE, None)),
            ),
            (
                "the named base is HEAD itself: its first parent",
                Some(HEAD),
                named(HEAD, true, on_the_line()),
                Ok((PARENT, None)),
            ),
            (
                "a sha that is no ancestor of HEAD",
                Some(BEFORE),
                named(BEFORE, false, on_the_line()),
                Err("not an ancestor"),
            ),
            (
                "a sha not in the clone",
                Some(BEFORE),
                on_the_line(),
                Err("not a commit"),
            ),
            (
                "origin/dev missing, even fetched",
                None,
                BaseFacts {
                    target: None,
                    merge_base: None,
                    ..off_the_line()
                },
                Err("origin/dev does not resolve"),
            ),
            (
                "no merge base with origin/dev",
                None,
                BaseFacts {
                    merge_base: None,
                    ..off_the_line()
                },
                Err("no merge base"),
            ),
            (
                "on the line without a first parent",
                None,
                BaseFacts {
                    first_parent: None,
                    ..on_the_line()
                },
                Err("no first parent"),
            ),
        ];
        let mut failures = Vec::new();
        for (row, env, facts, want) in rows {
            let got = choose_base(env, &facts);
            let pass = match (&got, &want) {
                (Ok(chosen), Ok((base, tip))) => {
                    chosen.base == *base && chosen.tip.as_deref() == *tip
                }
                (Err(error), Err(word)) => error.contains(word),
                _ => false,
            };
            if !pass {
                failures.push(format!("{row}: got {got:?}, want {want:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
