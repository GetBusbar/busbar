// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared support for the architecture checks (CORE-ARCHITECTURE-DIET §5 and §7).

mod escapes;
pub mod git_history;
mod lints;
mod no_custody_callers;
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

/// The target branch every change lands on first, and the refspec that fetches its tip.
const TARGET: &str = "refs/remotes/origin/dev";
const TARGET_REFSPEC: &str = "+refs/heads/dev:refs/remotes/origin/dev";

/// The revision the ratchets compare against ([`comparison_base`]'s base).
pub fn base_revision(root: &Path) -> Result<String, String> {
    comparison_base(root).map(|chosen| chosen.base)
}

/// The comparison base for this clone: `BUSBAR_LOC_BASE` and the refs gathered from Git, decided
/// by [`choose_base`].
pub fn comparison_base(root: &Path) -> Result<Base, String> {
    let named = std::env::var("BUSBAR_LOC_BASE").ok();
    let facts = gather(root, explicit_base(named.as_deref()))?;
    choose_base(named.as_deref(), &facts)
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
    /// Whether `HEAD`'s tree is byte-identical to the target tip's tree (a promotion story).
    pub same_tree_as_target: bool,
}

/// The chosen comparison base, and the target tip when the escapes ratchet also compares against it.
#[derive(Debug, PartialEq, Eq)]
pub struct Base {
    pub base: String,
    pub tip: Option<String>,
}

/// The named base, or `None` when the value names none: unset, empty, blank, or GitLab's null
/// commit (all zeros: a tag pipeline's, a schedule's or a branch's first push's before-sha).
pub fn explicit_base(value: Option<&str>) -> Option<&str> {
    let value = value?.trim();
    (!value.is_empty() && !value.bytes().all(|byte| byte == b'0')).then_some(value)
}

/// The comparison base, decided from the named base and the facts alone. A ratchet means "this
/// change does not raise X against the line it lands on", and every change lands on `dev` first:
/// qa, main and the release tags are promotions of dev commits, already judged there. So:
/// - a named base (a dev push's previous dev head) must be a commit in the clone and an ancestor
///   of `HEAD`, and is the base (`HEAD` itself: its first parent);
/// - otherwise the base is the merge base with `origin/dev`, with the tip beside it; on dev's own
///   line (a dev schedule, a qa/main/tag head that is a dev commit) the merge base is `HEAD`
///   itself, and the base is its first parent. Not the previous qa or main head: that range sums
///   many dev changes and would misjudge an owner-approved rise, which holds only from its exact
///   base;
/// - off dev's line, a `HEAD` whose tree is byte-identical to the `origin/dev` tip (a promotion
///   story: a new linear history onto qa ending in the dev tip's exact tree) is that tip's content,
///   already judged on dev, and its base is the tip itself. Its merge base is the old qa head,
///   which may predate a register dev has since added.
///
/// No fail-open: a named base that is no commit or no ancestor, a missing `origin/dev`, a missing
/// merge base or a missing first parent each refuse.
pub fn choose_base(explicit: Option<&str>, facts: &BaseFacts) -> Result<Base, String> {
    let first_parent = |why: &str| {
        facts
            .first_parent
            .clone()
            .map(|base| Base { base, tip: None })
            .ok_or_else(|| {
                format!("{why}, and HEAD has no first parent to compare against, even deepened (no fail-open)")
            })
    };
    if let Some(named) = explicit_base(explicit) {
        return match &facts.explicit {
            None => Err(format!(
                "BUSBAR_LOC_BASE `{named}` is not a commit in this clone, even fetched (no fail-open)"
            )),
            Some((commit, false)) => Err(format!(
                "BUSBAR_LOC_BASE `{named}` ({commit}) is not an ancestor of HEAD {} (no fail-open)",
                facts.head
            )),
            Some((commit, true)) if *commit == facts.head => {
                first_parent("BUSBAR_LOC_BASE names HEAD itself")
            }
            Some((commit, true)) => Ok(Base {
                base: commit.clone(),
                tip: None,
            }),
        };
    }
    let Some(tip) = &facts.target else {
        return Err(
            "the target tip origin/dev does not resolve, even fetched: fetch origin dev (no fail-open)"
                .to_string(),
        );
    };
    let Some(merge_base) = &facts.merge_base else {
        return Err(
            "no merge base with origin/dev: the history is too shallow (no fail-open)".to_string(),
        );
    };
    if *merge_base == facts.head {
        return first_parent("HEAD is on origin/dev's line");
    }
    if facts.same_tree_as_target {
        return Ok(Base {
            base: tip.clone(),
            tip: None,
        });
    }
    Ok(Base {
        base: merge_base.clone(),
        tip: Some(tip.clone()),
    })
}

/// The facts [`choose_base`] reads. A named base or the target tip that does not resolve is
/// fetched once (a named base only when it is a full hex object id); a depth-1 clone holding
/// `HEAD` without its parent is deepened by one commit.
fn gather(root: &Path, named: Option<&str>) -> Result<BaseFacts, String> {
    let resolve = |name: &str| {
        git(
            root,
            &["rev-parse", "--verify", "-q", &format!("{name}^{{commit}}")],
        )
    };
    let fetch = |refspec: &str| {
        let _ = git(
            root,
            &[
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-write-fetch-head",
                "origin",
                refspec,
            ],
        );
    };
    let head = resolve("HEAD").ok_or("HEAD does not resolve")?;
    let explicit = named.and_then(|named| {
        let object_id =
            matches!(named.len(), 40 | 64) && named.bytes().all(|b| b.is_ascii_hexdigit());
        let commit = resolve(named).or_else(|| {
            if object_id {
                fetch(named);
            }
            resolve(named)
        })?;
        let ancestor = git(root, &["merge-base", "--is-ancestor", &commit, &head]).is_some();
        Some((commit, ancestor))
    });
    let target = resolve(TARGET).or_else(|| {
        fetch(TARGET_REFSPEC);
        resolve(TARGET)
    });
    let merge_base = target
        .as_deref()
        .and_then(|tip| git(root, &["merge-base", "HEAD", tip]));
    let first_parent = resolve("HEAD^1").or_else(|| deepened_parent(root, &head));
    let tree = |commit: &str| {
        git(
            root,
            &["rev-parse", "--verify", "-q", &format!("{commit}^{{tree}}")],
        )
    };
    let same_tree_as_target = target
        .as_deref()
        .and_then(tree)
        .is_some_and(|tip_tree| tree(&head).as_deref() == Some(tip_tree.as_str()));
    Ok(BaseFacts {
        head,
        explicit,
        target,
        merge_base,
        first_parent,
        same_tree_as_target,
    })
}

/// `HEAD`'s first parent in a depth-1 clone (CI's on the target branch): deepen the shallow
/// boundary by one commit, then read the parent from `HEAD`'s own commit object, not through the
/// shallow graft, which another test's `--depth=1` fetch may set back at `HEAD`; its objects stay.
fn deepened_parent(root: &Path, head: &str) -> Option<String> {
    let _ = git(
        root,
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--deepen=1",
            "origin",
            TARGET_REFSPEC,
        ],
    );
    git(root, &["cat-file", "commit", head])
        .and_then(|commit| {
            commit
                .lines()
                .take_while(|line| !line.is_empty())
                .find_map(|line| line.strip_prefix("parent ").map(str::to_string))
        })
        .filter(|parent| git(root, &["cat-file", "-e", &format!("{parent}^{{commit}}")]).is_some())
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
            same_tree_as_target: false,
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
        type Expected<'a> = Result<(&'a str, Option<&'a str>), &'a str>;
        type Row<'a> = (&'a str, Option<&'a str>, BaseFacts, Expected<'a>);
        let rows: Vec<Row<'_>> = vec![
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

    /// A promotion story: a new linear history onto qa whose last commit's tree is byte-identical
    /// to origin/dev's tip. Its merge base with dev is the old qa head, which may predate a
    /// register dev has since added; its content is exactly the dev tip, already judged there,
    /// so the ratchets compare against that tip. A named base and dev's own line keep their rules.
    #[test]
    fn a_tree_twin_of_the_dev_tip_compares_against_that_tip() {
        let twin = |facts: BaseFacts| BaseFacts {
            same_tree_as_target: true,
            ..facts
        };
        let off = choose_base(None, &twin(off_the_line())).expect("a tree twin off the line");
        assert_eq!((off.base.as_str(), off.tip.as_deref()), (TIP, None));
        let zeros = choose_base(Some(ZEROS), &twin(off_the_line())).expect("40 zeros are unset");
        assert_eq!((zeros.base.as_str(), zeros.tip.as_deref()), (TIP, None));
        let on = choose_base(None, &twin(on_the_line())).expect("dev's own line");
        assert_eq!((on.base.as_str(), on.tip.as_deref()), (PARENT, None));
        let explicit = choose_base(Some(BEFORE), &named(BEFORE, true, twin(off_the_line())))
            .expect("a named ancestor");
        assert_eq!(
            (explicit.base.as_str(), explicit.tip.as_deref()),
            (BEFORE, None)
        );
        let unresolved = BaseFacts {
            merge_base: None,
            ..twin(off_the_line())
        };
        assert!(choose_base(None, &unresolved).is_err_and(|error| error.contains("no merge base")));
    }
}
