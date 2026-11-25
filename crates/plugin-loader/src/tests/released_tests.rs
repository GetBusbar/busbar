// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The released lines (RELEASE-ENGINE): `pins/<contract>.pin` against `ci/abi.frozen`, the compiled-in table
//! against the file, and what an engine built for release admits and refuses with them.

use std::path::PathBuf;

use busbar_plugin_abi::types::KindCode;
use busbar_plugin_abi::versions::{Build, Contract, Disagree, Line, Version};

use super::{core, kind, speaks_a_released_line};
use crate::agree::{agree, Claim, Claims};

const KINDS: [KindCode; 7] = [
    KindCode::Store,
    KindCode::Secret,
    KindCode::Auth,
    KindCode::Hook,
    KindCode::Export,
    KindCode::Plane,
    KindCode::Transport,
];

/// Every contract as this engine admits it: (its pin file's word, its `ci/abi.frozen` word, the contract).
fn contracts() -> Vec<(&'static str, &'static str, Contract)> {
    let mut all = vec![("core", "mechanism", core())];
    for k in KINDS {
        all.push((k.word(), k.word(), kind(k, crate::admit::kind_fp(k))));
    }
    all
}

/// A file of the repository, by its path from the root.
fn read(path: &str) -> String {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|error| {
        panic!("{path} is readable (scripts/release/released-pins.sh writes pins/): {error}")
    })
}

/// A pin file's lines, read here independently of the build's parser: `<first>.<second> 0x<16 hex>` each.
fn lines_of(path: &str, text: &str) -> Vec<Line> {
    assert!(text.ends_with('\n'), "{path} ends in a newline");
    text.lines()
        .map(|line| {
            let (version, wire) = line
                .split_once(' ')
                .unwrap_or_else(|| panic!("{path}: `{line}` is `<version> 0x<hex>`"));
            let (first, second) = version
                .split_once('.')
                .unwrap_or_else(|| panic!("{path}: `{line}` names `<first>.<second>`"));
            let hex = wire
                .strip_prefix("0x")
                .filter(|hex| {
                    hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
                .unwrap_or_else(|| {
                    panic!("{path}: `{line}` has a 16-digit lower-case fingerprint")
                });
            Line {
                version: Version {
                    first: first.parse().expect("a decimal first number"),
                    second: second.parse().expect("a decimal second number"),
                },
                wire: u64::from_str_radix(hex, 16).expect("hex"),
            }
        })
        .collect()
}

/// `ci/abi.frozen`'s line for `word`: its first number and fingerprint.
fn frozen(text: &str, word: &str) -> (u32, u64) {
    let found: Vec<(u32, u64)> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split(' ');
            if words.next() != Some(word) {
                return None;
            }
            let first = words.next()?.parse().ok()?;
            let wire = u64::from_str_radix(words.next()?.strip_prefix("0x")?, 16).ok()?;
            words.next().is_none().then_some((first, wire))
        })
        .collect();
    assert_eq!(found.len(), 1, "ci/abi.frozen has one `{word}` line");
    found[0]
}

/// Designer 2A-move (15:55): every `pins/<contract>.pin`'s last line is the value `ci/abi.frozen` states for that
/// contract (its first number and its wire fingerprint), at a second number the source has reached; the lines
/// ascend; `pins/` holds exactly the eight contracts.
#[test]
fn every_pin_s_last_line_is_the_frozen_value() {
    let frozen_text = read("ci/abi.frozen");
    for (word, frozen_word, contract) in contracts() {
        let path = format!("pins/{word}.pin");
        let lines = lines_of(&path, &read(&path));
        let last = *lines
            .last()
            .unwrap_or_else(|| panic!("{path} has a released line"));
        let (first, wire) = frozen(&frozen_text, frozen_word);
        assert_eq!(
            first, contract.speaks.first,
            "ci/abi.frozen `{frozen_word}` is the first number the source speaks"
        );
        assert_eq!(
            last.version.first, first,
            "{path}: the last line's first number is ci/abi.frozen's"
        );
        assert_eq!(
            last.wire, wire,
            "{path}: the last line's fingerprint is ci/abi.frozen's `{frozen_word}`"
        );
        assert!(
            last.version.second <= contract.speaks.second,
            "{path}: a released second number the source has not reached"
        );
        for pair in lines.windows(2) {
            assert!(
                pair[0].version < pair[1].version,
                "{path}: lines ascend, one per version"
            );
        }
    }
    let mut files: Vec<String> =
        std::fs::read_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../pins"))
            .expect("pins/ is readable")
            .map(|entry| {
                entry
                    .expect("a pins/ entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
    files.sort();
    let mut want: Vec<String> = contracts()
        .iter()
        .map(|(word, _, _)| format!("{word}.pin"))
        .collect();
    want.sort();
    assert_eq!(
        files, want,
        "pins/ holds one lock file per contract and nothing else"
    );
}

/// The released table admission reads is the pin file, compiled in (one form, read once, at build).
#[test]
fn the_loader_table_is_the_pin_file() {
    for (word, _, contract) in contracts() {
        let path = format!("pins/{word}.pin");
        assert_eq!(
            contract.released,
            lines_of(&path, &read(&path)).as_slice(),
            "{path}: the compiled-in released lines"
        );
    }
}

/// The predicate a release-engine build holds of its own contracts: its version AND its fingerprint.
#[test]
fn a_contract_speaks_a_released_line_only_with_its_version_and_fingerprint() {
    const V30: Version = Version {
        first: 3,
        second: 0,
    };
    const V31: Version = Version {
        first: 3,
        second: 1,
    };
    const LINES: [Line; 1] = [Line {
        version: V30,
        wire: 0xA,
    }];
    let at = |speaks, wire| Contract {
        name: "store",
        speaks,
        wire,
        released: &LINES,
    };
    assert!(speaks_a_released_line(&at(V30, 0xA)));
    assert!(
        !speaks_a_released_line(&at(V31, 0xA)),
        "an unreleased version"
    );
    assert!(
        !speaks_a_released_line(&at(V30, 0xB)),
        "an altered fingerprint"
    );
    assert!(!speaks_a_released_line(&Contract {
        released: &[],
        ..at(V30, 0xA)
    }));
}

/// Designer 2B-console 15:51 (4b): a release-engine build's own contracts are each one of its released lines;
/// otherwise it would refuse its own plugins. (The same is asserted at compile time in a release-engine build.)
#[cfg(feature = "release-engine")]
#[test]
fn a_release_engine_speaks_a_released_line_of_every_contract() {
    assert_eq!(crate::agree::build(), Build::Release);
    for (word, _, contract) in contracts() {
        assert!(
            speaks_a_released_line(&contract),
            "{word}: this release-engine build speaks {} wire {:#018x}, which pins/{word}.pin does not release",
            contract.speaks,
            contract.wire
        );
    }
}

/// The dev-stamped refusal fixture (designer 2A-move 15:55 point 4: it must differ from the released line, else
/// it is admitted). It DIFFERS IN VERSION: the next unreleased second number after the last released core line,
/// at the SAME fingerprint (what a dev build at the label stamps once the label moves past the release). A dev
/// engine at that label admits it; an engine built for release refuses it with the release sentence. The
/// fingerprint variant (released version, altered fingerprint) is refused too, by fingerprint. Every released
/// line of every contract is admitted by a release engine.
#[test]
fn a_release_engine_admits_the_released_lines_and_refuses_a_dev_stamp() {
    let core = core();
    let claim = |line: Line| Claim {
        version: line.version,
        wire: line.wire,
    };
    let core_last = *core
        .released
        .last()
        .expect("pins/core.pin has a released line");
    for k in KINDS {
        let of_kind = kind(k, crate::admit::kind_fp(k));
        let kind_last = *of_kind
            .released
            .last()
            .unwrap_or_else(|| panic!("pins/{}.pin has a released line", k.word()));
        let released = Claims {
            core: claim(core_last),
            kind: k,
            of_kind: claim(kind_last),
        };
        assert!(
            agree(Build::Release, &released, &core, &of_kind).is_ok(),
            "{}: an engine built for release admits the released lines",
            k.word()
        );
    }

    let secret = kind(KindCode::Secret, crate::admit::kind_fp(KindCode::Secret));
    let secret_last = *secret
        .released
        .last()
        .expect("pins/secret.pin has a released line");
    let released = Claims {
        core: claim(core_last),
        kind: KindCode::Secret,
        of_kind: claim(secret_last),
    };
    let next = Version {
        first: core_last.version.first,
        second: core_last.version.second + 1,
    };
    let at_label = Contract {
        speaks: next,
        wire: core_last.wire,
        ..core
    };
    let dev_stamp = Claims {
        core: Claim {
            version: next,
            wire: core_last.wire,
        },
        ..released
    };
    assert!(
        agree(Build::Dev, &dev_stamp, &at_label, &secret).is_ok(),
        "a dev engine at the label admits the dev stamp"
    );
    let no = agree(Build::Release, &dev_stamp, &at_label, &secret)
        .expect_err("an engine built for release refuses a version no released line names");
    assert!(no.is_core);
    assert_eq!(no.why, Disagree::Unreleased { version: next });
    assert!(no.want_text().contains("loads released builds only"));

    let altered = Claims {
        core: Claim {
            version: core_last.version,
            wire: core_last.wire ^ 1,
        },
        ..released
    };
    let no = agree(Build::Release, &altered, &core, &secret)
        .expect_err("a released version with another fingerprint is refused");
    assert_eq!(
        no.why,
        Disagree::Fingerprint {
            version: core_last.version
        }
    );
}
