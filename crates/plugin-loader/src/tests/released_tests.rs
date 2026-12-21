// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for compiled-in released pin files against `abi.frozen` and release-engine admission.

use std::path::PathBuf;

use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{Build, Contract, Disagree, Line, Version};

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

fn contracts() -> Vec<(&'static str, &'static str, Contract)> {
    let mut all = vec![("core", "generic", core())];
    for k in KINDS {
        all.push((k.word(), k.word(), kind(k, crate::admit::kind_fp(k))));
    }
    all
}

fn read(path: &str) -> String {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|error| {
        panic!("{path} is readable (scripts/release/released-pins.sh writes pins/): {error}")
    })
}

fn lines_of(path: &str, text: &str) -> Vec<Line> {
    assert!(
        text.is_empty() || text.ends_with('\n'),
        "{path} ends in a newline"
    );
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
    assert_eq!(
        found.len(),
        1,
        "crates/busbar-plugin-sdk/abi.frozen has one `{word}` line"
    );
    found[0]
}

fn frozen_against_pins(bound: bool, lines: &[Line], frozen: Line) -> Result<(), String> {
    if let Some(line) = lines
        .iter()
        .find(|line| line.version == frozen.version && line.wire != frozen.wire)
    {
        return Err(format!(
            "{} is released at {:#018x}, crates/busbar-plugin-sdk/abi.frozen says {:#018x}: a released line is never edited",
            line.version, line.wire, frozen.wire
        ));
    }
    let Some(last) = lines.last() else {
        return if bound {
            Err(format!(
                "an rc or final build has a released line, the frozen value {} {:#018x}; the file is empty",
                frozen.version, frozen.wire
            ))
        } else {
            Ok(())
        };
    };
    if *last == frozen || (!bound && frozen.version > last.version) {
        return Ok(());
    }
    Err(format!(
        "the last line {} {:#018x} against the frozen value {} {:#018x}: {}",
        last.version,
        last.wire,
        frozen.version,
        frozen.wire,
        if bound {
            "an rc or final build releases exactly the frozen value"
        } else {
            "the frozen value is the last line or a strictly higher version"
        }
    ))
}

#[test]
fn a_pin_file_stands_against_the_frozen_value_as_ruled() {
    const fn l(first: u32, second: u32, wire: u64) -> Line {
        Line {
            version: Version { first, second },
            wire,
        }
    }
    let frozen = l(3, 1, 0xA);
    let table: [(&str, &[Line], bool, bool); 16] = [
        // (case, pin lines, off a tag passes, on an rc/final passes)
        ("empty", &[], true, false),
        ("last equals frozen", &[l(3, 1, 0xA)], true, true),
        (
            "earlier lines, last equals frozen",
            &[l(2, 0, 0x1), l(3, 0, 0x2), l(3, 1, 0xA)],
            true,
            true,
        ),
        (
            "frozen a higher second, other fingerprint",
            &[l(3, 0, 0xB)],
            true,
            false,
        ),
        (
            "frozen a higher second, same fingerprint",
            &[l(3, 0, 0xA)],
            true,
            false,
        ),
        ("frozen a higher first", &[l(2, 7, 0xC)], true, false),
        (
            "frozen a higher first, same fingerprint",
            &[l(2, 7, 0xA)],
            true,
            false,
        ),
        (
            "same version, other fingerprint",
            &[l(3, 1, 0xB)],
            false,
            false,
        ),
        (
            "same version, other fingerprint, after earlier lines",
            &[l(3, 0, 0xA), l(3, 1, 0xB)],
            false,
            false,
        ),
        ("frozen below the last line", &[l(3, 2, 0xA)], false, false),
        (
            "frozen below the last line, other fingerprint",
            &[l(3, 2, 0xD)],
            false,
            false,
        ),
        ("frozen below the last first", &[l(4, 0, 0xA)], false, false),
        (
            "frozen released earlier, a later line after it",
            &[l(3, 1, 0xA), l(3, 2, 0xE)],
            false,
            false,
        ),
        (
            "frozen released earlier at another fingerprint, a later line after it",
            &[l(3, 1, 0xB), l(3, 2, 0xE)],
            false,
            false,
        ),
        (
            "last equals frozen after a lower first",
            &[l(1, 0, 0x9), l(3, 1, 0xA)],
            true,
            true,
        ),
        (
            "same version, fingerprint one bit off",
            &[l(3, 1, 0xA ^ 0x1)],
            false,
            false,
        ),
    ];
    for (case, lines, off_tag, on_tag) in table {
        assert_eq!(
            frozen_against_pins(false, lines, frozen).is_ok(),
            off_tag,
            "off a tag: {case}: {:?}",
            frozen_against_pins(false, lines, frozen)
        );
        assert_eq!(
            frozen_against_pins(true, lines, frozen).is_ok(),
            on_tag,
            "on an rc or final: {case}: {:?}",
            frozen_against_pins(true, lines, frozen)
        );
    }
}

#[test]
fn every_pin_file_stands_against_the_frozen_value() {
    let frozen_text = read("crates/busbar-plugin-sdk/abi.frozen");
    let bound = super::binds(option_env!("RELEASE_KIND"));
    for (word, frozen_word, contract) in contracts() {
        let path = format!("pins/{word}.pin");
        let lines = lines_of(&path, &read(&path));
        for line in &lines {
            assert_ne!(
                line.wire, 0,
                "{path}: `{}` carries the 0x0 placeholder, not a fingerprint",
                line.version
            );
        }
        let (first, base) = frozen(&frozen_text, frozen_word);
        assert_eq!(
            first, contract.speaks.first,
            "crates/busbar-plugin-sdk/abi.frozen `{frozen_word}` is the first number the source speaks"
        );
        // Core minor revisions use `generic.minor <second>` (from `abi.frozen` when frozen, else `abi.pin` off-tag).
        let wire = if frozen_word == "generic" {
            let spoken = |text: &str| {
                text.lines().find_map(|line| {
                    let (second, wire) = line.strip_prefix("generic.minor ")?.split_once(' ')?;
                    if second.parse::<u32>().ok()? != contract.speaks.second {
                        return None;
                    }
                    u64::from_str_radix(wire.strip_prefix("0x")?, 16).ok()
                })
            };
            let wire = match spoken(&frozen_text) {
                Some(wire) => wire,
                None => {
                    assert!(
                        !bound,
                        "an rc or final build releases core {}: crates/busbar-plugin-sdk/abi.frozen has no `generic.minor {}` line",
                        contract.speaks,
                        contract.speaks.second
                    );
                    spoken(&read("crates/busbar-plugin-sdk/abi.pin")).unwrap_or_else(|| {
                        panic!(
                            "crates/busbar-plugin-sdk/abi.pin has a `generic.minor {}` line",
                            contract.speaks.second
                        )
                    })
                }
            };
            if let Some(released) = lines.iter().find(|line| line.version.second == 0) {
                assert_eq!(
                    released.wire, base,
                    "{path}: the released {first}.0 line is the frozen BASE `generic` line"
                );
            }
            wire
        } else {
            base
        };
        let at_frozen = Line {
            version: contract.speaks,
            wire,
        };
        if let Err(why) = frozen_against_pins(bound, &lines, at_frozen) {
            panic!(
                "{path} against crates/busbar-plugin-sdk/abi.frozen `{frozen_word}` (RELEASE_KIND {:?}): {why}",
                option_env!("RELEASE_KIND")
            );
        }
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

#[test]
fn a_dev_engine_admits_an_image_built_from_its_own_source() {
    let core = core();
    for k in KINDS {
        let of_kind = kind(k, crate::admit::kind_fp(k));
        let own = Claims {
            core: Claim {
                version: core.speaks,
                wire: core.wire,
            },
            kind: k,
            of_kind: Claim {
                version: of_kind.speaks,
                wire: of_kind.wire,
            },
        };
        let agreed = agree(Build::Dev, &own, &core, &of_kind);
        assert!(
            agreed.is_ok(),
            "{}: a dev engine refuses its own build {} wire {:#018x} ({:?}): pins/{}.pin releases that version \
             at another fingerprint",
            k.word(),
            of_kind.speaks,
            of_kind.wire,
            agreed.map(|_| ()).map_err(|refused| refused.why),
            k.word()
        );
    }
}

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
        stamped: &[],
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

#[cfg(feature = "release-engine")]
#[test]
fn a_release_engine_speaks_a_released_line_of_every_contract() {
    assert_eq!(crate::agree::build(), Build::Release);
    if !super::binds(option_env!("RELEASE_KIND")) {
        return;
    }
    for (word, _, contract) in contracts() {
        assert!(
            speaks_a_released_line(&contract),
            "{word}: this release-engine build speaks {} wire {:#018x}, which pins/{word}.pin does not release",
            contract.speaks,
            contract.wire
        );
    }
}

fn with_a_released_line(contract: Contract) -> Contract {
    if !contract.released.is_empty() {
        return contract;
    }
    let first: &'static [Line] = Box::leak(Box::new([Line {
        version: contract.speaks,
        wire: contract.wire,
    }]));
    Contract {
        released: first,
        ..contract
    }
}

#[test]
fn a_release_engine_admits_the_released_lines_and_refuses_a_dev_stamp() {
    let core = with_a_released_line(core());
    let claim = |line: Line| Claim {
        version: line.version,
        wire: line.wire,
    };
    let core_last = *core.released.last().expect("a released core line");
    for k in KINDS {
        let of_kind = with_a_released_line(kind(k, crate::admit::kind_fp(k)));
        let kind_last = *of_kind
            .released
            .last()
            .unwrap_or_else(|| panic!("a released {} line", k.word()));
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

    let secret = with_a_released_line(kind(
        KindCode::Secret,
        crate::admit::kind_fp(KindCode::Secret),
    ));
    let secret_last = *secret.released.last().expect("a released secret line");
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
        stamped: &[],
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

#[test]
fn the_own_contract_assertion_binds_rc_and_final_builds_only() {
    let table: [(Option<&str>, bool); 14] = [
        (Some("rc"), true),
        (Some("final"), true),
        (None, false),
        (Some(""), false),
        (Some("qa"), false),
        (Some("main"), false),
        (Some("nightly"), false),
        (Some("tag"), false),
        (Some("RC"), false),
        (Some("Final"), false),
        (Some("rc "), false),
        (Some("finals"), false),
        (Some("r"), false),
        (Some("rc.1"), false),
    ];
    for (kind, bound) in table {
        assert_eq!(super::binds(kind), bound, "RELEASE_KIND {kind:?}");
    }
}

#[test]
fn a_zero_fingerprint_is_not_a_pin_line() {
    let parsed: [Line; 1] = super::parse("2.0 0x00000000000000a1\n");
    assert_eq!(
        parsed[0],
        Line {
            version: Version {
                first: 2,
                second: 0
            },
            wire: 0xa1
        }
    );
    let zero = std::panic::catch_unwind(|| super::parse::<1>("2.0 0x0000000000000000\n"));
    assert!(zero.is_err(), "a 0x0 pin line is refused");
}

#[cfg(unix)]
fn script_tree(tag: &str, wire: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-released-pins-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["scripts/release", "ci", "crates/busbar-plugin-sdk/src"] {
        std::fs::create_dir_all(dir.join(sub)).expect("a scratch directory");
    }
    std::fs::write(
        dir.join("scripts/release/released-pins.sh"),
        read("scripts/release/released-pins.sh"),
    )
    .expect("the script copy");
    let mut versions = String::new();
    let mut frozen = String::new();
    for (name, frozen_word) in [
        ("CORE", "generic"),
        ("STORE", "store"),
        ("SECRET", "secret"),
        ("AUTH", "auth"),
        ("HOOK", "hook"),
        ("EXPORT", "export"),
        ("PLANE", "plane"),
        ("TRANSPORT", "transport"),
    ] {
        versions.push_str(&format!(
            "pub const {name}: u32 = 2;\npub const {name}_MINOR: u32 = 0;\n"
        ));
        frozen.push_str(&format!("{frozen_word} 2 {wire}\n"));
    }
    std::fs::write(
        dir.join("crates/busbar-plugin-sdk/src/versions.rs"),
        versions,
    )
    .expect("the versions.rs copy");
    std::fs::write(dir.join("crates/busbar-plugin-sdk/abi.frozen"), frozen)
        .expect("the abi.frozen copy");
    dir
}

#[cfg(unix)]
fn run_script(dir: &std::path::Path, args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new("bash")
        .arg(dir.join("scripts/release/released-pins.sh"))
        .args(args)
        .output()
        .expect("bash runs the script");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[cfg(unix)]
#[test]
fn the_script_refuses_a_zero_fingerprint() {
    let zero = script_tree("zero", "0x0000000000000000");
    let (ok, stderr) = run_script(&zero, &[]);
    assert!(
        !ok,
        "the script refuses a 0x0 crates/busbar-plugin-sdk/abi.frozen line: {stderr}"
    );
    assert!(stderr.contains("0x0"), "it names the placeholder: {stderr}");
    assert!(
        !zero.join("pins/core.pin").exists(),
        "nothing is written from a placeholder"
    );
    std::fs::create_dir_all(zero.join("pins")).expect("pins/");
    std::fs::write(zero.join("pins/core.pin"), "2.0 0x0000000000000000\n").expect("a 0x0 pin");
    let (ok, stderr) = run_script(&zero, &["--check"]);
    assert!(!ok, "--check refuses a 0x0 pin line: {stderr}");
    let _ = std::fs::remove_dir_all(&zero);

    let real = script_tree("real", "0x00000000000000a1");
    let (ok, stderr) = run_script(&real, &[]);
    assert!(ok, "a real fingerprint is written: {stderr}");
    assert_eq!(
        std::fs::read_to_string(real.join("pins/core.pin")).expect("pins/core.pin"),
        "2.0 0x00000000000000a1\n"
    );
    let (ok, stderr) = run_script(&real, &["--check"]);
    assert!(ok, "--check passes what the script wrote: {stderr}");
    let _ = std::fs::remove_dir_all(&real);
}

#[cfg(unix)]
#[test]
fn the_script_releases_a_core_minor_at_its_revision_line() {
    let dir = script_tree("minor", "0x00000000000000a1");
    let versions = dir.join("crates/busbar-plugin-sdk/src/versions.rs");
    let text = std::fs::read_to_string(&versions)
        .expect("the versions.rs copy")
        .replace(
            "pub const CORE_MINOR: u32 = 0;",
            "pub const CORE_MINOR: u32 = 1;",
        );
    std::fs::write(&versions, text).expect("core speaks 2.1");
    std::fs::create_dir_all(dir.join("pins")).expect("pins/");
    std::fs::write(dir.join("pins/core.pin"), "2.0 0x00000000000000a1\n").expect("released 2.0");
    let (ok, stderr) = run_script(&dir, &[]);
    assert!(!ok, "no `generic.minor 1` line: refused: {stderr}");
    assert!(stderr.contains("generic.minor 1"), "{stderr}");
    let frozen = dir.join("crates/busbar-plugin-sdk/abi.frozen");
    let mut text = std::fs::read_to_string(&frozen).expect("the abi.frozen copy");
    text.push_str("generic.minor 1 0x00000000000000b2\n");
    std::fs::write(&frozen, text).expect("the core 2.1 revision line");
    let (ok, stderr) = run_script(&dir, &[]);
    assert!(ok, "core 2.1 is released: {stderr}");
    assert_eq!(
        std::fs::read_to_string(dir.join("pins/core.pin")).expect("pins/core.pin"),
        "2.0 0x00000000000000a1\n2.1 0x00000000000000b2\n"
    );
    let (ok, stderr) = run_script(&dir, &["--check"]);
    assert!(ok, "--check passes what the script wrote: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}
