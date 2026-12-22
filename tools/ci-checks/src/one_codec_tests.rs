// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::str::FromStr;

use proc_macro2::TokenStream;

use super::super::repo_root;
use super::{file_findings, int_value, learn, one_codec, Alphabet};

/// The real tree: outside the sdk, core restates no ABI number and no record layout, and builds no call head by
/// hand (owner ruling: one alphabet, one codec).
#[test]
fn core_restates_no_abi_item_of_the_sdk() {
    let findings = one_codec(&repo_root()).expect("the trees scan");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

fn alphabet(sdk: &str) -> Alphabet {
    let mut alphabet = Alphabet::default();
    learn(TokenStream::from_str(sdk).expect("lexes"), &mut alphabet);
    alphabet
}

const SDK: &str = r#"
pub mod tag {
    pub const D_METHODS: u16 = 0x0040;
}
#[repr(C)]
pub struct RecHead { pub tag: u16, pub _r: u16, pub len: u32 }
pub struct Span { pub start: usize, pub end: usize }
crate::kind! {
    pub trait Transport: kind = 7, abi = 1, session {
        pods {
            pub struct WirePart { pub stream: u64, pub class: u32, pub _r: u32 }
        }
        tags {
            EVENT_PATH = 0x0117;
        }
        consts {
            WIRE_PAYLOAD: u32 = 2;
            BIG_MASK: u64 = 0xFFFF_0000_u64;
            GET: u32 = 1;
        }
    }
}
"#;

#[test]
fn the_sdk_numbers_are_read_inside_kind_blocks_too() {
    let a = alphabet(SDK);
    assert!(a.numbers["D_METHODS"].contains(&0x40));
    assert!(a.numbers["EVENT_PATH"].contains(&0x117));
    assert!(a.numbers["WIRE_PAYLOAD"].contains(&2));
    assert!(a.numbers["BIG_MASK"].contains(&0xFFFF_0000));
    // A name with no underscore is never an ABI word for this scan.
    assert!(!a.numbers.contains_key("GET"));
    assert!(a.structs.contains("WirePart"));
    assert!(a.structs.contains("RecHead"));
    // A plain struct is not a record: a core record may share its name.
    assert!(!a.structs.contains("Span"));
}

#[test]
fn a_restated_number_is_found_and_a_named_one_is_not() {
    let a = alphabet(SDK);
    let core = r#"
pub(crate) const WIRE_PAYLOAD: u32 = 2;
const D_METHODS: u16 = 64;
const WIRE_PAYLOAD_OTHER: u32 = 2;
const EVENT_PATH: u16 = 0x0118;
const GET: u32 = 1;
pub use busbar_plugin_abi::transport::WIRE_CONTROL;
const TEXT: &str = "const WIRE_PAYLOAD: u32 = 2;";
// const WIRE_PAYLOAD: u32 = 2;
"#;
    let found = file_findings("core.rs", core, &a);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        found[0].starts_with("core.rs:2: `WIRE_PAYLOAD` = 2"),
        "{}",
        found[0]
    );
    assert!(
        found[1].starts_with("core.rs:3: `D_METHODS` = 64"),
        "{}",
        found[1]
    );
}

#[test]
fn a_restated_record_and_a_hand_call_head_are_found() {
    let a = alphabet(SDK);
    let core = r#"
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct WirePart { stream: u64, class: u32, _r: u32 }

/// The head of `request`.
#[repr(C)]
pub struct RequestHead { route: u32 }

#[repr(C)]
pub struct OpId(pub [u8; 16]);

#[derive(Clone)]
pub struct PlainHead { route: u32 }

struct WireSealed;
"#;
    let found = file_findings("core.rs", core, &a);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(
        found[0].starts_with("core.rs:4: `#[repr(C)] struct WirePart`"),
        "{}",
        found[0]
    );
    assert!(
        found[1].starts_with("core.rs:8: `#[repr(C)] struct RequestHead`"),
        "{}",
        found[1]
    );
}

#[test]
fn a_file_that_does_not_lex_is_a_finding() {
    let found = file_findings("broken.rs", "fn broken( {", &Alphabet::default());
    assert_eq!(found.len(), 1);
    assert!(found[0].starts_with("broken.rs: does not lex"));
}

#[test]
fn fix1_every_signed_integer_type_is_compared() {
    for ty in ["i8", "i16", "i128", "isize"] {
        let row = format!("pub const SDK_TAG_NAME: {ty} = 3;");
        let found = file_findings("core.rs", &row, &alphabet(&row));
        assert_eq!(found.len(), 1, "{ty}: {found:?}");
        assert_eq!(int_value(&format!("3{ty}")), Some(3), "{ty}");
    }
}

#[test]
fn fix1_a_source_module_named_target_is_scanned() {
    let root = std::env::temp_dir().join(format!("busbar-one-codec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let row = "pub const SDK_TAG_NAME: u32 = 3;\n";
    for (path, text) in [
        ("crates/busbar-plugin-sdk/src/lib.rs", row),
        ("crates/a/Cargo.toml", "[package]\nname = \"a\"\n"),
        ("crates/a/src/target/mod.rs", row),
        ("crates/a/target/debug/gen.rs", row),
    ] {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("parent")).expect("dirs");
        std::fs::write(file, text).expect("file");
    }
    let found = one_codec(&root).expect("the scratch tree scans");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("crates/a/src/target/mod.rs:1: "),
        "{found:?}"
    );
}

#[test]
fn integer_literals_read_in_every_base() {
    assert_eq!(int_value("0x0040"), Some(64));
    assert_eq!(int_value("0xFFFF_0001"), Some(0xFFFF_0001));
    assert_eq!(int_value("1_000u32"), Some(1000));
    assert_eq!(int_value("0b101"), Some(5));
    assert_eq!(int_value("0o17"), Some(15));
    assert_eq!(int_value("8usize"), Some(8));
    assert_eq!(int_value("1.5"), None);
}
