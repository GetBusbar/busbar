// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Value lists (an enum's discriminants, a kind's `retired { .. }`): every entry reaches the canonical text,
//! whatever operators the entries before it use, and an expression the renderer cannot read to its end is
//! refused, never rendered as its prefix.

use busbar_abi_canon::lex::{lex, Tok};
use busbar_abi_canon::parse::{scan, split_commas, ty, Found, Ty};
use busbar_abi_canon::render::render;
use busbar_abi_canon::{fp, Section};

fn toks(text: &str) -> Vec<Tok> {
    lex(text).expect("the fixture lexes")
}

fn found(source: &str) -> Found {
    let mut found = Found::default();
    scan(&toks(source), &mut found).expect("the fixture parses");
    found
}

/// One mechanism block holding the enum `Flag` with `variants`.
fn enum_block(variants: &str) -> Found {
    found(&format!(
        "mechanism! {{ #[repr(u16)] pub enum Flag {{ {variants} }} }}"
    ))
}

/// One store kind holding `retired` and nothing else.
fn retired_block(retired: &str) -> Found {
    found(&format!(
        "kind! {{ pub trait Store : kind = 1 , abi = 1 {{ retired {{ {retired} }} }} }}"
    ))
}

fn section(found: &Found, name: &str) -> String {
    let sections: Vec<Section> = render(found).expect("the fixture renders");
    sections
        .into_iter()
        .find(|s| s.name == name)
        .expect("the section is rendered")
        .text
}

#[test]
fn shifts_in_enum_values_keep_every_variant() {
    // The control: a type list still nests its angle brackets, `>>` closing two of them.
    let types = split_commas(&toks("Map<u8, Vec<Vec<u16>>>, u32"));
    assert_eq!(types.len(), 2, "{types:?}");
    let prim = |p: &str| Ty::Prim(p.into());
    let vec_of = |t: Ty| Ty::Named("Vec".into(), vec![t]);
    assert_eq!(
        ty(&types[0]),
        Ok(Ty::Named(
            "Map".into(),
            vec![prim("u8"), vec_of(vec_of(prim("u16")))]
        ))
    );
    assert_eq!(ty(&types[1]), Ok(prim("u32")));

    for (first, second) in [("1 << 0", "1 << 1"), ("0x80 >> 4", "0x80 >> 5")] {
        let block = enum_block(&format!("A = {first}, B = {second}, C = 0x40, D,"));
        assert_eq!(
            block.generic[0].enums[0].variants,
            vec![
                ("A".to_string(), toks(first)),
                ("B".to_string(), toks(second)),
                ("C".to_string(), toks("0x40")),
                ("D".to_string(), Vec::new()),
            ]
        );
    }
}

#[test]
fn shifts_in_retired_tags_keep_every_entry() {
    for (first, second) in [("1 << 8", "0x0200"), ("0x8000 >> 7", "1 << 9")] {
        let block = retired_block(&format!("{first}, {second}, 0x0300,"));
        assert_eq!(
            block.kinds[0].retired,
            vec![toks(first), toks(second), toks("0x0300")]
        );
    }
}

#[test]
fn an_entry_after_a_shift_moves_the_fingerprint() {
    for first in ["1 << 8", "0x8000 >> 7"] {
        let flags = |second: &str| {
            section(
                &enum_block(&format!("A = {first}, B = {second},")),
                "generic",
            )
        };
        assert_ne!(
            fp(&flags("0x0200")),
            fp(&flags("0x0400")),
            "the variant after `{first}` is not in the text:\n{}",
            flags("0x0200")
        );
        let retired =
            |second: &str| section(&retired_block(&format!("{first}, {second},")), "store");
        assert_ne!(
            fp(&retired("0x0200")),
            fp(&retired("0x0400")),
            "the retired tag after `{first}` is not in the text:\n{}",
            retired("0x0200")
        );
    }
}

#[test]
fn an_enum_value_with_trailing_tokens_is_refused() {
    let refused = render(&enum_block("A = 1u16.wrapping_add(1)"))
        .expect_err("a value read only to its prefix is refused");
    assert!(
        refused.contains("Flag::A") && refused.contains("trailing tokens"),
        "{refused}"
    );
    // The control: a complete expression renders.
    let text = section(
        &enum_block("A = (1 << 4) + 2 * 3, B = 0x80 >> 3"),
        "generic",
    );
    assert_eq!(
        text,
        "#define BBC_GENERIC_FLAG_A ((uint16_t)0x0016u)\n#define BBC_GENERIC_FLAG_B ((uint16_t)0x0010u)\n"
    );
}

#[test]
fn a_retired_tag_with_trailing_tokens_is_refused() {
    let refused = render(&retired_block("0x0100u16.wrapping_add(1)"))
        .expect_err("a tag read only to its prefix is refused");
    assert!(
        refused.contains("store::retired") && refused.contains("trailing tokens"),
        "{refused}"
    );
    // The control: a complete expression renders.
    let text = section(&retired_block("(1 << 8) + 1, 0x8000 >> 7"), "store");
    assert!(
        text.contains("#define BBC_STORE_RETIRED \"0x0101,0x0100\"\n"),
        "{text}"
    );
}

/// One mechanism block holding `items`.
fn fix1_block(items: &str) -> Found {
    found(&format!("mechanism! {{ {items} }}"))
}

#[test]
fn fix1_an_unmodelled_repr_is_refused() {
    let read = |repr: &str| {
        let block = format!("mechanism! {{ #[repr({repr})] pub struct S {{ pub a: u32 }} }}");
        scan(&toks(&block), &mut Found::default())
    };
    for repr in ["C, packed", "C, packed(2)"] {
        let refused = read(repr).expect_err("a packed layout is not modelled");
        assert!(refused.contains("packed"), "{refused}");
    }
    for repr in ["C", "C, align(8)", "transparent"] {
        assert_eq!(read(repr), Ok(()), "{repr}");
    }
}

#[test]
fn fix1_an_operator_that_needs_the_operand_width_is_refused_on_a_negative() {
    for item in [
        "pub const X: u32 = !0u32 >> 4;",
        "pub const X: u64 = !0u32 as u64;",
    ] {
        assert!(render(&fix1_block(item)).is_err(), "{item}");
    }
    let text = section(
        &fix1_block("pub const A: u32 = !0; pub const B: u64 = A as u64; pub const M: u32 = !0x3;"),
        "generic",
    );
    for line in [
        "#define BBC_GENERIC_B ((uint64_t)0xFFFFFFFFull)\n",
        "#define BBC_GENERIC_M ((uint32_t)0xFFFFFFFCu)\n",
    ] {
        assert!(text.contains(line), "{line}{text}");
    }
}

#[test]
fn fix1_a_nested_expression_with_trailing_tokens_is_refused() {
    for item in [
        "pub const X: bool = (1 == 2);",
        "pub const X: [u8; 2] = [1 == 1; 2];",
        "#[repr(C)] pub struct S { pub a: u32 } pub const X: S = S { a: 1 == 2 };",
    ] {
        let refused = render(&fix1_block(item)).expect_err(item);
        assert!(refused.contains("trailing tokens"), "{item}: {refused}");
    }
    for item in [
        "pub const X: u32 = (1 << 4) + 2;",
        "pub const X: [u8; 2] = [0; 2];",
    ] {
        assert!(render(&fix1_block(item)).is_ok(), "{item}");
    }
}

#[test]
fn fix1_a_const_renders_its_own_value_beside_a_scoped_namesake() {
    let text = section(
        &fix1_block("pub mod alg { pub const NONE: u32 = 7; } pub const NONE: u32 = 1;"),
        "generic",
    );
    for line in [
        "#define BBC_GENERIC_NONE ((uint32_t)0x1u)\n",
        "#define BBC_GENERIC_ALG_NONE ((uint32_t)0x7u)\n",
    ] {
        assert!(text.contains(line), "{line}{text}");
    }
}
