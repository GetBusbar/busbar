// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `SecureJson`: parity with the facade's tree (accept/refuse, key order, last duplicate, bytes out), the
//! settled-answer refusal of a repeated key, JSON Pointer, RFC 7386 merge, equality and edits.

use super::*;

fn tree(doc: &str) -> SecureJson {
    SecureJson::parse(doc.as_bytes()).expect("a JSON document")
}

fn written(t: &SecureJson) -> String {
    String::from_utf8(t.to_secure_vec().expect("fits").to_vec()).expect("UTF-8")
}

fn facade(doc: &str) -> Option<String> {
    let value = json::parse_value(doc.as_bytes()).ok()?;
    Some(String::from_utf8(json::to_vec(&value).expect("encodes")).expect("UTF-8"))
}

const CORPUS: &[&str] = &[
    r#"{"b":1,"a":[true,null,"x\n\"y\\z"],"c":{"z":1.50,"y":-0,"x":1e3}}"#,
    r#"[18446744073709551616,-9223372036854775809,0.1,1E-7]"#,
    r#"{"a":1,"a":{"b":2},"a":[3]}"#,
    r#""\u00e9\u0001\u001f\t\b\f\r/\u2028""#,
    r#"{}"#,
    r#"[]"#,
    r#"  {"k" : [ 1 , { } ] , "j":"\u0041" }  "#,
    r#"{"\u0061":"\ud83d\ude00","é":"ü"}"#,
    r#"{"z":{"y":{"x":[{"w":"v"}]}},"a":false}"#,
];

#[test]
fn the_tree_reads_and_writes_every_document_as_the_facade_tree_does() {
    for doc in CORPUS {
        let expected = facade(doc).expect("the facade reads it");
        assert_eq!(written(&tree(doc)), expected, "{doc}");
    }
}

#[test]
fn the_tree_refuses_what_the_facade_refuses() {
    for doc in [
        &b"{"[..],
        b"[1,]",
        b"1 2",
        b"\"\xff\"",
        b"{\"a\" 1}",
        b"01",
        b"",
        b"\"a\\x\"",
    ] {
        assert!(json::parse_value(doc).is_err(), "{doc:?}");
        assert!(SecureJson::parse(doc).is_err(), "{doc:?}");
    }
}

#[test]
fn a_key_that_spells_the_number_token_is_an_object_member() {
    let t = tree(r#"{"$sonic_rs::private::JsonNumber":"7"}"#);
    assert_eq!(t.view().kind(), Kind::Object);
    assert_eq!(
        t.view()
            .get("$sonic_rs::private::JsonNumber")
            .and_then(View::as_text)
            .map(SecretText::expose),
        Some("7")
    );
}

#[test]
fn an_operators_bag_keeps_the_last_repeated_member_and_a_settled_answer_refuses_it() {
    let doc = br#"{"a":1,"b":{"c":1,"c":2},"a":3}"#;
    let t = SecureJson::parse(doc).expect("reads");
    assert_eq!(t.view().get("a").and_then(View::as_u64), Some(3));
    assert_eq!(t.pointer("/b/c").and_then(View::as_u64), Some(2));
    assert!(SecureJson::parse_settled(doc).is_err());
    assert!(SecureJson::parse_settled(br#"{"a":1,"b":{"c":2}}"#).is_ok());
}

#[test]
fn a_pointer_reads_escapes_and_indices_as_rfc_6901() {
    let t = tree(r#"{"a/b":[10,{"~":"t"}],"":{"x":1},"0":"zero"}"#);
    assert_eq!(t.pointer("/a~1b/0").and_then(View::as_u64), Some(10));
    assert_eq!(
        t.pointer("/a~1b/1/~0")
            .and_then(View::as_text)
            .map(SecretText::expose),
        Some("t")
    );
    assert_eq!(t.pointer("//x").and_then(View::as_u64), Some(1));
    assert!(t.pointer("").is_some_and(View::is_object));
    assert!(
        t.pointer("/a~1b/01").is_none(),
        "a leading zero names nothing"
    );
    assert!(
        t.pointer("/a~2b").is_none(),
        "a malformed escape names nothing"
    );
    assert!(t.pointer("a").is_none(), "a pointer starts with /");
    assert_eq!(
        t.pointer("/0")
            .and_then(View::as_text)
            .map(SecretText::expose),
        Some("zero")
    );
}

#[test]
fn merge_patch_follows_rfc_7386_appendix_a() {
    let cases = [
        (r#"{"a":"b"}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
        (r#"{"a":"b"}"#, r#"{"b":"c"}"#, r#"{"a":"b","b":"c"}"#),
        (r#"{"a":"b"}"#, r#"{"a":null}"#, r#"{}"#),
        (r#"{"a":"b","b":"c"}"#, r#"{"a":null}"#, r#"{"b":"c"}"#),
        (r#"{"a":["b"]}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
        (r#"{"a":"c"}"#, r#"{"a":["b"]}"#, r#"{"a":["b"]}"#),
        (
            r#"{"a":{"b":"c"}}"#,
            r#"{"a":{"b":"d","c":null}}"#,
            r#"{"a":{"b":"d"}}"#,
        ),
        (r#"{"a":[{"b":"c"}]}"#, r#"{"a":[1]}"#, r#"{"a":[1]}"#),
        (r#"["a","b"]"#, r#"["c","d"]"#, r#"["c","d"]"#),
        (r#"{"a":"b"}"#, r#"["c"]"#, r#"["c"]"#),
        (r#"{"a":"foo"}"#, r#"null"#, r#"null"#),
        (r#"{"a":"foo"}"#, r#""bar""#, r#""bar""#),
        (r#"{"e":null}"#, r#"{"a":1}"#, r#"{"a":1,"e":null}"#),
        (r#"[1,2]"#, r#"{"a":"b","c":null}"#, r#"{"a":"b"}"#),
        (
            r#"{}"#,
            r#"{"a":{"bb":{"ccc":null}}}"#,
            r#"{"a":{"bb":{}}}"#,
        ),
    ];
    for (target, patch, expected) in cases {
        let mut t = tree(target);
        t.merge_patch(tree(patch).view()).expect("fits");
        assert_eq!(written(&t), expected, "{target} + {patch}");
    }
}

#[test]
fn equality_is_structural_and_compares_numbers_by_lexeme() {
    assert!(tree(r#"{"b":[1,"x"],"a":null}"#)
        .view()
        .same(tree(r#"{"a":null,"b":[1,"x"]}"#).view()));
    assert!(!tree(r#"{"a":1}"#).view().same(tree(r#"{"a":1.0}"#).view()));
    assert!(!tree(r#"{"a":"x"}"#)
        .view()
        .same(tree(r#"{"a":"y"}"#).view()));
    let value = json::parse_value(br#"{"a":[1,"x",true],"b":null}"#).expect("reads");
    assert!(tree(r#"{"b":null,"a":[1,"x",true]}"#)
        .view()
        .same_value(&value));
    assert!(!tree(r#"{"a":[1,"x",true]}"#).view().same_value(&value));
}

#[test]
fn edits_insert_replace_remove_and_take_in_key_order() {
    let mut t = tree(r#"{"m":1,"z":{"k":"old"}}"#);
    let mut root = t.root_mut();
    assert!(root.insert("a", tree(r#"[1,2]"#).view()).expect("fits"));
    assert!(root
        .insert_value("n", &json::parse_value(br#"{"x":"y"}"#).expect("reads"))
        .expect("fits"));
    assert!(root.remove("m"));
    assert!(!root.remove("m"));
    root.get_mut("z")
        .expect("z")
        .get_mut("k")
        .expect("k")
        .set_str("new")
        .expect("fits");
    assert_eq!(written(&t), r#"{"a":[1,2],"n":{"x":"y"},"z":{"k":"new"}}"#);
    let taken = t.take_at("/z").expect("z").expect("fits");
    assert_eq!(written(&taken), r#"{"k":"new"}"#);
    assert_eq!(written(&t), r#"{"a":[1,2],"n":{"x":"y"},"z":null}"#);
    let mut scalar = tree("1");
    assert!(!scalar
        .root_mut()
        .insert("a", tree("2").view())
        .expect("fits"));
    assert!(scalar.root_mut().entry("a").expect("fits").is_none());
}

#[test]
fn a_caller_spells_the_numbers_it_hands_on() {
    let t = tree(r#"{"a":[1e3,"1e3",2]}"#);
    let mut out = SecureVec::new();
    t.write_with_numbers(&mut out, &mut |lexeme, out| {
        out.extend(b"<")?;
        out.extend(lexeme.as_bytes())?;
        out.extend(b">")
    })
    .expect("fits");
    assert_eq!(&*out, br#"{"a":[<1e3>,"1e3",<2>]}"#);
}

#[test]
fn text_leaves_the_tree_only_through_expose() {
    let t = tree(r#"{"k":"secret-text"}"#);
    let text = t.view().get("k").and_then(View::as_text).expect("a string");
    assert_eq!(format!("{text:?}"), "SecretText(11 bytes)");
    assert_eq!(format!("{t:?}"), format!("SecureJson({} bytes)", 1 + 11));
    assert!(text.eq_str("secret-text"));
    assert!(text == "secret-text");
    let subtree = t.view().get("k").expect("k").subtree().expect("fits");
    assert_eq!(written(&subtree), r#""secret-text""#);
}
