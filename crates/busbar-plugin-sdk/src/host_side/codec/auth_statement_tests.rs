// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth codec's AUTHORIZATION_ENDPOINT statement tests.

use super::*;
use crate::records::{InstanceRec, Reply};

const URL: &str = "https://idp.example.com/authorize";

/// An auth `open` answer: INSTANCE, a CONFIG, then `statements` as AUTHORIZATION_ENDPOINT records.
fn opened(statements: &[&[u8]]) -> Reply {
    let mut w = Reply::new();
    w.put_pod(tag::INSTANCE, &InstanceRec { inst: 7 }).unwrap();
    w.put(tag::CONFIG, b"{}").unwrap();
    for statement in statements {
        w.put(t::AUTHORIZATION_ENDPOINT, statement).unwrap();
    }
    w
}

#[test]
fn one_last_statement_is_read_and_an_open_that_states_none_has_none() {
    let none = opened(&[]);
    assert_eq!(
        authorization_statement(Records::new(none.as_bytes())),
        Ok(None)
    );
    let one = opened(&[URL.as_bytes()]);
    assert_eq!(
        authorization_statement(Records::new(one.as_bytes())),
        Ok(Some(URL)),
        "the one statement, last"
    );
}

#[test]
fn a_second_statement_or_one_a_record_follows_is_refused() {
    let two = opened(&[URL.as_bytes(), URL.as_bytes()]);
    assert!(
        authorization_statement(Records::new(two.as_bytes())).is_err(),
        "a second statement is a plugin fault"
    );
    let mut followed = opened(&[URL.as_bytes()]);
    followed.put(tag::CONFIG, b"{}").unwrap();
    assert!(
        authorization_statement(Records::new(followed.as_bytes())).is_err(),
        "the statement is the answer's last record"
    );
}

#[test]
fn a_statement_that_is_not_text_is_refused() {
    let bad = opened(&[&b"\xff\xfe\x00"[..]]);
    assert_eq!(
        authorization_statement(Records::new(bad.as_bytes())),
        Err(RecErr::Utf8)
    );
}
