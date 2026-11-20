// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! T_PROTOCOL (E01-NAMES, ARCH-E12): a plane names the transport an exchange rides by a protocol word, never by a
//! carrier number. The loader hands the word on when it stands right after the UP_CARRIER or UP_NEW that opened
//! its exchange on CARRIER_DEFAULT, and refuses it on another carrier, away from its opener, twice, or off the word
//! grammar `[a-z][a-z0-9.+-]{0,31}`.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_abi::fail::FaultReason;
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{tag as g, Records, Reply, Writer};
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::PlaneOut;

/// The protocol words a `call` answer hands on, in order, or the fault that refused the answer.
fn answer(call: Call, write: impl FnOnce(&mut Reply)) -> Result<Vec<String>, FaultReason> {
    let mut reply = Reply::new();
    write(&mut reply);
    let declaration = Declaration::new(0, &[], &[]).expect("a plane declaring no attempt usage");
    let mut words = Vec::new();
    decode_answer(
        call,
        false,
        declaration,
        None,
        None,
        Records::new(reply.as_bytes()),
        &mut |out| {
            if let PlaneOut::UpProtocol(word) = out {
                words.push(word.to_owned());
            }
        },
    )?;
    Ok(words)
}

fn opens(reply: &mut Reply, carrier: u32) {
    reply
        .put_pod(
            t::UP_CARRIER,
            &p::UpCarrier {
                carrier,
                outbound: p::OUTBOUND_DEFAULT,
            },
        )
        .unwrap();
}

fn opens_new(reply: &mut Reply, carrier: u32) {
    reply
        .put_pod(
            t::UP_NEW,
            &p::UpNew {
                exchange: 1,
                carrier,
                outbound: p::OUTBOUND_DEFAULT,
                _r: 0,
            },
        )
        .unwrap();
}

fn word(reply: &mut Reply, word: &str) {
    reply.put_text(t::T_PROTOCOL, word).unwrap();
}

fn head(reply: &mut Reply) {
    reply.put_text(g::H_METHOD, "GET").unwrap();
    reply.put_text(g::H_PATH, "/session").unwrap();
}

#[test]
fn a_word_right_after_its_default_opener_is_handed_on() {
    let zero = answer(Call::Upstream, |r| {
        opens(r, p::CARRIER_DEFAULT);
        word(r, "x-proto");
        head(r);
    });
    assert_eq!(
        zero.expect("exchange 0 names its transport by a word"),
        ["x-proto"]
    );
    let later = answer(Call::Request, |r| {
        opens_new(r, p::CARRIER_DEFAULT);
        word(r, "x-proto.2+b");
        head(r);
    });
    assert_eq!(
        later.expect("a later exchange names its transport by a word"),
        ["x-proto.2+b"]
    );
}

#[test]
fn a_word_anywhere_else_or_off_the_grammar_is_refused() {
    let refused = |what: &str, outcome: Result<Vec<String>, FaultReason>| {
        assert!(outcome.is_err(), "{what} must be refused");
    };
    refused(
        "a word on an explicit carrier",
        answer(Call::Upstream, |r| {
            opens(r, p::CARRIER_DATAGRAM);
            word(r, "x-proto");
        }),
    );
    refused(
        "a word on a later exchange's explicit carrier",
        answer(Call::Request, |r| {
            opens_new(r, p::CARRIER_DATAGRAM);
            word(r, "x-proto");
        }),
    );
    refused(
        "a word with no opener",
        answer(Call::Upstream, |r| {
            word(r, "x-proto");
            head(r);
        }),
    );
    refused(
        "a word away from its opener",
        answer(Call::Upstream, |r| {
            opens(r, p::CARRIER_DEFAULT);
            head(r);
            word(r, "x-proto");
        }),
    );
    refused(
        "a second word",
        answer(Call::Upstream, |r| {
            opens(r, p::CARRIER_DEFAULT);
            word(r, "x-proto");
            word(r, "x-proto");
        }),
    );
    let long = "x".repeat(33);
    for bad in ["", "X-Proto", "1proto", "x/proto", "x proto", long.as_str()] {
        refused(
            &format!("the word {bad:?}"),
            answer(Call::Upstream, |r| {
                opens(r, p::CARRIER_DEFAULT);
                word(r, bad);
            }),
        );
    }
    let longest = "x".repeat(32);
    assert_eq!(
        answer(Call::Upstream, |r| {
            opens(r, p::CARRIER_DEFAULT);
            word(r, &longest);
        })
        .expect("32 characters is a word"),
        std::slice::from_ref(&longest)
    );
}
