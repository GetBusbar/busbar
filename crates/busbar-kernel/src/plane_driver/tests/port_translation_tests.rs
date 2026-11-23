// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! STREAMS-P3 s2.9: a bridged session counts once on `busbar_translations_total{from,to}`, from the
//! F_TRANSLATION_FROM/F_TRANSLATION_TO facts any answer of the session states, only for words the stating plane
//! declared (D_PROVIDER_PROTOCOL) and only when from != to. An undeclared word, or one fact without the other, is the plane's
//! breach.

use std::sync::Mutex;

use busbar_plugin_abi::plane::{FROM_CLIENT, F_TRANSLATION_FROM, F_TRANSLATION_TO};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::{FactRef, PortError};

use crate::plane_driver::port_session::{Calls, Effects, SessionError, Task, Violation};

/// A plane that declares `protocols` and states `request`'s facts on the request answer, then one entry of `pieces`
/// per piece answer.
struct Bridge {
    protocols: Vec<Box<str>>,
    request: Vec<(u32, &'static str)>,
    pieces: Mutex<Vec<Vec<(u32, &'static str)>>>,
}

fn state(facts: &[(u32, &'static str)], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for (key, text) in facts {
        sink(PlaneOut::Fact(*key, FactRef::Text(text)));
    }
}

fn unsupported() -> PortError {
    PortError::Refused {
        code: busbar_plugin_abi::fail::refused::R_UNSUPPORTED,
        text: "".into(),
        error: None,
    }
}

impl Calls for Bridge {
    type Session = ();

    fn protocols(&self) -> &[Box<str>] {
        &self.protocols
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        state(&self.request, sink);
        Ok(())
    }

    fn piece(
        &self,
        _: &mut (),
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let mut pieces = self.pieces.lock().unwrap();
        if !pieces.is_empty() {
            state(&pieces.remove(0), sink);
        }
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }

    fn end(&self, _: (), _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Ok(())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(unsupported())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(unsupported())
    }

    fn upstream(
        &self,
        _: &mut (),
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(unsupported())
    }
}

struct Quiet;

impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
}

fn req() -> PlaneIn<'static> {
    PlaneIn {
        route: 1,
        flags: 0,
        auth: 1,
        method: "GET",
        path: "/x",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

fn bridge(
    protocols: &[&str],
    request: Vec<(u32, &'static str)>,
    pieces: Vec<Vec<(u32, &'static str)>>,
) -> Bridge {
    Bridge {
        protocols: protocols.iter().map(|d| (*d).into()).collect(),
        request,
        pieces: Mutex::new(pieces),
    }
}

/// The recorded `busbar_translations_total` for exactly `from` → `to`.
fn translations(from: &str, to: &str) -> u64 {
    crate::snapshot::snapshot()
        .expect("the actual recorder is installed")
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| {
            sample.name == crate::snapshot::TRANSLATIONS_TOTAL
                && sample.labels.iter().any(|(k, v)| k == "from" && v == from)
                && sample.labels.iter().any(|(k, v)| k == "to" && v == to)
        })
        .map(|sample| {
            sample
                .value
                .parse::<f64>()
                .expect("a numeric sample")
                .round() as u64
        })
        .sum()
}

#[test]
fn a_bridged_session_counts_its_declared_translation_once() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (from, to) = ("p3s1-caller-words", "p3s1-far-words");
    let pair = vec![(F_TRANSLATION_FROM, from), (F_TRANSLATION_TO, to)];
    let plane = bridge(&[from, to], pair.clone(), vec![pair.clone(), pair]);
    let before = translations(from, to);
    let (mut task, _) =
        Task::begin(&plane, &req(), b"", &Quiet).expect("a declared pair is no breach");
    task.piece(FROM_CLIENT, 0, 0, b"", &Quiet)
        .expect("a restated pair is no breach");
    task.piece(FROM_CLIENT, 0, 0, b"", &Quiet)
        .expect("a restated pair is no breach");
    task.end(&Quiet).expect("the session ends");
    assert_eq!(
        translations(from, to) - before,
        1,
        "a bridged session counts once, however many answers state its pair"
    );
}

#[test]
fn a_translation_stated_on_a_later_answer_counts() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (from, to) = ("p3s1-late-caller", "p3s1-late-far");
    let plane = bridge(
        &[to, from],
        Vec::new(),
        vec![vec![(F_TRANSLATION_TO, to), (F_TRANSLATION_FROM, from)]],
    );
    let before = translations(from, to);
    let (mut task, _) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    task.piece(FROM_CLIENT, 0, 0, b"", &Quiet)
        .expect("a declared pair is no breach");
    assert_eq!(translations(from, to) - before, 1);
}

#[test]
fn the_same_word_twice_is_no_translation() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let word = "p3s1-same-words";
    let plane = bridge(
        &[word],
        vec![(F_TRANSLATION_FROM, word), (F_TRANSLATION_TO, word)],
        Vec::new(),
    );
    let before = translations(word, word);
    let (task, _) = Task::begin(&plane, &req(), b"", &Quiet).expect("from == to is no breach");
    assert!(task.open());
    assert_eq!(translations(word, word), before);
}

#[test]
fn an_undeclared_word_is_the_plane_s_breach_and_no_label() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (from, to) = ("p3s1-declared", "p3s1-never-declared");
    let plane = bridge(
        &[from],
        vec![(F_TRANSLATION_FROM, from), (F_TRANSLATION_TO, to)],
        Vec::new(),
    );
    assert!(matches!(
        Task::begin(&plane, &req(), b"", &Quiet),
        Err(SessionError::Violation(Violation::BadRecords))
    ));
    assert_eq!(
        translations(from, to),
        0,
        "no label is taken from plugin text"
    );
}

#[test]
fn one_half_of_the_pair_is_the_plane_s_breach() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (from, to) = ("p3s1-half-caller", "p3s1-half-far");
    let plane = bridge(
        &[from, to],
        Vec::new(),
        vec![vec![(F_TRANSLATION_FROM, from)]],
    );
    let (mut task, _) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    assert!(matches!(
        task.piece(FROM_CLIENT, 0, 0, b"", &Quiet),
        Err(SessionError::Violation(Violation::BadRecords))
    ));
    assert!(!task.open(), "a breach drops the session");
}
