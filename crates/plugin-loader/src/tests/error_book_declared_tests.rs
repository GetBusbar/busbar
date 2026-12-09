// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ErrorBook::declared`: the host's lookup of a number it raises itself (the disk lane's 7073-7077, IF 12.21).
//! It renders a code only for a number the image declared, and never touches the undeclared-number latch or
//! writes its WARN (a host lookup is not a plugin mistake).

use super::*;

const EXPORT_FILE: ErrorBook = ErrorBook::Declared {
    identity: "busbar-export-file",
    numbers: &[7073, 7074, 7075, 7076, 7077],
};

/// Every event written while `run` runs, one line of fields each.
fn logged(run: impl FnOnce()) -> Vec<String> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Capture(Arc::clone(&seen)), run);
    let lines = seen.lock().unwrap().clone();
    lines
}

struct Capture(Arc<Mutex<Vec<String>>>);

struct Fields<'a>(&'a mut Vec<String>);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push(format!("{}={value:?}", field.name()));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Vec::new();
        event.record(&mut Fields(&mut fields));
        self.0.lock().unwrap().push(fields.join(" "));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn a_declared_number_renders_the_plugin_code() {
    let code = EXPORT_FILE.declared(7074).expect("7074 is declared");
    assert_eq!(code.to_string(), "BUSBAR-busbar-export-file-7074");
}

#[test]
fn an_undeclared_zero_or_unbooked_number_is_none() {
    assert!(EXPORT_FILE.declared(7078).is_none());
    assert!(EXPORT_FILE.declared(0).is_none());
    assert!(ErrorBook::None.declared(7074).is_none());
    assert!(ErrorBook::Refused.declared(7074).is_none());
}

#[test]
fn declared_lookup_never_warns() {
    let lines = logged(|| {
        assert!(EXPORT_FILE.declared(7078).is_none());
        assert!(ErrorBook::None.declared(7074).is_none());
    });
    assert!(lines.is_empty(), "a host lookup wrote {lines:?}");

    // The capture is live: the plugin path (`resolve`) on the same miss writes its one WARN here.
    let latch = AtomicBool::new(false);
    let lines = logged(|| assert!(EXPORT_FILE.resolve(7078, &latch).is_none()));
    assert_eq!(lines.len(), 1, "{lines:?}");
}

/// BUSBAR-6019: a plugin that raises a number it did not declare is warned once per slot, with the
/// number it raised; the repeat is quiet (the latch), and the number stays codeless.
#[test]
fn an_undeclared_plugin_error_number_warns_once_with_busbar_6019_and_its_number() {
    let latch = AtomicBool::new(false);
    let lines = logged(|| {
        assert!(EXPORT_FILE.resolve(70000, &latch).is_none());
        assert!(EXPORT_FILE.resolve(70000, &latch).is_none());
    });
    assert_eq!(lines.len(), 1, "one WARN for two raises: {lines:?}");
    assert!(lines[0].contains("diag=BUSBAR-6019"), "{lines:?}");
    assert!(lines[0].contains("number=70000"), "{lines:?}");
}
