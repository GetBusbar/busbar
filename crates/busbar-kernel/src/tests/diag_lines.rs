// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every tracing event of one test, as the line a reader of the log sees: its level, its `diag` banner and
//! its rendered fields. One thread's events only (the subscriber is the thread's default).
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

/// One logged event.
#[derive(Clone, Debug)]
pub(crate) struct Line {
    pub(crate) level: tracing::Level,
    /// The `diag` field (`BUSBAR-NNNN`), when the event carries one.
    pub(crate) diag: Option<String>,
    /// The message and every other field, as `name=value` text.
    pub(crate) text: String,
}

/// The events recorded so far.
#[derive(Clone, Default)]
pub(crate) struct Lines(Arc<Mutex<Vec<Line>>>);

impl Lines {
    /// Every event, in order.
    pub(crate) fn all(&self) -> Vec<Line> {
        self.0.lock().unwrap().clone()
    }

    /// The events carrying exactly this `diag` banner, in order.
    pub(crate) fn with(&self, banner: &str) -> Vec<Line> {
        self.all()
            .into_iter()
            .filter(|line| line.diag.as_deref() == Some(banner))
            .collect()
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        #[derive(Default)]
        struct Visit {
            diag: Option<String>,
            text: String,
        }
        impl tracing::field::Visit for Visit {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let value = format!("{value:?}");
                if field.name() == "diag" {
                    self.diag = Some(value.clone());
                }
                if field.name() == "message" {
                    self.text.push_str(&value);
                } else {
                    self.text.push_str(&format!(" {}={value}", field.name()));
                }
            }
        }
        let mut visit = Visit::default();
        event.record(&mut visit);
        self.0.lock().unwrap().push(Line {
            level: *event.metadata().level(),
            diag: visit.diag,
            text: visit.text,
        });
    }
}

/// Start recording this thread's events; they stop being recorded when the guard drops.
pub(crate) fn record() -> (Lines, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let lines = Lines::default();
    let guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    (lines, guard)
}
