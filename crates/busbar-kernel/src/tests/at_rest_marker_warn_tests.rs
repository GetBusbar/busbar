// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BUSBAR-8024: an at-rest key marker the Store would not take is a warning, never a failed boot.

use super::mark_sealing;
use crate::governance::at_rest::marker::AtRestMarker;
use crate::persistence::test_backend::{attach, Backend};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt as _;

#[derive(Clone, Default)]
struct Heard(Arc<Mutex<Vec<(tracing::Level, String)>>>);

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Heard {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = String::new();
        e.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push((*e.metadata().level(), line));
    }
}

#[tokio::test]
async fn a_marker_the_store_would_not_take_warns_busbar_8024_and_a_healthy_one_does_not() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(Arc::clone(&backend)).await);
    let marker = AtRestMarker::new(core).expect("the marker opens over the test store");
    let kids = vec!["kid-8024".to_string()];
    let heard = Heard::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(heard.clone()));
    let coded = || {
        heard
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, t)| t.contains("diag=BUSBAR-8024"))
            .cloned()
            .collect::<Vec<_>>()
    };

    mark_sealing(Some(&marker), &kids, true).await;
    assert!(coded().is_empty(), "a healthy write warns nothing");

    backend.fail_next_read.store(true, Ordering::SeqCst);
    mark_sealing(Some(&marker), &kids, true).await;
    let lines = coded();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, tracing::Level::WARN);
    assert!(
        lines[0].1.contains("error="),
        "the warning carries the Store's error: {}",
        lines[0].1
    );
}
