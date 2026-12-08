// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PD-ERR1B: BUSBAR-5033, the metrics maintenance thread could not be spawned.

use super::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured(run: impl FnOnce()) -> String {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let bytes = log.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

fn fresh_source() -> source::Source {
    source::Source::new(Duration::from_secs(1), SUMMARY_BUCKETS, GAUGE_IDLE_TIMEOUT)
}

/// BUSBAR-5033: a refused thread spawn logs the code at WARN with the cause and does not panic.
#[test]
fn err_busbar_5033_a_refused_maintenance_thread_spawn_warns_its_code() {
    let source = fresh_source();
    let text = captured(|| {
        spawn_maintenance_with(&source, Duration::from_secs(1), |_work| {
            Err(std::io::Error::other("thread limit reached"))
        });
    });
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("diag=BUSBAR-5033"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(lines[0].contains("thread limit reached"), "{}", lines[0]);
}

/// Control: a spawn that succeeds logs no 5033.
#[test]
fn err_busbar_5033_a_successful_maintenance_thread_spawn_logs_nothing() {
    let source = fresh_source();
    let text = captured(|| {
        spawn_maintenance_with(&source, Duration::from_secs(1), |_work| Ok(()));
    });
    assert!(!text.contains("BUSBAR-5033"), "{text}");
}
