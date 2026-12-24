// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The gateway running out of room: a 503 it answers because one of its own queues is full (the audit
//! journal, the plane audit evidence queue, its inbound cap). A few such answers beside many successes
//! would leave a case `ok`, so any one fails its case and ends the run.

use crate::search::memfind;
use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader};
use std::path::Path;

/// The cause such an answer is counted under (`probe ` before it when the c=1 probe met it).
pub const ERROR: &str = "capacity 503";

/// In the body of every capacity 503: `audit journal is at capacity`, `plane audit evidence queue is at
/// capacity`, and `The gateway is at capacity`, all a caller reads when the plane queue fills after its
/// request was admitted.
const BODY: &[u8] = b"is at capacity";

/// What the gateway logs when evidence finds no room. An answer already under way, or a held stream, is
/// cut without a 503, so the log is the only place that says why.
const LOG: [&[u8]; 3] = [
    b"audit journal is at capacity",
    b"plane audit evidence queue is at capacity",
    b"the uncommitted journal is full",
];

/// Whether an answer the case did not expect is the gateway refusing for lack of room.
pub fn refused(status: u16, body: Option<&[u8]>) -> bool {
    status == 503 && body.is_some_and(|b| memfind(b, BODY))
}

/// Why the gateway ran out of room, if it did: from the counted errors, else from its log. A log that
/// cannot be read is a reason too: it proves nothing.
pub fn saturated(errors: &[&BTreeMap<String, u64>], log: &Path) -> Option<String> {
    let refusals: u64 = errors
        .iter()
        .flat_map(|by_cause| by_cause.iter())
        .filter(|(cause, _)| cause.ends_with(ERROR))
        .map(|(_, n)| n)
        .sum();
    if refusals > 0 {
        return Some(format!("the gateway ran out of room: {refusals} x {ERROR}"));
    }
    match log_line(log) {
        Ok(line) => line.map(|l| format!("the gateway ran out of room: {l}")),
        Err(_) => Some("cannot read the gateway log".into()),
    }
}

/// The first line of the gateway's log that says a queue is full.
fn log_line(log: &Path) -> std::io::Result<Option<String>> {
    let mut lines = BufReader::new(std::fs::File::open(log)?);
    let mut line = Vec::new();
    while lines.read_until(b'\n', &mut line)? > 0 {
        if let Some(said) = LOG.iter().find(|said| memfind(&line, said)) {
            return Ok(Some(String::from_utf8_lossy(said).into_owned()));
        }
        line.clear();
    }
    Ok(None)
}
