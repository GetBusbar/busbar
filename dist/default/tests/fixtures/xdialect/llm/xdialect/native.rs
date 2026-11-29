// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's work, caller-scoped lookup and conditional commit answers for the native cells; a run's
//! final usage arrives as ordinary USAGE rows (read by the table's own Told) beside one RUN_USAGE.
use std::collections::BTreeMap;

use super::{Flight, Told};
use busbar_plugin_abi::plane as p;
use busbar_plugin_abi::records::{commit, tag as rec_tag, RecPredRec, RecPutRec, Records, Reply};
use busbar_ports::codec::plane::{encode_committed, encode_lookup_hits, encode_work_answers};
use busbar_ports::plane::{PlaneOut, WorkAnswer};
use serde_json::json;

/// The work reference core answers the create's WORK_OPEN with, in core's one WK_REF text form (32
/// lowercase hex digits, `busbar_ports::codec::plane::parse_work_reference`): the host decodes a
/// RUN_USAGE run through that parser, and any other text is the image's FAULT BadRecords(Size).
const WORK: &str = "00000000000000000000000000000001";

/// Use exactly the opt-ins configured in the matrix deployment.
pub(super) fn settings() -> Vec<u8> {
    fn yaml(bytes: &[u8]) -> serde_json::Value {
        let tree = busbar_plugin_test::spec::tree("deploy.yaml", bytes).expect("matrix deployment");
        serde_json::from_str(&tree.to_string()).expect("deployment as JSON")
    }
    let deploy = yaml(include_bytes!("deploy.yaml"));
    let config = yaml(
        deploy["config"]
            .as_str()
            .expect("deployment config")
            .as_bytes(),
    );
    let pools = &config["pools"];
    serde_json::to_vec(&json!({
        "format": 2, "interactions": pools["interactions"], "webhooks": pools["webhooks"]
    }))
    .expect("native settings are JSON")
}

/// The stored interaction the get, cancel and delete cells read (its creator's caller-scoped public
/// record, keyed by the provider id).
const RECORD_KEY: &[u8] = b"ix/run-1";
/// The creator's private intent row for the same run is keyed `in/` + this intent.
const INTENT: &str = "intent-1";

/// The run as its creator's first bind left it: the public record, or (`private`) the private intent
/// row, content `bound`. Every later publication (a read's `final`, a delete's arm and tombstone)
/// rechecks both rows in one conditional COMMIT, so an owner holds both, never the public one alone.
fn stored_record(private: bool) -> Vec<u8> {
    let mut row = json!({
        "v":2, "model":"gemini-2.5-pro", "upstream":"far-gemini", "wire_model":"gemini-2.5-pro",
        "account_namespace":"matrix", "pricing_mode":"standard", "work":WORK,
        "id":"run-1", "intent":INTENT, "state":"live"
    });
    if private {
        row["content"] = json!("bound");
    }
    serde_json::to_vec(&row).unwrap()
}

/// The record callbacks a piece's answer stated that core has not answered yet.
#[derive(Default, Debug)]
pub(super) struct Callbacks {
    /// Every record key the answer's LOOKUPs asked, in order (core answers them in one P_LOOKUP).
    lookups: Vec<Vec<u8>>,
    /// The answer's conditional COMMIT: its check and its ops.
    commit: Option<(u32, Vec<u8>)>,
    /// The answer's caller-scoped STOREs (key, value), in order: core writes them before it hands the
    /// plane its next piece (a create's private intent row, once its work opened). Never answered.
    stores: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Default, Debug)]
pub(super) struct Intents {
    lookup: Option<Vec<u8>>,
    work: Option<u32>,
    /// The run a RUN_USAGE named.
    pub(super) run: Option<String>,
    pub(super) callbacks: Callbacks,
}

impl Intents {
    pub(super) fn opened_work(&self) -> bool {
        self.work.is_some() || self.lookup.is_some() || self.run.is_some()
    }

    pub(super) fn take(&mut self, out: PlaneOut<'_>) {
        match out {
            PlaneOut::Work {
                check,
                op: p::WORK_OPEN,
                ..
            } => self.work = Some(check),
            PlaneOut::Lookup { flags, key, .. } => {
                if flags == p::LK_CALLER {
                    self.lookup = Some(key.to_vec());
                }
                self.callbacks.lookups.push(key.to_vec());
            }
            PlaneOut::Commit { check, ops } => {
                self.callbacks.commit = Some((check, ops.rest().to_vec()));
            }
            PlaneOut::Store {
                flags: p::LK_CALLER,
                key,
                value,
                ..
            } => self.callbacks.stores.push((key.to_vec(), value.to_vec())),
            PlaneOut::RunUsage(busbar_ports::plane::RunUsage { run, .. }) => {
                self.run = Some(run.to_owned())
            }
            _ => {}
        }
    }
}

/// Core's caller-scoped records for one native cell. Core answers the plane's record LOOKUPs from
/// them and applies its conditional COMMITs to them before the plane's next piece: every predicate
/// holds, so APPLIED and the puts land; else CONFLICT and nothing lands.
#[derive(Default, Debug)]
pub(super) struct Store(BTreeMap<Vec<u8>, Vec<u8>>);

impl Store {
    /// A served row's caller created the stored interaction it reads; anyone else's key holds nothing.
    pub(super) fn seeded(owns_record: bool) -> Store {
        let mut store = Store::default();
        if owns_record {
            store.0.insert(RECORD_KEY.to_vec(), stored_record(false));
            store
                .0
                .insert(format!("in/{INTENT}").into_bytes(), stored_record(true));
        }
        store
    }

    fn hits(&self, lookups: &[Vec<u8>], reply: &mut Reply) -> Result<(), String> {
        for (i, key) in lookups.iter().enumerate() {
            if let Some(value) = self.0.get(key) {
                let lookup = u32::try_from(i).map_err(|_| "too many lookups".to_owned())?;
                encode_lookup_hits(reply, &[(lookup, key.as_slice(), value.as_slice())])
                    .map_err(|_| "a lookup hit does not fit".to_owned())?;
            }
        }
        Ok(())
    }

    /// Core's answer to the open callbacks (its piece flags and bytes), or None when none is open.
    pub(super) fn answer(&mut self, open: &mut Callbacks) -> Result<Option<(u32, Reply)>, String> {
        // Core applies a STORE as it reads the answer, before any LOOKUP or COMMIT the answer states.
        self.0.extend(std::mem::take(&mut open.stores));
        let mut reply = Reply::new();
        if !open.lookups.is_empty() {
            if open.commit.is_some() {
                return Err("a record LOOKUP beside a COMMIT in one answer".to_owned());
            }
            self.hits(&std::mem::take(&mut open.lookups), &mut reply)?;
            return Ok(Some((p::P_LOOKUP, reply)));
        }
        let Some((check, ops)) = open.commit.take() else {
            return Ok(None);
        };
        let mut holds = true;
        let mut writes = Vec::new();
        for rec in Records::new(&ops) {
            let rec = rec.map_err(|e| format!("a COMMIT op does not read: {e:?}"))?;
            match rec.tag {
                rec_tag::REC_PRED => {
                    let (pred, rest) = rec
                        .pod_tail::<RecPredRec>()
                        .map_err(|e| format!("a COMMIT predicate does not read: {e:?}"))?;
                    let (key, expected) = rest
                        .split_at_checked(pred.key_len as usize)
                        .ok_or("a COMMIT predicate's key overruns it")?;
                    let now = self.0.get(key).map(Vec::as_slice);
                    holds &= match pred.flags & commit::PRED_MASK {
                        commit::PRED_ABSENT => now.is_none(),
                        commit::PRED_EQUALS => now == Some(expected),
                        other => return Err(format!("unexpected COMMIT predicate {other}")),
                    };
                }
                rec_tag::REC_PUT => {
                    let (put, rest) = rec
                        .pod_tail::<RecPutRec>()
                        .map_err(|e| format!("a COMMIT put does not read: {e:?}"))?;
                    let (key, value) = rest
                        .split_at_checked(put.key_len as usize)
                        .ok_or("a COMMIT put's key overruns it")?;
                    writes.push((key.to_vec(), value.to_vec()));
                }
                other => return Err(format!("unexpected COMMIT op {other}")),
            }
        }
        let outcome = if holds {
            self.0.extend(writes);
            commit::APPLIED
        } else {
            commit::CONFLICT
        };
        encode_committed(&mut reply, &[(check, outcome, 0, 0)])
            .map_err(|_| "a COMMITTED answer does not fit".to_owned())?;
        Ok(Some((p::P_COMMITTED, reply)))
    }
}

pub(super) fn admit(flight: &mut Flight, door: &mut Told) -> Result<(), String> {
    if let Some(key) = door.native.lookup.clone() {
        if key.as_slice() != RECORD_KEY {
            return Err(format!("unexpected stored interaction lookup {key:?}"));
        }
        let mut reply = Reply::new();
        let lookups = std::mem::take(&mut door.native.callbacks.lookups);
        flight
            .records
            .as_ref()
            .ok_or("a native cell holds core's records")?
            .hits(&lookups, &mut reply)?;
        *door = flight.piece(p::FROM_CORE, p::P_LOOKUP, reply.as_bytes())?;
    }
    // Core holds a WORK_OPEN (a write) until the unit is admitted, and admits the unit once, on the walk
    // the plane stated before it: no FORWARD beside the held work admits the route's unnamed walk, and the
    // FORWARD naming the model that would follow the work's answer is refused (`forward_walk_refused`, an
    // empty 502). Core keeps the admitted FORWARD across the work's answer.
    if door.native.work.is_some() && !door.forward {
        return Err(
            "the create's WORK_OPEN came with no FORWARD: core admits the unnamed walk and refuses the model's later FORWARD"
                .to_owned(),
        );
    }
    let forwarded = door.forward;
    let mut reply = Reply::new();
    let mut flags = 0;
    if let Some(check) = door.native.work {
        encode_work_answers(
            &mut reply,
            &[WorkAnswer {
                check,
                status: 0,
                state: 0,
                reference: WORK,
                target: "",
            }],
        )
        .expect("work answer fits");
        flags |= p::P_WORK;
    }
    if flags != 0 {
        *door = flight.piece(p::FROM_CORE, flags, reply.as_bytes())?;
        door.forward |= forwarded;
    }
    Ok(())
}
