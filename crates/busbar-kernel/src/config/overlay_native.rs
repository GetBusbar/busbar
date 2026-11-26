// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native overlay custody. The existing head and immutable chunk bytes retain their layout;
//! one guarded core transaction installs a generation and retires its predecessor.
use std::sync::{Arc, Mutex};

use crate::hashing::Sha256;
use busbar_contract::Secret;
use serde::{Deserialize, Serialize};

use super::overlay::{OverlayDoc, OverlayReadState};
use crate::persistence::{
    facade::CoreStore,
    scoped::{Expected, HeldOp, Mutation, Outcome, Predicate, Request, ScopedStore},
};

const SCHEMA: &str = "busbar.config.overlay.v1";
pub(crate) const STAGING: &[u8] = b"staging:";
pub(crate) const STAGING_VERSION: &[u8] = &[1];
const HEAD: &[u8] = b"head";
type Observed = Arc<Mutex<Option<Option<Vec<u8>>>>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    version: u32,
    generation: [u8; 16],
    length: u64,
    digest: [u8; 32],
}

/// Current-layout rows for a validated overlay, streamed one immutable chunk at a
/// time. The final row is its head. Importers must confirm every preceding chunk
/// before installing that head, and must keep their target inactive until activation.
/// This encoder performs no historical interpretation or backend access.
pub struct MigrationRows<'a> {
    bytes: &'a [u8],
    generation: [u8; 16],
    chunk: usize,
    head: Option<Secret<Vec<u8>>>,
}

pub fn migration_rows(
    bytes: &Secret<Vec<u8>>,
    generation: [u8; 16],
) -> Result<MigrationRows<'_>, String> {
    let bytes = bytes.expose(&crate::seal::lend()).as_slice();
    let doc: OverlayDoc = serde_json::from_slice(bytes)
        .map_err(|_| "migration target overlay does not match the current schema")?;
    if doc.version == 0 || doc.version > super::overlay::OVERLAY_VERSION {
        return Err("migration target overlay version is unsupported".into());
    }
    let head = Head {
        version: 1,
        generation,
        length: u64::try_from(bytes.len())
            .map_err(|_| "migration target overlay length is unsupported")?,
        digest: Sha256::digest(bytes),
    };
    let head = Secret::new(
        serde_json::to_vec(&head).map_err(|_| "migration target overlay head encoding failed")?,
    );
    Ok(MigrationRows {
        bytes,
        generation,
        chunk: 0,
        head: Some(head),
    })
}

impl Iterator for MigrationRows<'_> {
    type Item = Result<(busbar_contract::persistence::Address, Secret<Vec<u8>>), String>;
    fn next(&mut self) -> Option<Self::Item> {
        let chunks = self
            .bytes
            .len()
            .div_ceil(busbar_contract::bounded::MAX_RECORD_BYTES);
        let (key, value) = if self.chunk < chunks {
            let index = self.chunk;
            self.chunk += 1;
            let start = index * busbar_contract::bounded::MAX_RECORD_BYTES;
            let end =
                (self.bytes.len() - start).min(busbar_contract::bounded::MAX_RECORD_BYTES) + start;
            (
                chunk_key(&self.generation, index as u64),
                Secret::new(self.bytes[start..end].to_vec()),
            )
        } else {
            (HEAD.to_vec(), self.head.take()?)
        };
        Some(
            crate::persistence::scoped::migration_address(
                true,
                "busbar.config.overlay",
                SCHEMA,
                &key,
            )
            .map(|address| (address, value))
            .map_err(|_| "migration target overlay address encoding failed".into()),
        )
    }
}

struct Candidate {
    request: Request,
    head: Vec<u8>,
    stages: Vec<Request>,
    staged: usize,
    conflicted: bool,
    cleanup: Option<Request>,
}

enum State {
    Idle,
    Busy,
    Pending(Box<Candidate>),
    NeedsReload,
}

pub(super) struct NativeOverlay {
    store: ScopedStore,
    core: Arc<CoreStore>,
    observed: Observed,
    state: Mutex<State>,
}

struct Operation<'a> {
    overlay: &'a NativeOverlay,
    candidate: Option<Candidate>,
    needs_reload: bool,
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        let next = self.candidate.take().map_or(
            if self.needs_reload {
                State::NeedsReload
            } else {
                State::Idle
            },
            |candidate| State::Pending(Box::new(candidate)),
        );
        *self
            .overlay
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = next;
    }
}

impl NativeOverlay {
    pub(super) fn new(core: Arc<CoreStore>, observed: Observed) -> Result<Self, String> {
        let store =
            ScopedStore::host_private(core.clone(), "busbar.config.overlay", [SCHEMA.to_string()])
                .map_err(|error| format!("config overlay scope: {error:?}"))?;
        Ok(Self {
            store,
            core,
            observed,
            state: Mutex::new(State::Idle),
        })
    }

    pub(super) fn core_store_handle(&self) -> Arc<CoreStore> {
        self.core.clone()
    }

    #[cfg(test)]
    pub(super) fn observed(&self) -> Observed {
        self.observed.clone()
    }

    pub(super) fn require_reload(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if matches!(*state, State::Idle) {
            *state = State::NeedsReload;
        }
    }

    /// Whether a mutation is refused until a successful reload: the quarantine a lost or
    /// unconfirmed write leaves. A generation rebuilt for a mutation reopens a fresh Store, so it
    /// asks the serving one first.
    pub(super) fn refuses_mutation(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(|error| error.into_inner()),
            State::NeedsReload
        )
    }

    fn begin(&self, reload: bool) -> Result<Operation<'_>, String> {
        let previous = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if matches!(*state, State::Busy) {
                return Err("config overlay Store operation is already in progress".into());
            }
            if !reload && matches!(*state, State::NeedsReload) {
                return Err("config overlay recovery requires a successful config reload before further mutation".into());
            }
            std::mem::replace(&mut *state, State::Busy)
        };
        let needs_reload = matches!(previous, State::NeedsReload | State::Pending(_));
        Ok(Operation {
            overlay: self,
            candidate: match previous {
                State::Pending(candidate) => Some(*candidate),
                _ => None,
            },
            needs_reload,
        })
    }

    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        self.store
            .get(SCHEMA, key)
            .await
            .map(|value| value.map(|bytes| bytes.into_exposed(&crate::seal::lend())))
            .map_err(|error| format!("config overlay read: {error:?}"))
    }

    async fn snapshot(&self) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), String> {
        loop {
            let Some(raw) = self.get(HEAD).await? else {
                return Ok((None, None));
            };
            let head: Head = serde_json::from_slice(&raw)
                .map_err(|error| format!("invalid config overlay head: {error}"))?;
            if head.version != 1 || head.length == 0 {
                return Err("invalid config overlay generation".into());
            }
            let length = usize::try_from(head.length)
                .map_err(|_| "config overlay length cannot be represented")?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(length)
                .map_err(|_| "config overlay allocation could not be reserved")?;
            let mut complete = true;
            for index in 0..length.div_ceil(busbar_contract::bounded::MAX_RECORD_BYTES) {
                let key = chunk_key(&head.generation, index as u64);
                let Some(chunk) = self.get(&key).await? else {
                    complete = false;
                    break;
                };
                let expected =
                    (length - bytes.len()).min(busbar_contract::bounded::MAX_RECORD_BYTES);
                if chunk.len() != expected {
                    return Err("config overlay chunk length mismatch".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            if complete {
                if Sha256::digest(&bytes) != head.digest {
                    return Err("config overlay digest mismatch".into());
                }
                return Ok((Some(raw), Some(bytes)));
            }
            if self.get(HEAD).await?.as_deref() == Some(raw.as_slice()) {
                return Err("config overlay generation is incomplete".into());
            }
        }
    }

    /// The Store overlay as a read (boot, reload) takes it: an overlay from a newer busbar is
    /// BUSBAR-3006; an unreadable one is refused uncoded (it never fails soft onto base config).
    fn decode(bytes: Option<Vec<u8>>) -> Result<Option<OverlayDoc>, String> {
        match super::overlay::classify_bytes(bytes) {
            OverlayReadState::Absent => Ok(None),
            OverlayReadState::Loaded(doc) => Ok(Some(*doc)),
            OverlayReadState::Unreadable => Err(
                "config overlay in Store is unreadable; use --config-only to boot on config.yaml without it".into(),
            ),
            OverlayReadState::VersionTooNew(version) => Err(crate::diagnostics::coded(
                &crate::diagnostics::CONFIG_OVERLAY_VERSION_TOO_NEW,
                format_args!(
                    "config overlay version {version} is newer than this binary; use --config-only to boot on config.yaml without it"
                ),
            )),
        }
    }

    /// The Store overlay as a read-modify-write apply takes it: an unreadable one (BUSBAR-3003)
    /// or one from a newer busbar (BUSBAR-3004) is never overwritten, so the apply is refused.
    fn decode_for_write(bytes: Option<Vec<u8>>) -> Result<Option<OverlayDoc>, String> {
        match super::overlay::classify_bytes(bytes) {
            OverlayReadState::Absent => Ok(None),
            OverlayReadState::Loaded(doc) => Ok(Some(*doc)),
            OverlayReadState::Unreadable => Err(crate::diagnostics::coded(
                &crate::diagnostics::CONFIG_OVERLAY_CORRUPT_REFUSE_WRITE,
                "config overlay in Store is unreadable; refusing to overwrite it, so this change was not persisted",
            )),
            OverlayReadState::VersionTooNew(version) => Err(crate::diagnostics::coded(
                &crate::diagnostics::CONFIG_OVERLAY_VERSION_TOO_NEW_RMW,
                format_args!(
                    "config overlay version {version} was written by a newer busbar; refusing to overwrite it, so this change was not persisted"
                ),
            )),
        }
    }

    pub(super) async fn read_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        self.snapshot().await.map(|(_, bytes)| bytes)
    }

    pub(super) async fn read_required(&self) -> Result<Option<OverlayDoc>, String> {
        let (head, bytes) = self.snapshot().await?;
        let doc = Self::decode(bytes)?;
        let mut observed = self
            .observed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if observed.is_none() {
            *observed = Some(head);
        }
        Ok(doc)
    }

    pub(super) async fn reopen(&self) -> Result<(Self, Option<OverlayDoc>), String> {
        let mut operation = self.begin(true)?;
        if let Some(candidate) = operation.candidate.as_mut() {
            self.submit(candidate).await?;
            operation.candidate.take();
        }
        let (head, bytes) = self.snapshot().await?;
        let doc = Self::decode(bytes)?;
        let observed = {
            let mut observed = self
                .observed
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match observed.as_ref() {
                None => {
                    *observed = Some(head);
                    self.observed.clone()
                }
                Some(previous) if previous == &head => self.observed.clone(),
                Some(_) => {
                    operation.needs_reload = true;
                    Arc::new(Mutex::new(Some(head)))
                }
            }
        };
        Ok((
            Self {
                store: self.store.clone(),
                core: self.core.clone(),
                observed,
                state: Mutex::new(State::Idle),
            },
            doc,
        ))
    }

    async fn submit(&self, candidate: &mut Candidate) -> Result<bool, String> {
        let generation = candidate.request.op.bytes();
        if candidate.conflicted {
            self.retire_conflicted(candidate).await?;
            return Ok(false);
        }
        while let Some(stage) = candidate.stages.get(candidate.staged) {
            let outcome = self
                .store
                .conditional_native(stage)
                .await
                .map_err(|error| format!("config overlay chunk persistence: {error:?}"))?;
            match outcome {
                Outcome::Applied => {}
                Outcome::ConditionConflict => {
                    let Mutation::Put { key, value, .. } = &stage.mutations[0] else {
                        unreachable!("chunk stage is one immutable put")
                    };
                    let saved = self
                        .store
                        .get(SCHEMA, key)
                        .await
                        .map_err(|error| format!("config overlay chunk read: {error:?}"))?;
                    if self.get(&staging_key(&generation)).await?.as_deref()
                        != Some(STAGING_VERSION)
                        || saved
                            .as_ref()
                            .map(|bytes| bytes.expose(&crate::seal::lend()).as_slice())
                            != Some(value.expose(&crate::seal::lend()).as_slice())
                    {
                        return Err(
                            "immutable config overlay chunk conflicts with its generation".into(),
                        );
                    }
                }
                other => {
                    return Err(format!(
                        "config overlay chunk persistence was not confirmed; exact stage retained: {other:?}"
                    ));
                }
            }
            candidate.staged += 1;
        }
        match self
            .store
            .conditional_native(&candidate.request)
            .await
            .map_err(|error| format!("config overlay persistence: {error:?}"))?
        {
            Outcome::Applied => Ok(true),
            Outcome::ConditionConflict => {
                candidate.conflicted = true;
                self.retire_conflicted(candidate).await?;
                Ok(false)
            }
            outcome => Err(format!(
                "config overlay persistence was not confirmed; exact candidate retained: {outcome:?}"
            )),
        }
    }

    async fn retire_conflicted(&self, candidate: &mut Candidate) -> Result<(), String> {
        if candidate.cleanup.is_none() {
            let expected = self.get(HEAD).await?;
            // A competing identical import may already expose these immutable chunks.
            if expected.as_deref() == Some(candidate.head.as_slice()) {
                return Ok(());
            }
            let head: Head =
                serde_json::from_slice(&candidate.head).map_err(|error| error.to_string())?;
            let prefix = chunk_prefix(&head.generation);
            let op = self
                .core
                .record_op()
                .await
                .map_err(|error| format!("config overlay cleanup identity: {error:?}"))?;
            candidate.cleanup = Some(Request {
                op: op.into(),
                predicates: vec![Predicate {
                    schema: SCHEMA.into(),
                    key: HEAD.to_vec(),
                    expected: expected.map_or(Expected::Absent, |bytes| {
                        Expected::Exact(Secret::new(bytes))
                    }),
                }],
                mutations: vec![
                    unmark(&head.generation),
                    Mutation::DeleteRange {
                        schema: SCHEMA.into(),
                        exact_key_length: (prefix.len() + 8) as u64,
                        prefix,
                    },
                ],
            });
        }
        let cleanup = candidate
            .cleanup
            .as_ref()
            .expect("cleanup candidate installed before await");
        match self
            .store
            .conditional_native(cleanup)
            .await
            .map_err(|error| format!("config overlay conflict cleanup: {error:?}"))?
        {
            Outcome::Applied => Ok(()),
            Outcome::ConditionConflict => {
                candidate.cleanup.take();
                Err("config overlay conflict cleanup must retry against its new head".into())
            }
            outcome => Err(format!(
                "config overlay conflict cleanup pending; exact candidate retained: {outcome:?}"
            )),
        }
    }

    pub(super) async fn update(
        &self,
        edit: impl FnOnce(&mut OverlayDoc) + Send,
    ) -> Result<(), String> {
        let mut operation = self.begin(false)?;
        let recovering = operation.candidate.is_some();
        if operation.candidate.is_none() {
            let (expected, bytes) = self.snapshot().await?;
            let changed = {
                let mut observed = self
                    .observed
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                match observed.as_ref() {
                    None => {
                        *observed = Some(expected.clone());
                        false
                    }
                    Some(previous) => previous != &expected,
                }
            };
            if changed {
                operation.needs_reload = true;
                return Err("config overlay changed since this App generation was recovered; reload before mutation".into());
            }
            let mut doc = Self::decode_for_write(bytes)?.unwrap_or_default();
            edit(&mut doc);
            doc.version = super::overlay::OVERLAY_VERSION;
            let bytes = serde_json::to_vec(&doc.authoring(&crate::seal::acquire()))
                .map_err(|error| error.to_string())?;
            // The generation is a held receipt identity: its chunk stages land in its partition
            // and every stage request holds it.
            let held = self
                .core
                .record_op()
                .await
                .map_err(|error| format!("config overlay operation identity: {error:?}"))?;
            let op_id = held.bytes();
            let head = Head {
                version: 1,
                generation: op_id,
                length: bytes.len() as u64,
                digest: Sha256::digest(&bytes),
            };
            let head = serde_json::to_vec(&head).map_err(|error| error.to_string())?;
            let mut mutations = vec![Mutation::Put {
                schema: SCHEMA.into(),
                key: HEAD.to_vec(),
                value: Secret::new(head.clone()),
            }];
            if let Some(raw) = &expected {
                let old: Head = serde_json::from_slice(raw).map_err(|error| error.to_string())?;
                let prefix = chunk_prefix(&old.generation);
                mutations.push(Mutation::DeleteRange {
                    schema: SCHEMA.into(),
                    exact_key_length: (prefix.len() + 8) as u64,
                    prefix,
                });
            }
            mutations.push(unmark(&op_id));
            let stages = stage_chunks(&held, &bytes);
            operation.candidate = Some(Candidate {
                head,
                stages,
                staged: 0,
                conflicted: false,
                cleanup: None,
                request: Request {
                    op: held.into(),
                    predicates: vec![
                        marked(&op_id),
                        Predicate {
                            schema: SCHEMA.into(),
                            key: HEAD.to_vec(),
                            expected: expected.map_or(Expected::Absent, |bytes| {
                                Expected::Exact(Secret::new(bytes))
                            }),
                        },
                    ],
                    mutations,
                },
            });
        }
        let candidate = operation
            .candidate
            .as_mut()
            .expect("candidate custody installed");
        let applied = self.submit(candidate).await?;
        if applied && !recovering {
            *self
                .observed
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(Some(candidate.head.clone()));
        }
        operation.needs_reload |= !applied;
        operation.candidate.take();
        if !applied {
            Err("config overlay changed in Store; reload before retrying".into())
        } else if recovering {
            Err("a prior config overlay candidate was resolved; reload configuration before retrying this mutation".into())
        } else {
            Ok(())
        }
    }
}

pub(crate) fn maintenance_address(
    key: &[u8],
) -> Result<busbar_contract::persistence::Address, crate::persistence::facade::AccessError> {
    crate::persistence::scoped::migration_address(true, "busbar.config.overlay", SCHEMA, key)
        .map_err(|_| crate::persistence::facade::AccessError::Corrupt)
}

pub(crate) fn head_address(
) -> Result<busbar_contract::persistence::Address, crate::persistence::facade::AccessError> {
    maintenance_address(HEAD)
}

pub(crate) fn head_generation(bytes: &[u8]) -> Option<[u8; 16]> {
    let head: Head = serde_json::from_slice(bytes).ok()?;
    (head.version == 1 && head.length != 0).then_some(head.generation)
}

fn staging_key(generation: &[u8; 16]) -> Vec<u8> {
    [STAGING, generation.as_slice()].concat()
}

fn marked(generation: &[u8; 16]) -> Predicate {
    Predicate {
        schema: SCHEMA.into(),
        key: staging_key(generation),
        expected: Expected::Exact(Secret::new(STAGING_VERSION.to_vec())),
    }
}

fn unmark(generation: &[u8; 16]) -> Mutation {
    Mutation::Delete {
        schema: SCHEMA.into(),
        key: staging_key(generation),
    }
}

pub(crate) fn chunk_prefix(generation: &[u8; 16]) -> Vec<u8> {
    let mut key = b"chunk:".to_vec();
    key.extend_from_slice(generation);
    key
}
fn chunk_key(generation: &[u8; 16], index: u64) -> Vec<u8> {
    let mut key = chunk_prefix(generation);
    key.extend_from_slice(&index.to_be_bytes());
    key
}

/// Chunk stage ops are `gen8 ‖ digest(generation, index)[..8]`: they land in the generation's
/// receipt partition, and each stage holds the generation's identity.
fn stage_chunks(held: &HeldOp, bytes: &[u8]) -> Vec<Request> {
    let generation = held.bytes();
    bytes
        .chunks(busbar_contract::bounded::MAX_RECORD_BYTES)
        .enumerate()
        .map(|(index, chunk)| {
            let mut hash = Sha256::new();
            hash.update(b"busbar.overlay.chunk-stage.v1\0");
            hash.update(generation);
            hash.update((index as u64).to_be_bytes());
            let digest: [u8; 32] = hash.finalize();
            let tail = digest[..8].try_into().expect("fixed digest width");
            let key = chunk_key(&generation, index as u64);
            let mut request = Request {
                op: held.with_tail(tail).into(),
                predicates: vec![Predicate {
                    schema: SCHEMA.into(),
                    key: key.clone(),
                    expected: Expected::Absent,
                }],
                mutations: vec![Mutation::Put {
                    schema: SCHEMA.into(),
                    key,
                    value: Secret::new(chunk.to_vec()),
                }],
            };
            if index == 0 {
                request.predicates.push(Predicate {
                    schema: SCHEMA.into(),
                    key: staging_key(&generation),
                    expected: Expected::Absent,
                });
                request.mutations.push(Mutation::Put {
                    schema: SCHEMA.into(),
                    key: staging_key(&generation),
                    value: Secret::new(STAGING_VERSION.to_vec()),
                });
            } else {
                request.predicates.push(marked(&generation));
            }
            request
        })
        .collect()
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/overlay_native_tests.rs"]
mod tests;
