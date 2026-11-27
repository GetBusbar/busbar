// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Async host adapters over the canonical record and history owners.
//! Authorization happens at construction from admitted instance facts; the old
//! synchronous RecordRows bridge is deliberately not used by these adapters.

use crate::persistence::{
    facade::{CoreStore, PendingId},
    history::{self, History},
    host_records::{self, HostRecords},
    record_ops::HeldOp,
};
use busbar_contract::{
    host_records::conditional,
    records::{PlaneRecord, PlaneRecordRef, PlaneSelector, Retention},
    Secret,
};
use std::sync::Arc;

/// Normal plane records accept already instance-qualified keys. This preserves
/// the existing host's single authorization/key framing boundary.
pub(crate) struct AsyncRecords {
    store: Arc<CoreStore>,
    instance: String,
    /// The authorized schema names. A schema's own fixed name (`RecordSchemaId::as_str()`, a
    /// constant) is held as it is, never copied; a name read off a request is held owned.
    schemas: Vec<std::borrow::Cow<'static, str>>,
}
impl AsyncRecords {
    pub(crate) fn authorized<S: Into<std::borrow::Cow<'static, str>>>(
        store: Arc<CoreStore>,
        instance: &str,
        schemas: impl IntoIterator<Item = S>,
    ) -> Result<Self, host_records::Error> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "one schema entry per record kind the instance declared at admission (plus the chain-life schema), held for the call's store access"
            )
        )]
        let result = Self {
            store,
            instance: instance.into(),
            schemas: schemas.into_iter().map(Into::into).collect(),
        };
        result.owner()?;
        Ok(result)
    }
    fn owner(&self) -> Result<HostRecords<'_>, host_records::Error> {
        HostRecords::authorized(
            &self.store,
            &self.instance,
            self.schemas.iter().map(|schema| &**schema),
        )
    }
    pub(crate) async fn get(
        &self,
        schema: &str,
        key: &[u8],
    ) -> Result<Option<Secret<Vec<u8>>>, host_records::Error> {
        self.owner()?.get(schema, key).await
    }
    #[cfg(test)]
    pub(crate) async fn put(
        &self,
        schema: &str,
        key: &[u8],
        value: Secret<Vec<u8>>,
    ) -> Result<host_records::Outcome, host_records::Error> {
        self.owner()?.put(schema, key, value).await
    }
    pub(crate) async fn page(
        &self,
        schema: &str,
        prefix: &[u8],
        after: Option<&host_records::Cursor>,
    ) -> Result<host_records::Page, host_records::Error> {
        self.owner()?.scan(schema, prefix, after).await
    }
    /// A class-M receipt identity for one request on these records (DES-264).
    #[cfg(test)]
    pub(crate) async fn record_op(&self) -> Result<HeldOp, host_records::Error> {
        Ok(self.store.record_op().await?)
    }
    pub(crate) async fn conditional(
        &self,
        held: &HeldOp,
        request: &conditional::Request,
    ) -> Result<host_records::Outcome, host_records::Error> {
        self.owner()?.conditional(held, request).await
    }
    pub(crate) async fn retry(
        &self,
        id: PendingId,
    ) -> Result<host_records::Outcome, host_records::Error> {
        self.owner()?.retry(id).await
    }
}

pub use crate::persistence::history::{
    Collection as HistoryCollection, Error as HistoryError, Mode as HistoryMode,
    Outcome as HistoryOutcome,
};

pub(crate) struct Declaration {
    pub(crate) kind: String,
    pub(crate) mode: history::Mode,
    pub(crate) retention: Retention,
    pub(crate) parent: Option<String>,
}

/// Immutable admitted collection declarations; every operation reconstructs a
/// borrowed owner over these same facts, without backend slots or blocking.
pub struct AsyncHistory {
    pub(crate) store: Arc<CoreStore>,
    pub(crate) instance: String,
    pub(crate) declarations: Vec<Declaration>,
}
impl AsyncHistory {
    pub(crate) fn owner(&self) -> Result<History<'_>, history::Error> {
        History::authorized(
            &self.store,
            &self.instance,
            self.declarations.iter().map(|d| history::Collection {
                kind: &d.kind,
                mode: d.mode,
                retention: d.retention,
                parent: d.parent.as_deref(),
            }),
        )
    }
    pub async fn get(&self, kind: &str, id: &str) -> Result<Option<PlaneRecord>, history::Error> {
        self.owner()?.get(kind, id).await
    }
    pub async fn upsert(
        &self,
        record: PlaneRecordRef<'_>,
    ) -> Result<history::Outcome, history::Error> {
        self.owner()?.upsert(record).await
    }
    pub async fn append(
        &self,
        record: PlaneRecordRef<'_>,
    ) -> Result<history::Outcome, history::Error> {
        self.owner()?.append(record).await
    }
    /// Retain operation before awaiting. Resubmitting it after cancellation
    /// discovers the original immutable native plan instead of replanning.
    pub async fn append_with_id(
        &self,
        operation: [u8; 16],
        record: PlaneRecordRef<'_>,
    ) -> Result<HistoryOutcome, HistoryError> {
        self.owner()?.append_with_id(operation, record).await
    }
    /// Append a group of one partition as one candidate under one logical operation (all or
    /// none): the native admin audit drain's journal group (PERF-1-AUDIT C.3).
    pub async fn append_group_with_id(
        &self,
        operation: [u8; 16],
        records: &[PlaneRecordRef<'_>],
    ) -> Result<HistoryOutcome, HistoryError> {
        self.owner()?.append_group_with_id(operation, records).await
    }
    pub async fn upsert_with_id(
        &self,
        operation: [u8; 16],
        record: PlaneRecordRef<'_>,
    ) -> Result<HistoryOutcome, HistoryError> {
        self.owner()?.upsert_with_id(operation, record).await
    }
    pub async fn list(
        &self,
        kind: &str,
        selector: &PlaneSelector<'_>,
    ) -> Result<Vec<PlaneRecord>, history::Error> {
        self.owner()?.list(kind, selector).await
    }
    /// `History::list_appended`: an append collection as one live read reaches it.
    pub async fn list_appended(&self, kind: &str) -> Result<Vec<PlaneRecord>, history::Error> {
        self.owner()?.list_appended(kind).await
    }
    pub async fn parents(&self, kind: &str) -> Result<Vec<String>, history::Error> {
        self.owner()?.parents(kind).await
    }
    pub async fn delete(&self, kind: &str, id: &str) -> Result<history::Outcome, history::Error> {
        self.owner()?.delete(kind, id).await
    }
    pub async fn purge(
        &self,
        kind: &str,
        before: u64,
    ) -> Result<(history::Outcome, u64), history::Error> {
        self.owner()?.purge(kind, before).await
    }
    pub async fn retry(&self, id: PendingId) -> Result<history::Outcome, history::Error> {
        self.owner()?.retry(id).await
    }
}
