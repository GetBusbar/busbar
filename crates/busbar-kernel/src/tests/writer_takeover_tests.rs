// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The in-process writer takeover seam ([`super::take_over`]) over one real primitive Store: two
//! writers registered as two boots register, the second closes the first, and the Store itself
//! fences the first one's next commit.

use std::sync::Arc;

use busbar_contract::persistence::{
    Address, Candidate, Decision, Failure, Mutation, NamespaceId, PreparedCandidate,
    CANDIDATE_VERSION,
};
use busbar_contract::Secret;

use crate::persistence::commit::{NoEffectCause, SubmitResult};
use crate::persistence::facade::CoreStore;

/// A made-up application namespace the commits write.
const WIDGETS: NamespaceId = NamespaceId(*b"test.widgets.v1\0");

/// One unconditional Put of `key` stamped by `core`.
fn put(core: &CoreStore, key: &[u8]) -> PreparedCandidate {
    PreparedCandidate::new(Candidate {
        id: core.next_id().expect("the writer stamps"),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: vec![Mutation::Put {
            address: Address {
                namespace: WIDGETS.0,
                key: key.to_vec(),
            },
            value: Secret::new(b"widgets".to_vec()),
        }],
        time: None,
        result: Secret::new(Vec::new()),
    })
    .expect("a valid candidate")
}

/// Commit one Put by `core`: its result and, for a send that applied nothing, why.
async fn commit(core: &CoreStore, key: &[u8]) -> (SubmitResult, Option<NoEffectCause>) {
    let (submission, cause) = core
        .submit_traced(put(core, key))
        .await
        .expect("the facade admits the commit");
    (submission.result, cause)
}

fn applied(result: &SubmitResult) -> bool {
    matches!(result, SubmitResult::Decided(decision) if matches!(**decision, Decision::Applied(_)))
}

#[tokio::test]
async fn a_writer_taken_over_is_fenced_and_its_successor_commits() {
    let backend = crate::real_store::native_backend().await;
    let first = crate::writer_takeover::started_over(Arc::clone(&backend)).await;
    let (result, _) = commit(&first, b"a-before").await;
    assert!(
        applied(&result),
        "A commits while it is the live writer: {result:?}"
    );

    let second = crate::writer_takeover::started_over(Arc::clone(&backend)).await;
    let predecessor = first.authority().expect("A's authority");
    assert_ne!(
        predecessor.writer,
        second.authority().expect("B's authority").writer,
        "two boots register two writers"
    );
    super::take_over(&second, predecessor)
        .await
        .expect("B takes over A's writer row");

    let (result, cause) = commit(&first, b"a-after").await;
    assert!(
        matches!(result, SubmitResult::NoEffect(Failure::Refused))
            && cause == Some(NoEffectCause::Fenced),
        "A's next commit is fenced by the Store: {result:?}, cause {cause:?}"
    );
    for key in [b"b-one".as_slice(), b"b-two".as_slice()] {
        let (result, _) = commit(&second, key).await;
        assert!(applied(&result), "B's commits apply: {result:?}");
    }
}
