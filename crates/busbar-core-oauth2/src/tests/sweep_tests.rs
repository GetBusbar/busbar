// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::shared::{
    digest, now_secs, Indexed, SubjectIndex, Swap, INDEX_GRACE_SECS, SUBJECT_INDEX,
};

const CLIENT: &str = "a-client-holding-no-consent";

/// Whether a subject's index still names a client indexed at `t0` (whose records hold no consent
/// of that subject) after the subject sweep runs at `t0 + age`.
async fn still_indexed_after(age: u64) -> bool {
    let carried = crate::issuer::Carried::over(crate::testkit::memory_store().await)
        .expect("the in-memory store opens the oauth-as scope");
    let shared = std::sync::Arc::clone(carried.store());
    let id = digest("a-subject");
    let t0 = now_secs();
    shared
        .cas_cell::<SubjectIndex, ()>(SUBJECT_INDEX, id.as_str(), t0, |ix, _| {
            ix.clients.insert(CLIENT.to_string(), Indexed { at: t0 });
            Ok(Swap::Write(()))
        })
        .await
        .expect("the subject's index is written");
    shared
        .sweep_subjects_at(t0 + age)
        .await
        .expect("the subject sweep runs");
    shared
        .read_cell::<SubjectIndex>(SUBJECT_INDEX, &id)
        .await
        .expect("the subject's index reads")
        .3
        .clients
        .contains_key(CLIENT)
}

/// A subject index entry is kept through its 600 s grace even when the client holds no consent of
/// the subject: 600 s after it was indexed the sweep keeps it, at 601 s it is swept.
#[tokio::test]
async fn index_grace_secs_fires_at_its_published_value() {
    assert_eq!(INDEX_GRACE_SECS, 600);
    assert!(
        still_indexed_after(600).await,
        "600 s after it was indexed the entry is inside its grace"
    );
    assert!(
        !still_indexed_after(601).await,
        "601 s after it was indexed the entry is swept"
    );
}
