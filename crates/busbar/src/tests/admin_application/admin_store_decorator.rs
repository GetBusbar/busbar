// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native admin fixture's Store decorator hook: the persistence backend the boot opens is
//! admitted wrapped by the test's decorator, so a key mutation an admin request commits through the
//! served deployment is seen by it.

use busbar_contract::json;
use busbar_contract::persistence::*;
use busbar_contract::records::VirtualKey;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Counts the commits that put or delete an identity key row; forwards every call.
struct KeyCommitCounter {
    inner: Arc<dyn PersistenceBackend>,
    key_commits: Arc<AtomicUsize>,
}

impl PersistenceBackend for KeyCommitCounter {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        let key_mutation = candidate.candidate().mutations.iter().any(|m| match m {
            Mutation::Put { address, .. } | Mutation::Delete(address) => {
                address.namespace == *b"busbar.identity1" && address.key.first() == Some(&b'K')
            }
            _ => false,
        });
        if key_mutation {
            self.key_commits.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.commit(candidate, key)
    }
}

#[tokio::test]
async fn test_store_decorator_sees_the_commit_of_an_admin_key_patch() {
    const CHILD: &str = "BUSBAR_ADMIN_STORE_DECORATOR_5C1E7A90B3D2";
    const WITNESS: &str =
        "actual root case test_store_decorator_sees_the_commit_of_an_admin_key_patch completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_store_decorator_sees_the_commit_of_an_admin_key_patch-actual-store",
    );
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let document = json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    let key_commits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&key_commits);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .decorate_store(move |backend| {
                Arc::new(KeyCommitCounter {
                    inner: backend,
                    key_commits: Arc::clone(&counter),
                })
            }),
    )
    .await;
    let current = served.current();
    let core = current
        .governance
        .as_ref()
        .expect("the actual Store opened governance")
        .core_store()
        .expect("the actual Store remains admitted");
    let key = VirtualKey {
        id: "decorated-key".into(),
        name: "decorated".into(),
        enabled: true,
        ..Default::default()
    };
    core.identity().put_key(&key).await.expect("seed the key");
    let seeded = key_commits.load(Ordering::SeqCst);
    assert!(
        seeded > 0,
        "the decorator sees the commit that seeds the key through the served Store"
    );
    let response = crate::root::test_plugins::operator_client()
        .patch(format!(
            "http://{}/api/v1/admin/keys/{}",
            served.addr, key.id
        ))
        .json(&json::json!({"enabled": false}))
        .send()
        .await
        .expect("the PATCH is answered");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(status.as_u16(), 200, "the admin PATCH is admitted: {body}");
    assert!(
        key_commits.load(Ordering::SeqCst) > seeded,
        "the decorator sees the commit of the admin PATCH of the key"
    );
    println!("{WITNESS}");
}
