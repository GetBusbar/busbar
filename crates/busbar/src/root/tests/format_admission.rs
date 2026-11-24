// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #319 r4 §5 and §13 ("production root S6 reachability"): through the gateway's own admission
//! path, an older record format reaches the conversion before ordinary admission, every row is
//! converted, the final publication admits ordinarily, and a process of the old epoch is fenced.
//! The production 1 -> 2 manifest step leaves every row as it was.

use busbar_contract::persistence::{witness, NamespaceId};
use busbar_contract::secure::SecureVec;
use busbar_migrate::records::{Candidate, Committed, RecordStore};

use super::{Store, AUDIT_NS};

const DATA_NS: NamespaceId = NamespaceId(*b"test.format319\0\0");

/// A runtime that drives the store while the test thread blocks, as the boot's runtime drives it
/// while the conversion runs on a blocking thread.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn format_zero_is_refused_before_any_write() {
    exercise_conversion(0);
}

#[test]
fn format_one_reopens_through_production_boot_with_its_original_rows() {
    exercise_conversion(1);
}

fn exercise_conversion(from: u32) {
    let (expected, audit_count) = (b"v", 1usize);
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let old = Store::new(
        rt.block_on(crate::root::real_store::core_over(backend.clone())),
        rt.handle().clone(),
    );
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let ns = NamespaceId(manifest.namespace);
    let mut bytes = old.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    for at in [8, 12, 16, 20] {
        bytes[at..at + 4].copy_from_slice(&from.to_le_bytes());
    }
    let mut c = Candidate::default();
    c.put
        .push((ns, manifest.key.clone(), SecureVec::from(bytes)));
    c.delete
        .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
    for key in 0..5u8 {
        c.put
            .push((DATA_NS, vec![key], SecureVec::from(b"v".to_vec())));
    }
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);

    if from == 0 {
        // The production step starts at format 1. Format 0 is refused before any write.
        assert!(rt
            .block_on(crate::root::boot::admit_format(backend, false))
            .is_err());
        assert_eq!(
            old.read(ns, b"step").unwrap().map(|cursor| cursor.to_vec()),
            None
        );
        return;
    }
    let startup = rt
        .block_on(crate::root::boot::admit_format(backend, false))
        .expect("converted, published and admitted");
    let now = Store::new(
        startup
            .store()
            .expect("ordinary admission after the publication"),
        rt.handle().clone(),
    );
    let rows = now.scan(DATA_NS, None, 16).unwrap().rows;
    let mut keys: Vec<_> = rows.iter().map(|(key, _)| key.clone()).collect();
    keys.sort_unstable();
    assert_eq!(keys, (0..5u8).map(|key| vec![key]).collect::<Vec<_>>());
    assert!(rows.iter().all(|(_, value)| value.to_vec() == expected));
    let published = now.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    assert_eq!(published[8..12], 2u32.to_le_bytes());
    assert_eq!(published[72..76], [0; 4]);
    assert_eq!(now.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    let evolved = now
        .scan(AUDIT_NS, None, 16)
        .unwrap()
        .rows
        .into_iter()
        .filter(|(key, _)| key.starts_with(b"RECORDS_EVOLVED/"))
        .count();
    assert_eq!(evolved, audit_count);

    // The process admitted before the conversion is fenced; its row never lands.
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(old.commit(late).unwrap(), Committed::Fenced);
    assert_eq!(now.read(DATA_NS, &[9]).unwrap().map(|v| v.to_vec()), None);
}
