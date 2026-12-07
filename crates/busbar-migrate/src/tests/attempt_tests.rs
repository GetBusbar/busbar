// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 5S: the upgrade attempt a boot records expires 600 s after it is recorded.

use std::cell::RefCell;

use busbar_contract::persistence::NamespaceId;
use busbar_contract::secure::SecureVec;

use super::*;
use crate::records::{Candidate, Committed, Page, StoreFail};
use crate::scratch::Scratch;

/// A store that keeps what is put and applies every commit.
#[derive(Default)]
struct Kept {
    rows: RefCell<Vec<(Vec<u8>, Vec<u8>)>>,
}

impl RecordStore for Kept {
    fn scan(&self, _: NamespaceId, _: Option<&[u8]>, _: u32) -> Result<Page, StoreFail> {
        Ok(Page {
            rows: self
                .rows
                .borrow()
                .iter()
                .map(|(key, value)| (key.clone(), SecureVec::from(value.clone())))
                .collect(),
            next: None,
        })
    }

    fn read(&self, _: NamespaceId, _: &[u8]) -> Result<Option<SecureVec>, StoreFail> {
        Ok(None)
    }

    fn commit(&self, candidate: Candidate) -> Result<Committed, StoreFail> {
        for (_, key, value) in &candidate.put {
            self.rows.borrow_mut().push((key.clone(), value.to_vec()));
        }
        Ok(Committed::Applied)
    }

    fn register(&self) -> Result<(), StoreFail> {
        Ok(())
    }
}

/// LIM-EXPIRY_SECS: an attempt recorded now is not abandoned 599 s later and is at 600 s.
#[test]
fn expiry_secs_fires_at_its_published_value() {
    assert_eq!(attempts::EXPIRY_SECS, 600);
    let store = Kept::default();
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\n");
    let mut attempt = Attempt {
        store: &store,
        config: &path,
        begun: None,
    };
    let before = now();
    attempt
        .begin([1; 32], [2; 32])
        .expect("the attempt is recorded");
    let after = now();
    let local = attempts::Local {
        stamped: false,
        nonce: None,
        config_sha256: [0; 32],
    };
    let abandoned_at = (before + 590..=after + 610)
        .find(|&at| {
            !attempts::settle(&store, &local, at)
                .expect("settles")
                .is_empty()
        })
        .expect("the attempt is abandoned once it expires");
    assert!(
        (before + 600..=after + 600).contains(&abandoned_at),
        "abandoned at {abandoned_at}, recorded between {before} and {after}"
    );
}
