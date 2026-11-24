// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Designer 2A 15:08 SIGNING-KEY-REMOVED-ON-RELOAD: a config that removes or replaces
//! `auth.signing_key` without a rotation while state rests on it is refused, from the marker row.

use super::*;
use crate::governance::at_rest::kid_of;
use crate::governance::signing::{TokenSigner, DEFAULT_KID};
use crate::governance::SigningKeys;
use crate::persistence::host_records::tests::{attach, Backend};

const OLD: [u8; 32] = [0x11; 32];
const NEW: [u8; 32] = [0x22; 32];

fn keys(signer: [u8; 32], previous: Option<[u8; 32]>) -> SigningKeys {
    SigningKeys {
        signer: TokenSigner::from_secret_bytes(&signer, DEFAULT_KID),
        verify_only: previous.into_iter().collect(),
    }
}

async fn marker() -> AtRestMarker {
    AtRestMarker::new(Arc::new(attach(Arc::new(Backend::default())).await)).unwrap()
}

/// A store whose state was sealed under `OLD` refuses a config with no signing key, and one that
/// replaces `OLD` with `NEW` without naming `OLD` as previous; the refusal names the published code
/// and the rotation remedy, and carries no key and no key id.
#[tokio::test]
async fn removing_or_replacing_the_signing_key_with_sealed_state_is_refused() {
    let marker = marker().await;
    let old = keys(OLD, None);
    marker
        .admit(Some(&old))
        .await
        .expect("a first key over an unmarked store");
    marker
        .keep(&config_kids(Some(&old))[0], true)
        .await
        .unwrap();
    for (what, candidate) in [("removed", None), ("replaced", Some(keys(NEW, None)))] {
        let refusal = marker
            .admit(candidate.as_ref())
            .await
            .expect_err(&format!("the signing key {what} while state rests on it"));
        assert!(refusal.contains("BUSBAR-8040"), "{refusal}");
        assert!(refusal.contains("signing_keys_verify_only"), "{refusal}");
        assert!(
            !refusal.contains(&config_kids(Some(&old))[0]),
            "no key id in the text: {refusal}"
        );
    }
    marker
        .admit(Some(&old))
        .await
        .expect("the same key is admitted");
}

/// Rotate (`NEW` with `OLD` as previous) is admitted; once the re-wrap completed the marker names
/// `NEW` alone, so dropping `OLD` is admitted, and removing `NEW` is still refused.
#[tokio::test]
async fn rotate_then_remove_the_old_key_is_admitted() {
    let marker = marker().await;
    let old = keys(OLD, None);
    marker
        .keep(&config_kids(Some(&old))[0], true)
        .await
        .unwrap();
    let rotating = keys(NEW, Some(OLD));
    marker
        .admit(Some(&rotating))
        .await
        .expect("a rotation names the old key as previous");
    // A pass that did not complete keeps the old id named: dropping OLD is still refused.
    marker
        .keep(&config_kids(Some(&rotating))[0], false)
        .await
        .unwrap();
    assert!(marker.admit(Some(&keys(NEW, None))).await.is_err());
    marker
        .keep(&config_kids(Some(&rotating))[0], true)
        .await
        .unwrap();
    assert_eq!(marker.marked().await.unwrap(), [kid_of(&NEW)]);
    marker
        .admit(Some(&keys(NEW, None)))
        .await
        .expect("after a completed rotation the old key may go");
    assert!(marker.admit(None).await.is_err());
}

/// A store nothing was ever sealed in under a key blocks nothing (no marker row).
#[tokio::test]
async fn an_unmarked_store_admits_any_config() {
    let marker = marker().await;
    assert!(marker.marked().await.unwrap().is_empty());
    marker.admit(None).await.unwrap();
    marker.admit(Some(&keys(NEW, None))).await.unwrap();
}

/// The judgement itself: every marked id must be opened by the config's keys.
#[test]
fn judge_requires_every_marked_id_to_be_held() {
    let (a, b) = ("aaaa".to_string(), "bbbb".to_string());
    assert!(judge(&[], &[]).is_ok());
    assert!(judge(&[a.clone()], &[a.clone()]).is_ok());
    assert!(judge(&[a.clone()], &[b.clone(), a.clone()]).is_ok());
    assert!(judge(&[a.clone()], &[]).is_err());
    assert!(judge(&[a.clone()], &[b.clone()]).is_err());
    assert!(judge(&[a.clone(), b.clone()], &[b]).is_err());
}
