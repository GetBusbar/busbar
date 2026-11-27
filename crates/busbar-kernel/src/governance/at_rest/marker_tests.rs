// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Designer 2A 15:08 SIGNING-KEY-REMOVED-ON-RELOAD: a config that removes or replaces
//! `auth.signing_key` without a rotation while state rests on it is refused, from the marker row.

use super::*;
use crate::governance::at_rest::{kid_of, AtRestKeys};
use crate::governance::signing::{TokenSigner, DEFAULT_KID};
use crate::governance::SigningKeys;
use crate::persistence::host_records::tests::{attach, Backend};

const OLD: [u8; 32] = [0x11; 32];
const NEW: [u8; 32] = [0x22; 32];
/// The principal the tests apply configs as.
const PRINCIPAL: &str = "key:test-operator";

fn keys(signer: [u8; 32], previous: Option<[u8; 32]>) -> SigningKeys {
    SigningKeys {
        signer: TokenSigner::from_secret_bytes(&signer, DEFAULT_KID),
        verify_only: previous.into_iter().map(Into::into).collect(),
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
        .admit(Some(&old), PRINCIPAL)
        .await
        .expect("a first key over an unmarked store");
    marker
        .keep(&config_kids(Some(&old))[0], None, true)
        .await
        .unwrap();
    for (what, candidate) in [("removed", None), ("replaced", Some(keys(NEW, None)))] {
        let refusal = marker
            .admit(candidate.as_ref(), PRINCIPAL)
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
        .admit(Some(&old), PRINCIPAL)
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
        .keep(&config_kids(Some(&old))[0], None, true)
        .await
        .unwrap();
    let rotating = keys(NEW, Some(OLD));
    let kids = config_kids(Some(&rotating));
    marker
        .admit(Some(&rotating), PRINCIPAL)
        .await
        .expect("a rotation names the old key as previous");
    // A pass that did not complete keeps the old id named: dropping OLD is still refused.
    marker
        .keep(&kids[0], Some(kids[1].as_str()), false)
        .await
        .unwrap();
    assert!(marker
        .admit(Some(&keys(NEW, None)), PRINCIPAL)
        .await
        .is_err());
    marker
        .keep(&kids[0], Some(kids[1].as_str()), true)
        .await
        .unwrap();
    assert_eq!(marker.marked().await.unwrap(), [kid_of(&NEW)]);
    marker
        .admit(Some(&keys(NEW, None)), PRINCIPAL)
        .await
        .expect("after a completed rotation the old key may go");
    assert!(marker.admit(None, PRINCIPAL).await.is_err());
}

/// A store nothing was ever sealed in under a key blocks nothing (no marker row).
#[tokio::test]
async fn an_unmarked_store_admits_any_config() {
    let marker = marker().await;
    assert!(marker.marked().await.unwrap().is_empty());
    marker.admit(None, PRINCIPAL).await.unwrap();
    marker
        .admit(Some(&keys(NEW, None)), PRINCIPAL)
        .await
        .unwrap();
}

/// The judgement itself: every marked id must be opened by the config's keys.
#[test]
fn judge_requires_every_marked_id_to_be_held() {
    let (a, b) = ("aaaa".to_string(), "bbbb".to_string());
    assert!(judge(&[], &[]).is_ok());
    assert!(judge(std::slice::from_ref(&a), std::slice::from_ref(&a)).is_ok());
    assert!(judge(std::slice::from_ref(&a), &[b.clone(), a.clone()]).is_ok());
    assert!(judge(std::slice::from_ref(&a), &[]).is_err());
    assert!(judge(std::slice::from_ref(&a), std::slice::from_ref(&b)).is_err());
    assert!(judge(&[a.clone(), b.clone()], &[b]).is_err());
}

/// The refusal rows [`capture`] was handed: `(resource, principal)`.
static REFUSALS: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

fn capture(resource: &str, principal: &str) {
    REFUSALS
        .lock()
        .unwrap()
        .push((resource.to_owned(), principal.to_owned()));
}

/// Designer 2A 15:08 binding 5, "The refusal is audited (who tried)" (2A-sec-A 16:17: NOT MET, the
/// row named "busbar"): the one refusal row names the principal whose apply was refused.
#[tokio::test]
async fn the_refusal_is_audited_naming_who_tried() {
    let marker = marker().await;
    marker
        .keep(&config_kids(Some(&keys(OLD, None)))[0], None, true)
        .await
        .unwrap();
    marker
        .admit_into(None, "key:who-tried", capture)
        .await
        .expect_err("removing the key state rests on is refused");
    let rows = REFUSALS.lock().unwrap().clone();
    assert_eq!(
        rows,
        [("removed".to_string(), "key:who-tried".to_string())],
        "one refusal row, naming who tried"
    );
}

/// Designer 2A-sec-A 16:17 B2: the rotation procedure waits until the re-seal is complete; the
/// marker says when: `keep` reports the previous key dropped, once, and the node logs it.
#[tokio::test]
async fn a_completed_rotation_is_reported_once() {
    let marker = marker().await;
    let (old, new) = (kid_of(&OLD), kid_of(&NEW));
    assert!(
        !marker.keep(&old, None, true).await.unwrap(),
        "a first key drops nothing"
    );
    assert!(
        !marker.keep(&new, Some(old.as_str()), false).await.unwrap(),
        "a pass still pending drops nothing"
    );
    assert!(
        marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "the completed pass drops the previous key and says so"
    );
    assert!(
        !marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "said once: a later pass drops nothing"
    );
}

/// Designer 2A-sec 21:45 F2: a pass still pending re-adds its previous key to the marker. Another
/// node's completed pass left the marker naming `NEW` alone; a late node then sealed a row under
/// `OLD`, and this node's pass finds it and cannot finish. `keep(NEW, OLD, pending)` names `OLD`
/// again, so removing `OLD` is refused until a pass completes: else that row is lost.
#[tokio::test]
async fn a_pending_pass_names_its_previous_key_again() {
    let marker = marker().await;
    let (old, new) = (kid_of(&OLD), kid_of(&NEW));
    marker.keep(&old, None, true).await.unwrap();
    assert!(
        marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "another node's completed pass drops OLD"
    );
    assert_eq!(marker.marked().await.unwrap(), std::slice::from_ref(&new));
    assert!(
        !marker.keep(&new, Some(old.as_str()), false).await.unwrap(),
        "a pending pass drops nothing"
    );
    assert_eq!(
        marker.marked().await.unwrap(),
        [new.clone(), old.clone()],
        "the pending pass names its previous key again"
    );
    marker
        .admit(Some(&keys(NEW, None)), PRINCIPAL)
        .await
        .expect_err("removing OLD while a row may rest on it is refused");
    marker
        .admit(Some(&keys(NEW, Some(OLD))), PRINCIPAL)
        .await
        .expect("the rotation itself is still admitted");
    assert!(
        marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "the next completed pass drops OLD again and says so"
    );
    assert_eq!(marker.marked().await.unwrap(), [new]);
}

/// Designer 2A-sec-A 16:17 P4: an admin build reads the marker only when the candidate changes the
/// keys (a group, hook or mint apply that keeps them does not fail while the store is down); every
/// change (removed, replaced, rotated, previous dropped, a first key) is still judged.
#[test]
fn only_a_candidate_that_changes_the_keys_reads_the_marker() {
    let held = AtRestKeys::new(&OLD, None);
    let rotating = AtRestKeys::new(&NEW, Some(&OLD[..]));
    assert!(!changes_key(None, None), "no key held and none brought");
    assert!(
        !changes_key(Some(&held), Some(&keys(OLD, None))),
        "the same key"
    );
    assert!(
        !changes_key(Some(&rotating), Some(&keys(NEW, Some(OLD)))),
        "the same rotation"
    );
    assert!(changes_key(Some(&held), None), "removed");
    assert!(changes_key(Some(&held), Some(&keys(NEW, None))), "replaced");
    assert!(
        changes_key(Some(&held), Some(&keys(NEW, Some(OLD)))),
        "rotated"
    );
    assert!(
        changes_key(Some(&rotating), Some(&keys(NEW, None))),
        "the previous key dropped"
    );
    assert!(changes_key(None, Some(&keys(NEW, None))), "a first key");
}

/// Designer 2A-sec 21:45 F2, the same loss from the other side (reachable once P4 admits a reload
/// that keeps the keys): a completed pass re-sealed only what its own keys open, so it drops only
/// those ids. A node still on `OLD` alone whose pass completes must not drop `NEW`, which another
/// node's rows rest on and this node cannot open.
#[tokio::test]
async fn a_completed_pass_drops_only_keys_it_opens() {
    let marker = marker().await;
    let (old, new) = (kid_of(&OLD), kid_of(&NEW));
    marker.keep(&new, Some(old.as_str()), true).await.unwrap();
    assert!(
        !marker.keep(&old, None, true).await.unwrap(),
        "a node on OLD alone drops nothing it cannot open"
    );
    assert_eq!(
        marker.marked().await.unwrap(),
        [new.clone(), old.clone()],
        "NEW stays named beside OLD"
    );
    assert!(
        marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "a completed pass under NEW with OLD as previous drops OLD"
    );
    assert_eq!(marker.marked().await.unwrap(), [new]);
}

/// Designer 2A-sec 22:02 P1: the marker names the new key, and the previous one, BEFORE the keys
/// are installed for sealing; the re-seal pass and the completed keep follow as before.
#[tokio::test]
async fn the_new_key_and_its_previous_are_named_before_they_seal() {
    let marker = marker().await;
    let (old, new) = (kid_of(&OLD), kid_of(&NEW));
    marker
        .name_before_sealing(&config_kids(Some(&keys(OLD, None))))
        .await
        .unwrap();
    assert_eq!(
        marker.marked().await.unwrap(),
        std::slice::from_ref(&old),
        "a first key is named before anything is sealed under it"
    );
    marker
        .name_before_sealing(&config_kids(Some(&keys(NEW, Some(OLD)))))
        .await
        .unwrap();
    assert_eq!(
        marker.marked().await.unwrap(),
        [old.clone(), new.clone()],
        "a rotation names the new key beside the previous one before it seals"
    );
    assert!(
        marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "the completed pass that follows drops the previous key and says so"
    );
    assert_eq!(marker.marked().await.unwrap(), [new]);
}

/// Designer 2A-sec 22:02 P1: a marker write that fails is an error to the apply or boot that
/// asked for it (its refusal), and nothing is named.
#[tokio::test]
async fn a_marker_write_that_fails_before_sealing_is_an_error() {
    let marker = marker().await;
    fault::REFUSE_WRITES.store(true, std::sync::atomic::Ordering::SeqCst);
    let answer = marker
        .name_before_sealing(&config_kids(Some(&keys(NEW, None))))
        .await;
    fault::REFUSE_WRITES.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        answer.is_err(),
        "a marker write that fails refuses what asked for it"
    );
    assert!(marker.marked().await.unwrap().is_empty());
}

/// Designer 2A-sec 22:17 c1: a build that named its keys and then failed before they were
/// installed for sealing restores what the marker named before, so the unchanged running config
/// is still admitted; a marker another write moved since is left as it is.
#[tokio::test]
async fn a_failed_build_restores_what_it_named() {
    let marker = marker().await;
    let (old, new) = (kid_of(&OLD), kid_of(&NEW));
    let first = marker
        .name_before_sealing(&config_kids(Some(&keys(OLD, None))))
        .await
        .unwrap()
        .expect("a first key is written");
    let named = marker
        .name_before_sealing(&config_kids(Some(&keys(NEW, Some(OLD)))))
        .await
        .unwrap()
        .expect("the new key is written");
    assert_eq!(marker.marked().await.unwrap(), [old.clone(), new.clone()]);
    assert!(
        marker.unname(named).await.unwrap(),
        "the failed build restores the marker"
    );
    assert_eq!(
        marker.marked().await.unwrap(),
        std::slice::from_ref(&old),
        "the marker names what it named before the failed build"
    );
    marker
        .admit(Some(&keys(OLD, None)), PRINCIPAL)
        .await
        .expect("the unchanged running config is admitted");
    let again = marker
        .name_before_sealing(&config_kids(Some(&keys(NEW, Some(OLD)))))
        .await
        .unwrap()
        .expect("the new key is written again");
    assert!(marker.keep(&new, Some(old.as_str()), true).await.unwrap());
    assert!(
        !marker.unname(again).await.unwrap(),
        "a marker a later write moved is not restored"
    );
    assert_eq!(marker.marked().await.unwrap(), [new]);
    assert!(
        marker.unname(first).await.is_ok_and(|restored| !restored),
        "an old naming never restores over a moved marker"
    );
    assert_eq!(marker.marked().await.unwrap(), [kid_of(&NEW)]);
}

/// Designer 2A-sec 22:17 (b): no marker write when the current key is already named. After a
/// completed rotation the marker names the new key alone; a later key-changing apply (or a boot)
/// whose config still names the old key as previous does not name it again, so the pass that
/// follows drops nothing and 'rotation complete' is not logged again.
#[tokio::test]
async fn naming_writes_nothing_when_the_current_key_is_already_named() {
    let marker = marker().await;
    let (old, new) = (kid_of(&OLD), kid_of(&NEW));
    let rotation = config_kids(Some(&keys(NEW, Some(OLD))));
    marker.name_before_sealing(&rotation).await.unwrap();
    assert!(
        marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "the first completed pass drops the previous key"
    );
    assert_eq!(marker.marked().await.unwrap(), std::slice::from_ref(&new));
    let named = marker.name_before_sealing(&rotation).await.unwrap();
    assert_eq!(
        marker.marked().await.unwrap(),
        std::slice::from_ref(&new),
        "no marker write when the current key is already named"
    );
    assert!(
        named.is_none(),
        "nothing was written, so nothing to restore"
    );
    assert!(
        !marker.keep(&new, Some(old.as_str()), true).await.unwrap(),
        "the pass that follows drops nothing: 'rotation complete' is not logged again"
    );
}
