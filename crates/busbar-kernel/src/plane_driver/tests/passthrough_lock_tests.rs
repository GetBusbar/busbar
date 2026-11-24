// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEC-01, the two locks at use, below config: whatever a member or binding was configured to do,
//! the far end relays the caller's credential only on a plane admitted for passthrough (LOCK 1),
//! and never relays a credential Busbar accepted as its own (LOCK 2, every plane).

use super::*;

/// One member at `a.test`, marked passthrough as a config would mark it, on a seat whose plane is
/// `admitted` (or not) for passthrough.
fn passthrough_rig(admitted: bool) -> Rig {
    let mut r = rig(
        &[("a.test", Script::Answer(200, None, vec![b"ok"]))],
        OnExhausted::Status503,
        None,
    );
    r.egress
        .member_sets
        .get_mut(POOL)
        .unwrap()
        .edit_members(|members| members[0].passthrough = true);
    r.egress.passthrough_admitted = admitted;
    r
}

fn carrying(credential: crate::auth::CallerCredential) -> UnitRoute {
    UnitRoute {
        caller_credential: Some(credential),
        ..route()
    }
}

fn provider_key() -> crate::auth::CallerCredential {
    crate::auth::CallerCredential::adopted(busbar_contract::Secret::new(
        b"sk-provider-own-key".to_vec(),
    ))
}

/// LOCK 1: a member marked passthrough on a plane outside the predicate is lent no caller
/// credential: no auth call sees it, nothing is dialled, and the unit is refused.
#[tokio::test]
async fn a_passthrough_member_off_an_admitted_plane_is_lent_no_caller_credential() {
    // Control first: on an admitted plane the same member is lent the caller's key and dialled.
    let admitted = passthrough_rig(true);
    let t = token();
    let far = admitted.egress.unit(carrying(provider_key()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await, "the admitted relay is sent");
    let _ = drain(&far, &t).await;
    assert_eq!(
        *admitted.auth.callers.lock().unwrap(),
        vec![Some(b"sk-provider-own-key".to_vec())],
        "control: an admitted plane's passthrough member is lent the caller's key"
    );
    assert_eq!(admitted.table.opened.lock().unwrap().len(), 1);

    let refused = passthrough_rig(false);
    let t = token();
    let far = refused.egress.unit(carrying(provider_key()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        !far.send(&t, request()).await,
        "a plane outside the predicate never relays the caller's credential"
    );
    assert!(
        refused
            .auth
            .callers
            .lock()
            .unwrap()
            .iter()
            .all(Option::is_none),
        "no auth call was lent the caller's credential"
    );
    assert!(
        refused.table.opened.lock().unwrap().is_empty(),
        "nothing reached the upstream"
    );
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Refused(busbar_contract::caps::ReasonCode::CredentialUnavailable),
        "the unit is refused, not failed over"
    );
}

/// LOCK 2: on an admitted (models-like) plane, a credential Busbar accepted as its own (a virtual
/// key) is never relayed by passthrough: the request is refused and the upstream sees nothing; a
/// provider key Busbar did not verify as its own is relayed on the same member (BYOK).
#[tokio::test]
async fn a_busbar_credential_is_never_relayed_by_passthrough_but_a_provider_key_is() {
    let r = passthrough_rig(true);

    // Control first: the caller's own provider key is relayed to the member.
    let t = token();
    let far = r.egress.unit(carrying(provider_key()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await, "BYOK is relayed");
    let _ = drain(&far, &t).await;
    drop(far);
    assert_eq!(
        *r.auth.callers.lock().unwrap(),
        vec![Some(b"sk-provider-own-key".to_vec())],
        "control: a provider key Busbar did not verify as its own is relayed"
    );
    assert_eq!(r.table.opened.lock().unwrap().len(), 1);

    let virtual_key = crate::auth::CallerCredential::adopted(busbar_contract::Secret::new(
        b"bbk_busbar-virtual-key".to_vec(),
    ))
    .accepted_as_own();
    let t = token();
    let far = r.egress.unit(carrying(virtual_key));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        !far.send(&t, request()).await,
        "a Busbar credential is never sent by passthrough"
    );
    assert_eq!(
        *r.auth.callers.lock().unwrap(),
        vec![Some(b"sk-provider-own-key".to_vec())],
        "the virtual key was lent to no auth call"
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "the virtual key never reached the upstream"
    );
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Refused(busbar_contract::caps::ReasonCode::CredentialUnavailable),
        "the request is refused, not forwarded and not failed over"
    );
}
