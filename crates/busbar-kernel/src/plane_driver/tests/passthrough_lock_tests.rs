// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEC-01, the two locks at use, below config: whatever a member or binding was configured to do,
//! the far end relays the caller's credential only on a plane admitted for passthrough (LOCK 1),
//! and only a credential marked foreign to Busbar (LOCK 2, every plane, fail closed): a credential
//! Busbar accepted as its own, or one nobody marked, is never relayed.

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

fn unmarked(bytes: &[u8]) -> crate::auth::CallerCredential {
    crate::auth::CallerCredential::adopted(busbar_contract::Secret::new(bytes.to_vec()))
}

/// The caller's provider key, as the gate marks one no Busbar verifier accepted (BYOK).
fn provider_key() -> crate::auth::CallerCredential {
    unmarked(b"sk-provider-own-key").foreign_to_busbar()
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

/// LOCK 2 (fail closed): on an admitted (models-like) plane only a credential marked foreign to
/// Busbar is relayed (a provider key, BYOK). A Busbar virtual key, which the gate never marks
/// foreign, is never relayed: the request is refused and the upstream sees nothing; nor is any
/// credential nobody marked (default construction).
#[tokio::test]
async fn a_busbar_credential_is_never_relayed_by_passthrough_but_a_provider_key_is() {
    let r = passthrough_rig(true);

    // Control first: the caller's provider key, marked foreign, is relayed to the member.
    let t = token();
    let far = r.egress.unit(carrying(provider_key()));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(far.send(&t, request()).await, "BYOK is relayed");
    let _ = drain(&far, &t).await;
    drop(far);
    assert_eq!(
        *r.auth.callers.lock().unwrap(),
        vec![Some(b"sk-provider-own-key".to_vec())],
        "control: a provider key marked foreign to Busbar is relayed"
    );
    assert_eq!(r.table.opened.lock().unwrap().len(), 1);

    // A Busbar virtual key: the gate accepted it as Busbar's own, so it is not marked foreign.
    let t = token();
    let far = r.egress.unit(carrying(unmarked(b"bbk_busbar-virtual-key")));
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
    drop(far);

    // Fail closed: a credential nobody marked foreign (default construction) is never relayed,
    // whatever it looks like.
    let t = token();
    let far = r.egress.unit(carrying(unmarked(b"sk-provider-own-key")));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        !far.send(&t, request()).await,
        "an unmarked credential is treated as Busbar's own and never sent"
    );
    assert_eq!(
        r.auth.callers.lock().unwrap().len(),
        1,
        "the unmarked credential was lent to no auth call"
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        1,
        "nothing more reached the upstream"
    );
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Refused(busbar_contract::caps::ReasonCode::CredentialUnavailable),
        "the request is refused"
    );
}

/// SEC-01 follow-up (1), pinned so it cannot change silently: a token an auth plugin verified (an
/// OIDC, LDAP or trusted-header provider: a credential no Busbar verifier accepted as Busbar's own)
/// is judged foreign by the gate's rule, so a passthrough member of an admitted plane relays it to
/// the upstream (1.5.5's meaning of passthrough; `--validate` warns about it). A Busbar virtual key
/// the `keys` verifier accepted is not judged foreign and is never relayed.
#[tokio::test]
async fn a_token_an_auth_plugin_verified_is_relayed_but_a_busbar_virtual_key_is_not() {
    use crate::auth::ChainVerdict;
    // The credential as the gate hands it on: marked foreign exactly when no Busbar verifier
    // accepted it as Busbar's own (auth::auth_middleware_held, the SEC-01 LOCK 2 mark).
    let judged = |module: &str, engine_key: bool, token: &[u8]| {
        let verdict = ChainVerdict::Identified {
            module: module.into(),
            principal: busbar_contract::auth::Principal::from_id("caller"),
            resolved: engine_key
                .then(|| std::sync::Arc::new(crate::governance::VirtualKey::default())),
            signed_authority: None,
        };
        let credential = unmarked(token);
        if crate::auth::caller_credential::accepted_as_busbar_own(&verdict, false) {
            credential
        } else {
            credential.foreign_to_busbar()
        }
    };
    let r = passthrough_rig(true);

    for (plugin, secret) in [
        ("corp-oidc", &b"eyJ-oidc-identity-token"[..]),
        ("corp-ldap", &b"ldap-bind-token"[..]),
        ("trusted-header", &b"header-identity"[..]),
    ] {
        let credential = judged(plugin, false, secret);
        assert!(
            credential.is_foreign_to_busbar(),
            "{plugin}: a token an auth plugin verified is not Busbar's own"
        );
        let t = token();
        let far = r.egress.unit(carrying(credential));
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(
            far.send(&t, request()).await,
            "{plugin}: the identity token is relayed"
        );
        let _ = drain(&far, &t).await;
        drop(far);
        assert_eq!(
            r.auth.callers.lock().unwrap().last(),
            Some(&Some(secret.to_vec())),
            "{plugin}: the upstream's auth call is lent the caller's identity token"
        );
    }
    let relayed = r.auth.callers.lock().unwrap().len();
    assert_eq!(relayed, 3);
    assert_eq!(r.table.opened.lock().unwrap().len(), 3);

    // A Busbar virtual key the keys verifier accepted: never judged foreign, never relayed.
    let credential = judged(crate::config::KEYS_MODULE, true, b"bbk_busbar-virtual-key");
    assert!(!credential.is_foreign_to_busbar());
    let t = token();
    let far = r.egress.unit(carrying(credential));
    assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
    assert!(
        !far.send(&t, request()).await,
        "a Busbar virtual key is never sent by passthrough"
    );
    assert_eq!(
        r.auth.callers.lock().unwrap().len(),
        relayed,
        "the virtual key was lent to no auth call"
    );
    assert_eq!(
        r.table.opened.lock().unwrap().len(),
        3,
        "the virtual key never reached the upstream"
    );
    assert_eq!(
        far.member(&t, 2).await,
        Pick::Refused(busbar_contract::caps::ReasonCode::CredentialUnavailable)
    );
}
