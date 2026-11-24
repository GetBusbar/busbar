// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEC-01 LOCK 2, the gate's half (fail closed): only a credential no Busbar verifier accepted (a
//! provider key on an open door, a third party's identity token) is judged foreign to Busbar and may
//! be marked so; a virtual key, a ticket or a delegated token is Busbar's own, and a credential
//! nobody marked is treated as Busbar's own.

use super::*;
use crate::auth::ChainVerdict;
use busbar_contract::auth::Principal;

fn identified(module: &str, engine_key: bool) -> ChainVerdict {
    ChainVerdict::Identified {
        module: module.into(),
        principal: Principal::from_id("caller"),
        resolved: engine_key.then(|| std::sync::Arc::new(crate::governance::VirtualKey::default())),
        signed_authority: None,
    }
}

#[test]
fn only_a_credential_no_busbar_verifier_accepted_is_marked_foreign() {
    // Control first: what Busbar did not verify as its own stays the caller's (BYOK relays it).
    assert!(
        !accepted_as_busbar_own(&ChainVerdict::Open, false, &[]),
        "an open door verified nothing: the caller's provider key is its own"
    );
    assert!(
        !accepted_as_busbar_own(&identified("corp-idp", false), false, &[]),
        "a third party's identity token is not Busbar's own"
    );
    assert!(
        CallerCredential::verified("sk-provider-key")
            .foreign_to_busbar()
            .is_foreign_to_busbar(),
        "control: a credential the gate marks foreign is relayable"
    );

    assert!(
        accepted_as_busbar_own(&identified(crate::config::KEYS_MODULE, true), false, &[]),
        "a virtual key the keys verifier accepted is Busbar's own"
    );
    assert!(
        accepted_as_busbar_own(&identified(crate::config::KEYS_MODULE, false), false, &[]),
        "whatever the keys verifier accepted is Busbar's own"
    );
    assert!(
        accepted_as_busbar_own(&identified("delegated", true), false, &[]),
        "an engine arm's resolved key (a delegated token) is Busbar's own"
    );
    assert!(
        accepted_as_busbar_own(&ChainVerdict::Open, true, &[]),
        "a spent Busbar ticket is Busbar's own"
    );
    let foreign = CallerCredential::verified("sk-provider-key").foreign_to_busbar();
    assert!(
        foreign.clone().is_foreign_to_busbar(),
        "the mark travels with every holder of the one buffer"
    );
    assert!(
        !CallerCredential::verified("bbk_virtual-key").is_foreign_to_busbar(),
        "an unmarked credential (default construction) is treated as Busbar's own"
    );
    assert!(
        !CallerCredential::adopted(busbar_contract::Secret::new(b"unjudged".to_vec()))
            .is_foreign_to_busbar(),
        "an adopted credential nobody marked is treated as Busbar's own"
    );
}
