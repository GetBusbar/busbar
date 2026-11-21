// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLANE-NEUTRAL: the deployment's published key is a generic capability. Any plane that declares a
//! signing domain is handed the public half of ITS OWN domain at start, under its own kid prefix,
//! whatever section declares it; a plane that declares none is handed nothing.

use super::*;

fn leak(decl: PlaneDecl) -> &'static PlaneDecl {
    Box::leak(Box::new(decl))
}

fn signing(key: &'static str, section: &'static str, domain: &'static str) -> &'static PlaneDecl {
    let mut decl = crate::plane_driver::dispatch::neutral_sibling_decl(key, section, "member");
    decl.declaration.signing_domain = Some(domain);
    decl.declaration.signing_kid_prefix = Some("pfx-");
    leak(decl)
}

fn publish(domain: &str, prefix: &str) -> Option<PublishedKey> {
    Some(PublishedKey {
        kid: format!("{prefix}deploy"),
        spki_base64: format!("spki-of:{domain}"),
    })
}

#[test]
fn every_plane_declaring_a_signing_domain_gets_its_own_published_key() {
    let first = signing("plane-one", "section-one", "one/signing/v1");
    let second = signing("plane-two", "section-two", "two/signing/v1");
    let silent = leak(crate::plane_driver::dispatch::neutral_sibling_decl(
        "plane-three",
        "section-three",
        "member",
    ));
    let keys = published_keys_for(&[first, second, silent], publish);
    assert_eq!(
        keys.get("plane-one"),
        Some(&PublishedKey {
            kid: "pfx-deploy".into(),
            spki_base64: "spki-of:one/signing/v1".into(),
        })
    );
    assert_eq!(
        keys.get("plane-two").map(|k| k.spki_base64.as_str()),
        Some("spki-of:two/signing/v1"),
        "each plane gets the key of its OWN domain"
    );
    assert_eq!(keys.get("plane-three"), None, "no signing domain, no key");
}

#[test]
fn no_configured_signing_key_publishes_no_trust_key_to_any_plane() {
    let first = signing("plane-one", "section-one", "one/signing/v1");
    assert!(published_keys_for(&[first], |_, _| None).is_empty());
}

#[test]
fn the_start_context_hands_a_plane_only_its_own_published_trust_key() {
    let first = signing("plane-one", "section-one", "one/signing/v1");
    let mut ctx = BootCtx::stub();
    ctx.published_keys = published_keys_for(&[first], publish);
    let ctx: &dyn PlaneBootCtx = &ctx;
    assert_eq!(
        ctx.published_key("plane-one").map(|k| k.kid),
        Some("pfx-deploy".to_string())
    );
    assert_eq!(ctx.published_key("plane-two"), None);
}
