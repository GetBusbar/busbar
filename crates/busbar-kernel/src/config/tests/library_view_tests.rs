// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashMap;

use busbar_contract::secret_ref::SecretRef;
use busbar_plugin_abi::host_side::caller::Accept;

use super::*;
use crate::config::min3::{InsecureTransport, InsecureTransportMap, PROVIDERS_SECTION};
use crate::config::ProviderDeploy;

const REFERENCE_SLOT: &str = "LIBRARY_VIEW_REFERENCE_SENTINEL";

fn def(yaml: &str) -> ProviderDef {
    busbar_contract::yaml::from_str(yaml).expect("a catalog entry")
}

fn deployed(def: &ProviderDef, yaml: &str) -> ResolvedProvider {
    let deploy: ProviderDeploy = busbar_contract::yaml::from_str(yaml).expect("a deployment");
    ResolvedProvider::merge(def, &deploy)
}

fn reference() -> String {
    format!("api_key: {{ module: fixture-source, settings: {{ slot: {REFERENCE_SLOT} }} }}\n")
}

/// The fixture generation: `vault-bound` names the configured auth instance `vault-auth`; `inline`
/// states its reference and a style word; `keyless` states neither; `shipped` is in the catalog only.
fn fixture() -> (LibraryView, HashMap<String, ProviderDef>) {
    let catalog_def =
        def("protocol: proto-a\nbase_url: https://user:pw@api.example.com:8443/v1?x=1\n");
    let mut providers = HashMap::new();
    providers.insert(
        "vault-bound".to_owned(),
        deployed(
            &catalog_def,
            &format!("{}auth: vault-auth\nallow_private: true\n", reference()),
        ),
    );
    providers.insert(
        "inline".to_owned(),
        deployed(&catalog_def, &format!("{}auth: bearer\n", reference())),
    );
    let mut keyless = deployed(&catalog_def, &reference());
    keyless.api_key = SecretRef::None;
    providers.insert("keyless".to_owned(), keyless);

    let mut acceptances = InsecureTransportMap::new();
    let accepted = InsecureTransport {
        accept: Accept(Accept::PLAINTEXT),
        reason: "lab loopback".into(),
    };
    acceptances.insert(
        (PROVIDERS_SECTION.into(), "inline".into()),
        accepted.clone(),
    );
    // Another section's instance of the same name is not this entry's acceptance.
    acceptances.insert(("models".into(), "keyless".into()), accepted);

    let view = LibraryView::of_deployed(&providers, |name| name == "vault-auth", &acceptances);
    let mut catalog = HashMap::new();
    catalog.insert("inline".to_owned(), catalog_def);
    catalog.insert(
        "shipped".to_owned(),
        def("protocol: proto-b\nbase_url: http://shipped.example.org/api\n"),
    );
    (view, catalog)
}

#[test]
fn library_view_classifies_each_deployed_credential_per_d25() {
    let (view, _) = fixture();
    let credential = |name: &str| view.entries[name].credential.clone();
    assert_eq!(
        credential("vault-bound"),
        Credential::Instance("vault-auth".into())
    );
    assert_eq!(credential("inline"), Credential::Inline);
    assert_eq!(credential("keyless"), Credential::None);
    for entry in view.entries.values() {
        assert!(entry.deployed);
        assert_eq!(entry.protocol, "proto-a");
    }
}

#[test]
fn library_view_carries_consent_and_the_scheme_and_host_only() {
    let (view, _) = fixture();
    assert!(view.entries["vault-bound"].allow_private);
    assert!(!view.entries["inline"].allow_private);
    assert_eq!(
        view.entries["inline"].insecure_transport,
        Some(InsecureTransport {
            accept: Accept(Accept::PLAINTEXT),
            reason: "lab loopback".into(),
        })
    );
    assert_eq!(view.entries["keyless"].insecure_transport, None);
    for entry in view.entries.values() {
        assert_eq!(entry.host.as_deref(), Some("https://api.example.com"));
    }
}

#[test]
fn library_view_adds_shipped_entries_undeployed_and_keeps_deployed_ones() {
    let (mut view, catalog) = fixture();
    view.add_shipped(&catalog);
    assert_eq!(
        view.entries.keys().map(String::as_str).collect::<Vec<_>>(),
        ["inline", "keyless", "shipped", "vault-bound"]
    );
    let shipped = &view.entries["shipped"];
    assert!(!shipped.deployed);
    assert_eq!(shipped.protocol, "proto-b");
    assert_eq!(shipped.credential, Credential::None);
    assert!(!shipped.allow_private);
    assert_eq!(shipped.host.as_deref(), Some("http://shipped.example.org"));
    assert!(view.entries["inline"].deployed);
    assert_eq!(view.entries["inline"].credential, Credential::Inline);
}

#[test]
fn library_view_never_prints_a_reference() {
    let (mut view, catalog) = fixture();
    view.add_shipped(&catalog);
    assert_eq!(view.entries.len(), 4);
    let printed = format!("{view:?}");
    for hidden in [
        REFERENCE_SLOT,
        "fixture-source",
        "user",
        "pw",
        "8443",
        "/v1",
    ] {
        assert!(!printed.contains(hidden), "`{hidden}` printed: {printed}");
    }
}
