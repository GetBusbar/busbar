// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::{resolve, ProviderDeploy};
use std::collections::HashMap;

const RAW_SECTION: &str = "raw_section";

/// The recognizer a read gets from its admitted plane instance names.
fn names_of(instances: &[&str]) -> SectionNames {
    use crate::config::grammar::{Item, ItemKind, Standing};
    SectionNames::of(
        &Grammar::new(Default::default(), Default::default(), Vec::new()).with_items(
            instances
                .iter()
                .map(|name| Item {
                    kind: ItemKind::Section,
                    name: (*name).to_owned(),
                    module: "plane".to_owned(),
                    image: "linked".to_owned(),
                    standing: Standing::Counts,
                })
                .collect(),
        ),
    )
}

fn read_with<'de, D: Deserializer<'de>>(de: D, instances: &[&str]) -> Result<DeployCfg, D::Error> {
    read_named(de, names_of(instances))
}

/// ROOT-TERM-CUT: `models:` and `pools:` are no core catalog sections; the models plane's `pools:`
/// block is a plane section like any other.
fn read_named<'de, D: Deserializer<'de>>(
    de: D,
    names: SectionNames,
) -> Result<DeployCfg, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Catalog {
        #[serde(default)]
        providers: HashMap<String, ProviderDeploy>,
        #[serde(default)]
        listen: Option<String>,
    }
    struct Document {
        names: SectionNames,
    }
    impl<'de> Visitor<'de> for Document {
        type Value = DeployCfg;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("the section metadata test document")
        }
        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            let (catalog, lifted) = read_document::<_, Catalog>(map, &self.names)?;
            let mut deploy = crate::config::tests::base_deploy();
            deploy.providers = catalog.providers;
            if let Some(listen) = catalog.listen {
                deploy.listen = listen;
            }
            lifted.install(&mut deploy);
            Ok(deploy)
        }
    }
    de.deserialize_map(Document { names })
}

#[test]
fn a_recognized_section_is_lifted_raw_for_its_plane() {
    let read = |text: &str| {
        busbar_contract::yaml::with_deserializer(text, |d| read_with(d, &[RAW_SECTION]))
    };

    let deploy: DeployCfg = read(&format!(
        "{RAW_SECTION}:\n  greeting: hi\n  fees: {{ per_request: 3 }}\n\
         providers: {{}}\n",
    ))
    .expect("a section an admitted plane is named by must parse");
    let remainder: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("greeting: hi").unwrap();
    assert_eq!(
        deploy.instance_sections.get(RAW_SECTION),
        Some(&remainder),
        "the section lands raw, its core-owned `fees` lifted off it"
    );
    assert_eq!(deploy.door_sections().get(RAW_SECTION), Some(&remainder));
    assert!(deploy.plane_fees.contains_key(RAW_SECTION));

    let root = crate::config::resolve(&deploy, &Default::default()).expect("resolves");
    assert!(
        root.plane_sections.contains(RAW_SECTION),
        "LAW 7: the plane is configured"
    );
    let resource = root
        .endpoint_resource(RAW_SECTION)
        .expect("its plane's resource");
    assert_eq!(
        resource.downcast_ref::<(&'static str, busbar_contract::yaml::Value)>(),
        Some(&(RAW_SECTION, remainder.clone())),
        "the resource is `(section, value)`"
    );
    assert_eq!(root.instance_sections().get(RAW_SECTION), Some(&remainder));

    let bare = read(&format!("{RAW_SECTION}: ~\nproviders: {{}}\n")).expect("parses");
    let root = crate::config::resolve(&bare, &Default::default()).expect("resolves");
    assert!(!root.plane_sections.contains(RAW_SECTION));
    assert!(root.endpoint_resource(RAW_SECTION).is_none());
}

#[test]
fn a_decisions_section_with_no_owning_plane_is_refused_as_an_unknown_key() {
    let read = |text: &str| busbar_contract::yaml::with_deserializer(text, |d| read_with(d, &[]));

    let err = read(
        "decisions:\n  \
           models:\n    \
             verdict: { provider: typesafe }\n\
         providers: {}\n",
    )
    .expect_err("a `decisions:` block no admitted plane is named by must be refused")
    .to_string();
    assert!(
        err.contains("unknown field `decisions`"),
        "the refusal must be serde's unknown-field refusal NAMING the key the operator wrote; got: {err}"
    );

    let bare: DeployCfg =
        read("providers: {}\n").expect("a document with no `decisions:` section still parses");
    let bare_errors = resolve(&bare, &HashMap::new()).err().unwrap_or_default();
    assert!(
        !bare_errors.iter().any(|e| e.contains("unknown field")),
        "an absent `decisions:` section must not be refused; got: {bare_errors:?}"
    );
}

/// The recognizer a read gets from admitted plane instances that each require sections
/// (`D_REQUIRES_SECTION`, carried on the grammar).
fn names_requiring(planes: &[(&str, &[&str])]) -> SectionNames {
    use crate::config::grammar::{Item, ItemKind, Standing};
    SectionNames::of(
        &Grammar::new(Default::default(), Default::default(), Vec::new())
            .with_items(
                planes
                    .iter()
                    .map(|(name, _)| Item {
                        kind: ItemKind::Section,
                        name: (*name).to_owned(),
                        module: "plane".to_owned(),
                        image: "linked".to_owned(),
                        standing: Standing::Counts,
                    })
                    .collect(),
            )
            .with_required_sections(planes.iter().map(|(name, required)| {
                (
                    (*name).to_owned(),
                    required.iter().map(|s| (*s).to_owned()).collect(),
                )
            })),
    )
}

#[test]
fn a_section_a_described_plane_requires_is_refused_with_the_1_5_5_missing_field_text() {
    // The document opens the models plane (writes its section): only then is its requirement judged.
    const NO_CATALOG: &str = "listen: \"127.0.0.1:0\"\nmodels: {}\n";
    let requiring = || names_requiring(&[("models", &["providers"])]);
    let read =
        |text: &str| busbar_contract::yaml::with_deserializer(text, |d| read_named(d, requiring()));

    let err = read(NO_CATALOG).expect_err("the models plane requires `providers`");
    assert_eq!(err.to_string(), "missing field `providers`");
    let value: busbar_contract::yaml::Value = busbar_contract::yaml::from_str(NO_CATALOG).unwrap();
    let err = read_named(busbar_contract::yaml::deserializer(value), requiring())
        .expect_err("the in-memory path agrees");
    assert_eq!(err.to_string(), "missing field `providers`");

    read("listen: \"127.0.0.1:0\"\nmodels: {}\nproviders: {}\n")
        .expect("a document carrying the required section reads");
    busbar_contract::yaml::with_deserializer(NO_CATALOG, |d| {
        read_named(d, names_requiring(&[("models", &[])]))
    })
    .expect("a plane requiring nothing leaves `providers` omissible");
}

#[test]
fn every_section_any_admitted_plane_requires_is_required() {
    let names = names_requiring(&[
        ("models", &["providers", "extra"]),
        ("tools", &["providers"]),
    ]);
    let err =
        busbar_contract::yaml::with_deserializer("models: {}\ntools: {}\nproviders: {}\n", |d| {
            read_named(d, names.clone())
        })
        .expect_err("`extra` is required too");
    assert_eq!(err.to_string(), "missing field `extra`");
}

#[test]
fn the_document_reader_refuses_a_document_omitting_a_required_section() {
    use crate::config::grammar::{Item, ItemKind, Standing};
    let grammar = Grammar::empty()
        .with_items(vec![Item {
            kind: ItemKind::Section,
            name: "models".to_owned(),
            module: "plane".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }])
        .with_required_sections([("models".to_owned(), vec!["providers".to_owned()])]);
    let err = deploy_from_yaml_str("listen: \"127.0.0.1:0\"\nmodels: {}\n", &grammar)
        .expect_err("the models plane requires `providers`")
        .to_string();
    assert!(err.contains("missing field `providers`"), "{err}");
    deploy_from_yaml_str(
        "listen: \"127.0.0.1:0\"\nmodels: {}\nproviders: {}\n",
        &grammar,
    )
    .expect("a document carrying `providers` reads");
}

/// LAW 7 (pass2/NEEDS.tsv PLUGIN-MATRIX: no section, no plane): a linked plane the document never
/// opens requires nothing of it; a plane it opens requires its own sections, and only those.
#[test]
fn a_linked_plane_the_document_does_not_open_requires_nothing() {
    use crate::config::grammar::{Item, ItemKind, Standing};
    let read = |text: &str| {
        busbar_contract::yaml::with_deserializer(text, |d| {
            read_named(
                d,
                names_requiring(&[("models", &["providers"]), ("tools", &["extra"])]),
            )
        })
    };
    read("listen: \"127.0.0.1:0\"\n").expect("no plane opened, no section required");
    read("listen: \"127.0.0.1:0\"\nmodels: {}\nproviders: {}\n").expect(
        "the opened plane's section is written; the unopened plane's `extra` is not required",
    );
    let err = read("listen: \"127.0.0.1:0\"\ntools: {}\nproviders: {}\n")
        .expect_err("the opened tools plane requires `extra`");
    assert_eq!(err.to_string(), "missing field `extra`");

    let grammar = Grammar::empty()
        .with_items(vec![Item {
            kind: ItemKind::Section,
            name: "models".to_owned(),
            module: "plane".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }])
        .with_required_sections([("models".to_owned(), vec!["providers".to_owned()])]);
    deploy_from_yaml_str("listen: \"127.0.0.1:0\"\n", &grammar).expect(
        "the document reader: a linked models plane the document never opens requires nothing",
    );
}

#[test]
fn no_section_is_required_and_an_omitted_one_reads_empty() {
    let read = |text: &str| busbar_contract::yaml::with_deserializer(text, |d| read_with(d, &[]));
    const NO_CATALOG: &str = "listen: \"127.0.0.1:0\"\n";

    let deploy = read(NO_CATALOG).expect("no plane requires a catalog section (r3 section 2.5)");
    assert!(deploy.providers.is_empty(), "{:?}", deploy.providers.keys());
    assert!(
        deploy.instance_sections.is_empty(),
        "{:?}",
        deploy.instance_sections.keys()
    );
    let value: busbar_contract::yaml::Value = busbar_contract::yaml::from_str(NO_CATALOG).unwrap();
    read_with(busbar_contract::yaml::deserializer(value), &[]).expect("the in-memory path agrees");

    // ROOT-TERM-CUT: the members the models plane carries are in its `pools:` block.
    let carried = busbar_contract::yaml::with_deserializer(
        "pools:\n  models:\n    m1: { provider: p1 }\nlisten: \"127.0.0.1:0\"\n",
        |d| {
            read_named(
                d,
                SectionNames::of(&crate::tests::pools_grammar(crate::tests::LLM)),
            )
        },
    )
    .expect("a carried section parses as written");
    let block = crate::tests::pools_block(&carried);
    assert_eq!(
        busbar_contract::yaml::ValueExt::get(&block, "models")
            .and_then(busbar_contract::yaml::ValueExt::as_mapping)
            .map(|models| models
                .iter()
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>()),
        Some(vec![busbar_contract::yaml::Value::from("m1")]),
        "the document's own section is kept, not replaced by the supplied empty one"
    );
    assert!(carried.providers.is_empty());

    let err = read("listen: \"x\"\nno_such_key: 1\n").expect_err("unknown key");
    assert!(
        err.to_string().starts_with(
            "no_such_key: unknown field `no_such_key`, expected `providers` or `listen`"
        ),
        "{err}"
    );
}

#[test]
fn two_recognized_sections_each_reach_the_door_beside_their_own_pricing() {
    let read = |text: &str| {
        busbar_contract::yaml::with_deserializer(text, |d| {
            read_with(d, &["beside_declaring", "beside_owned"])
        })
    };

    let deploy: DeployCfg = read(
        "beside_declaring:\n  a: 1\n  fees: { per_request: 3 }\nbeside_owned:\n  receiver: true\n\
         providers: {}\n",
    )
    .expect("two sections admitted planes are named by must parse");
    let written: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("receiver: true").unwrap();
    assert_eq!(deploy.instance_sections.get("beside_owned"), Some(&written));
    assert_eq!(deploy.door_sections().get("beside_owned"), Some(&written));
    assert!(deploy.plane_fees.contains_key("beside_declaring"));
    let bare: DeployCfg = read("beside_declaring:\n  a: 1\nproviders: {}\n")
        .expect("the plane's own section alone parses");
    assert!(!bare.instance_sections.contains_key("beside_owned"));
}

#[test]
fn data_listener_provenance_distinguishes_omitted_explicit_default_and_empty() {
    let read =
        |text: &str| busbar_contract::yaml::with_deserializer(text, |d| read_with(d, &[])).unwrap();
    let omitted = read("providers: {}\n");
    assert!(!omitted.listen_explicit);
    let explicit = read(&format!(
        "providers: {{}}\nlisten: '{}'\n",
        crate::config::DEFAULT_LISTEN_ADDR,
    ));
    assert!(explicit.listen_explicit);
    assert_eq!(omitted.listen, explicit.listen);
    let empty = read("providers: {}\nlisten: ''\n");
    assert!(empty.listen_explicit);
    assert!(empty.listen.is_empty());
}

#[test]
fn overlay_data_listener_is_an_explicit_requirement() {
    let mut deploy = crate::config::tests::base_deploy();
    assert!(!deploy.listen_explicit);
    let settings = crate::config::overlay::RootSettings {
        listen: Some(deploy.listen.clone()),
        ..Default::default()
    };
    settings.apply_to_deploy(&mut deploy);
    assert!(deploy.listen_explicit);
}

/// LICENCE-DESIGN §4 (G5): the one root section a crypto backend declares is read raw, unread by
/// core, and only when the linked backend names it; with none named the key is any unknown key.
#[test]
fn the_backend_section_is_lifted_raw_only_when_the_backend_names_it() {
    const SECTION: &str = "backend_owned";
    let text = format!("{SECTION}: {{ file: /run/secrets/backend }}\nproviders: {{}}\n");
    let deploy = busbar_contract::yaml::with_deserializer(&text, |d| {
        read_named(d, names_of(&[]).with_backend_section(Some(SECTION)))
    })
    .expect("the section the backend names is admitted");
    let written: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("file: /run/secrets/backend").unwrap();
    assert_eq!(deploy.backend_section, Some(written), "the block lands raw");

    let err = busbar_contract::yaml::with_deserializer(&text, |d| read_with(d, &[]))
        .expect_err("a backend that names no section leaves the key unknown")
        .to_string();
    assert!(
        err.contains(&format!("unknown field `{SECTION}`")),
        "refused as any unknown key; got: {err}"
    );
}

/// Every resolve (boot before bind, `--validate`, each reload candidate) hands the block to the
/// linked backend's `accept_section`, and its refusal refuses the configuration. The software
/// backend owns no section, so it accepts its absence and refuses any block it is handed.
#[test]
fn resolve_hands_the_backend_section_to_the_linked_backend() {
    let mut deploy = crate::config::tests::base_deploy();
    let absent = resolve(&deploy, &HashMap::new()).err().unwrap_or_default();
    assert!(
        !absent
            .iter()
            .any(|e| e.contains(busbar_contract::crypto::BACKEND)),
        "no block: the backend accepts; got: {absent:?}"
    );

    deploy.backend_section = Some(busbar_contract::yaml::from_str("file: /x").unwrap());
    let refused = resolve(&deploy, &HashMap::new()).err().unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|e| e.contains("the software backend owns no config section")),
        "the backend's own refusal refuses the configuration; got: {refused:?}"
    );
}
