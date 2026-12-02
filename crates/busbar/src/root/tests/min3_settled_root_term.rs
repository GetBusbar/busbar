// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE G2: a plane's settled block is written back under its section key (the root term
//! it states), never under its instance name, which is no configuration key.

use super::settlement::answer;
use super::Configured;
use busbar_contract::secure::SecureVec;
use busbar_plugin_loader::instance::{Described, Settled};
use busbar_plugin_sdk::types::KindCode;

fn plane(items: Vec<(u16, Vec<u8>)>) -> (Configured, Described) {
    let instance = Configured {
        kind: KindCode::Plane,
        identity: "busbar-plane-mcp".to_owned(),
        name: "mcp".to_owned(),
        config: b"{}".to_vec().into(),
        limits: Default::default(),
        private_reach: Box::default(),
    };
    let described = Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: 0,
        items,
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    };
    (instance, described)
}

fn settled() -> Settled {
    Settled {
        config_json: SecureVec::from(&br#"{"servers":{}}"#[..]),
        core_cfg: Vec::new(),
        answered: true,
    }
}

#[test]
fn a_plane_block_settles_under_its_root_term() {
    let (instance, described) = plane(vec![(
        busbar_plugin_sdk::plane::tag::D_ROOT_TERM,
        b"tools".to_vec(),
    )]);
    let answer = answer(1, &instance, &described, settled()).expect("a plane settles");
    assert_eq!(answer.path, ["tools"]);
    assert_eq!(answer.placement, busbar_migrate::BagPlacement::Block);
}

#[test]
fn a_plane_stating_no_root_term_settles_under_its_instance_name() {
    let (instance, described) = plane(Vec::new());
    let answer = answer(1, &instance, &described, settled()).expect("a plane settles");
    assert_eq!(answer.path, ["mcp"]);
}
