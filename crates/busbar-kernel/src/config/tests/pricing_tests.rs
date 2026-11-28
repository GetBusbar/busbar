// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OWNER pricing model: ONE root `pricing:` table, `subject: {thing: rate}`, subject = `kind/instance[/lane]`
//! with trailing wildcards; lowered at resolve onto the rate card core already prices (`(lane, thing)`):
//! a non-plane subject onto its measurement lane, a plane subject onto its plane lane. The plane's own
//! `rate_card:` stays a permanent alias; naming the same subject both ways is refused.

use super::*;
use crate::config::*;
use std::collections::HashMap;

fn resolved(text: &str) -> Result<RootCfg, Vec<String>> {
    let deploy = deploy_from_yaml_str(text, &crate::config::Grammar::empty()).expect("parses");
    resolve(&deploy, &HashMap::new())
}

#[test]
fn a_pricing_table_lowers_every_subject_onto_its_lane() {
    let root = resolved(
        "providers: {}\npricing:\n  auth/corp-ldap: { connections: 1000000 }\n  hook/*: { checks: \"0.01\" }\n  \
         plane/tools/srv_read: { tool_calls: 3 }\n  plane/tools/*: { tool_calls: 1 }\n",
    )
    .expect("a pricing table resolves");
    let card = root.rate_card.expect("pricing present");
    let ldap = busbar_kernel_ledger::cost::measurement_lane("auth", "corp-ldap");
    assert_eq!(
        card[&ldap].units["connections"].nanos_per_unit(),
        1_000_000_000
    );
    let any_hook = busbar_kernel_ledger::cost::measurement_lane("hook", "*");
    assert_eq!(card[&any_hook].units["checks"].nanos_per_unit(), 10);
    let sep = busbar_kernel_ledger::cost::PLANE_LANE_SEP;
    assert_eq!(
        card[&format!("tools{sep}srv_read")].units["tool_calls"].nanos_per_unit(),
        3_000
    );
    assert_eq!(
        card[&format!("tools{sep}*")].units["tool_calls"].nanos_per_unit(),
        1_000
    );
}

#[test]
fn a_bad_subject_is_refused_naming_it() {
    for bad in [
        "imaginary/x",
        "auth",
        "auth/*/x",
        "auth/a/b",
        "*/x",
        "plane/*/lane",
        "plane/tools",
    ] {
        let text = format!("providers: {{}}\npricing:\n  '{bad}': {{ calls: 1 }}\n");
        let refused = match deploy_from_yaml_str(&text, &crate::config::Grammar::empty()) {
            Err(e) => e.to_string(),
            Ok(deploy) => resolve(&deploy, &HashMap::new())
                .err()
                .map(|e| e.join("\n"))
                .unwrap_or_default(),
        };
        assert!(refused.contains(bad), "{bad}: {refused}");
    }
}
