// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{judge, FactsRefused, VerdictFacts};

const NOW: u64 = 1_800_000_000;

fn facts(audience: Option<&str>, live_until_s: Option<u64>) -> VerdictFacts<'_> {
    VerdictFacts {
        audience,
        bound: false,
        live_until_s,
    }
}

#[test]
fn a_bound_route_admits_only_the_exact_stated_audience() {
    let route = Some("https://gw.example/m");
    assert_eq!(
        judge(&facts(Some("https://gw.example/m"), None), route, NOW),
        Ok(())
    );
    for other in [
        Some("https://gw.example/m/"),
        Some("https://gw.example/M"),
        Some("https://gw.example"),
        Some(""),
        None,
    ] {
        assert_eq!(
            judge(&facts(other, None), route, NOW),
            Err(FactsRefused::Audience),
            "{other:?}"
        );
    }
}

#[test]
fn a_route_bound_to_no_audience_judges_none() {
    assert_eq!(judge(&facts(None, None), None, NOW), Ok(()));
    assert_eq!(judge(&facts(Some("anything"), None), None, NOW), Ok(()));
}

#[test]
fn a_verdict_stands_until_its_stated_instant_and_not_at_it() {
    assert_eq!(judge(&facts(None, Some(NOW + 1)), None, NOW), Ok(()));
    assert_eq!(
        judge(&facts(None, Some(NOW)), None, NOW),
        Err(FactsRefused::Lapsed)
    );
    assert_eq!(
        judge(&facts(None, Some(NOW - 1)), None, NOW),
        Err(FactsRefused::Lapsed)
    );
}

/// Sender constraint is the instance's judgement: the stated fact admits nothing by itself and
/// refuses nothing by itself.
#[test]
fn the_sender_constraint_fact_never_decides_admission_in_core() {
    for bound in [false, true] {
        let stated = VerdictFacts {
            audience: Some("a"),
            bound,
            live_until_s: None,
        };
        assert_eq!(judge(&stated, Some("a"), NOW), Ok(()));
        assert_eq!(judge(&stated, Some("b"), NOW), Err(FactsRefused::Audience));
    }
}
