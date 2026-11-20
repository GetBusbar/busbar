// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE MONEY-DECLARED-UNITS, the admission table: a unit's limits and its money are two
//! steps. Every unit is judged by its grant, its limits and the writability of its record; only a
//! unit whose route charges a money unit is judged by a price and a budget. A route whose plane
//! stated no charges charges every class, so its refusals are the ones it always had.

use std::sync::Arc;

use crate::auth::admission_table::{
    decide, decide_forward, plan_charged, plan_of, Admission, BodyRead, Decision, Facts,
    ForwardFacts, Gate, JudgedAt, Limits, Policy, Refusal, ScopeJudged, Step, Target, Unit,
    UpgradeAsked, Verified,
};
use crate::auth::reference_plane;
use crate::auth::route_record::{
    Charges, Money, PlaneMethods, RecordRefused, RouteClass, RouteRecord, Scope, Who,
};

/// The reference plane's principal-only route (limits and money before the serve), and the same
/// route with `charges` stated by its plane.
fn principal(charges: Option<&[Box<str>]>) -> RouteRecord {
    reference_plane::route_of(Admission::PrincipalOnly)
        .expect("the reference plane has a principal-only route")
        .record
        .with_charges(charges)
}

/// The reference plane's walk route (limits and money at FORWARD) with `charges` stated.
fn walk(charges: Option<&[Box<str>]>) -> RouteRecord {
    reference_plane::route_of(Admission::Walk)
        .expect("the reference plane has a walk route")
        .record
        .with_charges(charges)
}

fn names(names: &[&str]) -> Vec<Box<str>> {
    names.iter().map(|name| Box::from(*name)).collect()
}

/// A request that passed every step before step 7, with `unit` as step 7's answer.
fn at_unit(unit: Unit) -> Facts {
    Facts {
        gate: Gate::Open,
        presented: true,
        ticket_presented: false,
        verified: Some(Verified::Identity { shared: false }),
        policy: Some(Policy::Valid),
        body: Some(BodyRead::Taken),
        scope: Some(ScopeJudged::Permitted),
        limits: Some(Limits::Within),
        unit: Some(unit),
        upgrade: Some(UpgradeAsked::Carried),
    }
}

fn refused(refusal: Refusal) -> Decision {
    Decision::Refuse {
        refusal,
        verified: true,
    }
}

#[test]
fn a_route_that_charges_nothing_is_a_counted_unit_and_one_that_states_nothing_charges_every_class()
{
    let counted = principal(Some(&[][..]));
    assert_eq!(counted.charges, Charges::Only(Arc::from([])));
    assert!(!counted.charges_money(), "no money unit: a counted unit");
    assert!(!counted.charges_class("input"));
    let every = principal(None);
    assert_eq!(every.charges, Charges::Every);
    assert!(every.charges_money(), "no item: every class, fails closed");
    assert!(every.charges_class("input"));
    let tokens = names(&["input", "output"]);
    let some = principal(Some(&tokens[..]));
    assert!(some.charges_money());
    assert!(some.charges_class("output") && !some.charges_class("per_request"));
}

#[test]
fn a_counted_unit_keeps_its_limits_and_drops_only_its_money() {
    let plan = plan_of(&principal(Some(&[][..]))).expect("reachable");
    assert_eq!(plan.limits, JudgedAt::BeforeServe);
    assert_eq!(plan.money, JudgedAt::Nowhere);
    let billed = plan_of(&principal(None)).expect("reachable");
    assert_eq!(billed.limits, JudgedAt::BeforeServe);
    assert_eq!(billed.money, JudgedAt::BeforeServe);
    // Where money does not move, neither runs, whatever was stated.
    let free = plan_charged(Admission::PrincipalOnly, Money::None, true).expect("reachable");
    assert_eq!(
        (free.limits, free.money),
        (JudgedAt::Nowhere, JudgedAt::Nowhere)
    );
    // A walk judges both at FORWARD; its counted unit judges only the limits there.
    let walk = plan_charged(Admission::Walk, Money::Unit, false).expect("reachable");
    assert_eq!(
        (walk.limits, walk.money),
        (JudgedAt::InWalk, JudgedAt::Nowhere)
    );
}

/// Before the serve: a counted unit with no price and a spent budget is served; its limits and an
/// unwritable record still refuse it. The same route with no item is refused as it always was.
#[test]
fn before_the_serve_a_counted_unit_is_never_refused_for_money() {
    let counted = principal(Some(&[][..]));
    let route = Target::Route(&counted);
    let served = decide(route, &at_unit(Unit::Admitted));
    assert!(matches!(served, Decision::Serve(_)), "{served:?}");
    for unit in [
        Unit::Unpriced,
        Unit::BudgetSpent {
            retry_after_s: Some(9),
        },
    ] {
        assert_eq!(decide(route, &at_unit(unit)), served, "{unit:?}");
    }
    assert_eq!(
        decide(route, &at_unit(Unit::Unwritable)),
        refused(Refusal::MoneyUnavailable)
    );
    let windowed = Facts {
        limits: Some(Limits::Window { retry_after_s: 3 }),
        ..at_unit(Unit::Admitted)
    };
    assert_eq!(
        decide(route, &windowed),
        refused(Refusal::Window { retry_after_s: 3 })
    );
    let unopened = Facts {
        unit: None,
        ..at_unit(Unit::Admitted)
    };
    assert_eq!(decide(route, &unopened), Decision::Run(Step::Unit));

    let every = principal(None);
    let route = Target::Route(&every);
    assert_eq!(
        decide(route, &at_unit(Unit::Unpriced)),
        refused(Refusal::Unpriced)
    );
    assert_eq!(
        decide(
            route,
            &at_unit(Unit::BudgetSpent {
                retry_after_s: None
            })
        ),
        refused(Refusal::BudgetSpent {
            retry_after_s: None
        })
    );
}

/// At FORWARD: a counted unit is forwarded unpriced and on a spent budget; its scope, its window
/// and an unwritable record still refuse it. A default unit keeps every refusal.
#[test]
fn at_forward_a_counted_unit_is_never_refused_for_money() {
    let counted = walk(Some(&[][..]));
    assert!(!counted.charges_money());
    let ok = ForwardFacts {
        scope: ScopeJudged::Permitted,
        priced: true,
        limits: Limits::Within,
        unit: Unit::Admitted,
    };
    let spent = ForwardFacts {
        priced: false,
        unit: Unit::BudgetSpent {
            retry_after_s: Some(5),
        },
        ..ok
    };
    let charged = counted.charges_money();
    assert_eq!(decide_forward(counted.money, charged, &spent), Ok(()));
    assert_eq!(
        decide_forward(
            counted.money,
            charged,
            &ForwardFacts {
                unit: Unit::Unpriced,
                ..spent
            }
        ),
        Ok(())
    );
    assert_eq!(
        decide_forward(
            counted.money,
            charged,
            &ForwardFacts {
                limits: Limits::Window { retry_after_s: 2 },
                ..spent
            }
        ),
        Err(Refusal::Window { retry_after_s: 2 })
    );
    assert_eq!(
        decide_forward(
            counted.money,
            charged,
            &ForwardFacts {
                unit: Unit::Unwritable,
                ..ok
            }
        ),
        Err(Refusal::MoneyUnavailable)
    );
    assert_eq!(
        decide_forward(
            counted.money,
            charged,
            &ForwardFacts {
                scope: ScopeJudged::Denied,
                ..spent
            }
        ),
        Err(Refusal::ScopeDenied)
    );

    let every = walk(None);
    assert_eq!(
        decide_forward(every.money, every.charges_money(), &spent),
        Err(Refusal::Unpriced)
    );
    assert_eq!(
        decide_forward(
            every.money,
            every.charges_money(),
            &ForwardFacts {
                priced: true,
                ..spent
            }
        ),
        Err(Refusal::BudgetSpent {
            retry_after_s: Some(5)
        })
    );
}

/// Money units on a route that moves no money refuse its plane at load.
#[test]
fn charges_on_a_route_that_moves_no_money_refuse_the_record() {
    let free = RouteRecord::stated(RouteClass::Data, Who::PRINCIPAL, Scope::none(), Money::None);
    assert_eq!(free.validate(0, PlaneMethods::default()), Ok(()));
    for charges in [&[][..], &names(&["input"])[..]] {
        let stated = free.clone().with_charges(Some(charges));
        assert_eq!(
            stated.validate(0, PlaneMethods::default()),
            Err(RecordRefused::ChargesWithoutMoney)
        );
    }
}
