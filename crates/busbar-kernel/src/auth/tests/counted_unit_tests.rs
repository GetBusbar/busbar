// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE MONEY-DECLARED-UNITS, the admission table: a unit's limits and its money are two
//! steps. Every unit is judged by its grant, its limits and the writability of its record; only a
//! unit whose route charges a money unit is judged by a price and a budget. A route whose plane
//! stated no charges charges every class, so its refusals are the ones it always had.

use std::sync::Arc;

use crate::auth::admission_table::{
    admission_of, decide, plan_charged, plan_of, Admission, Authority, BodyRead, Decision, Facts,
    Gate, JudgedAt, Limits, Policy, Refusal, ScopeJudged, Step, Target, Unit, UpgradeAsked,
    Verified,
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
    let every = principal(None);
    assert_eq!(every.charges, Charges::Every);
    assert!(every.charges_money(), "no item: every class, fails closed");
    let tokens = names(&["input", "output"]);
    let some = principal(Some(&tokens[..]));
    assert_eq!(some.charges, Charges::Only(Arc::from(tokens)));
    assert!(some.charges_money());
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

/// A walk its plane declares as moving no money (scope walk, money none: a read of one member's
/// own description, say) is still a walk: the member its plane names is reached, so it is served
/// as every walk is, on a unit whose admission resolves the walk at FORWARD (the key's grant of
/// that member judged, a member picked, its credential and breaker as for any walk). The unit is
/// a counted one: no price, no budget, no fee, and it settles at exactly nothing. Served as
/// `Unbilled` it would have no unit to admit its walk on, and every FORWARD would be refused.
#[test]
fn a_walk_that_moves_no_money_is_served_on_a_counted_unit_so_it_reaches_its_member() {
    let zero_cost = RouteRecord::stated(
        RouteClass::Data,
        Who::PRINCIPAL,
        Scope::walk("item"),
        Money::None,
    );
    assert_eq!(admission_of(&zero_cost), Admission::Walk);
    let plan = plan_of(&zero_cost).expect("reachable");
    assert_eq!(
        plan.serves,
        Authority::Walk,
        "a zero-cost walk is admitted at FORWARD like any walk"
    );
    assert_eq!(
        (plan.scope, plan.limits, plan.money),
        (JudgedAt::BeforeServe, JudgedAt::InWalk, JudgedAt::Nowhere),
        "its grant and limits are judged as a walk's are; no money step runs"
    );
    assert!(!zero_cost.charges_money(), "a counted unit: no money unit");
    // The same walk with money is the billed walk it always was.
    let paid = plan_charged(Admission::Walk, Money::Unit, true).expect("reachable");
    assert_eq!(
        (paid.serves, paid.limits, paid.money),
        (Authority::Walk, JudgedAt::InWalk, JudgedAt::InWalk)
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
