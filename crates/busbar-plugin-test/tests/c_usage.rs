// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-USAGE mapping arm: an undeclared USAGE class is dropped and named for the audit.
//! The actual event is asserted by kernel port_money_tests::
//! a_dropped_class_is_audited_degraded_under_the_principal_once_per_checkpoint.
//!
//! W1-K8A: on the kernel's one generic mapping (`plane_driver::usage`, IF §12.4). The mapping names the
//! dropped class; the plane adapter writes the audit row with it.

use busbar_contract::caps::{QuantitySource, UsageLine};
use busbar_contract::{ids::MeterClassId, Count};
use busbar_kernel::plane_driver::usage::UsageInvalid;
use busbar_kernel::plane_driver::usage::{
    bill, Bill, DeclaredClass, DeclaredClasses, Ending, SessionUsage,
};
use busbar_plugin_abi::plane::{UsageRec, SRC_REPORTED, UNIT_COUNT};
use busbar_ports::plane::UsageClass;

const TOKENS: MeterClassId = MeterClassId::new("tokens");

#[test]
fn an_undeclared_usage_class_is_dropped_and_named_for_the_audit() {
    let declared = DeclaredClasses::new(vec![DeclaredClass {
        class: TOKENS,
        unit: UNIT_COUNT,
        expected_units: f64::NAN,
    }]);
    // The session keeps the classes its plane described (NEEDS 142); the mapping is the second check:
    // a described class the ledger registration does not name is dropped and named for the audit.
    let described: std::sync::Arc<[UsageClass]> = ["tokens", "images"]
        .into_iter()
        .map(|class| UsageClass {
            class: class.into(),
            unit: UNIT_COUNT,
            expected_units: None,
        })
        .collect();
    let mut session = SessionUsage::declared(described);
    assert_eq!(
        session.answer(
            "videos",
            UsageRec {
                amount: 3,
                scale: 0,
                source: SRC_REPORTED,
            },
        ),
        Err(UsageInvalid::Class),
        "a class the plane never described is refused by the session and never kept"
    );
    for class in ["tokens", "images"] {
        session
            .answer(
                class,
                UsageRec {
                    amount: 3,
                    scale: 0,
                    source: SRC_REPORTED,
                },
            )
            .unwrap();
    }
    let Bill::Usage(kept) = bill(Ending::End, &session) else {
        panic!("an end with USAGE bills it");
    };
    let mapped = declared.map(kept);
    assert_eq!(
        mapped.dropped,
        vec![Box::<str>::from("images")],
        "named for the audit"
    );
    assert_eq!(
        mapped.lines,
        vec![UsageLine {
            class: TOKENS,
            quantity: Count::from_micros(3_000_000),
            source: QuantitySource::Count,
            estimated: false,
        }]
    );
}
