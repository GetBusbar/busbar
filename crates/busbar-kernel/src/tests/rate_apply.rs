// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{rates_applied, RateApply, RawRates};
use busbar_contract::billing::ClassRates;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn the_seam_is_silent_until_a_holder_installs_and_then_delivers_the_view_verbatim() {
    const CHILD: &str = "BUSBAR_RATE_APPLY_FIXTURE_CHILD";
    const WITNESS: &str = "rate apply fixture completed";
    if std::env::var_os(CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the rate apply fixture in its own process");
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(WITNESS),
            "rate apply fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    struct Holder(AtomicUsize);
    impl RateApply for Holder {
        fn rates_applied(&self, rates: &RawRates<'_>) {
            assert_eq!(rates.lanes.len(), 1);
            assert_eq!(rates.lanes[0].0, "lane");
            assert_eq!(
                rates.lanes[0].1.iter().collect::<Vec<_>>(),
                vec![("tokens", Some(123)), ("seconds", None)],
            );
            assert_eq!(
                rates.units,
                &[(String::from("lane"), String::from("seconds"), 456)],
            );
            assert_eq!(rates.flat_minor, 7);
            assert!(rates.present);
            assert_eq!(
                rates.plane_fees.get("plane").map(|fees| fees.per_request),
                Some(9),
            );
            assert_eq!(rates.plane_fees.len(), 1);
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    static HOLDER: Holder = Holder(AtomicUsize::new(0));
    let rates = RawRates {
        lanes: &[(
            "lane".into(),
            ClassRates::from_pairs([("tokens", Some(123)), ("seconds", None)]),
        )],
        units: &[("lane".into(), "seconds".into(), 456)],
        flat_minor: 7,
        present: true,
        plane_fees: &[(
            "plane".into(),
            busbar_kernel_ledger::cost::PlaneFees {
                per_request: 9,
                ..Default::default()
            },
        )]
        .into_iter()
        .collect(),
    };
    assert!(crate::preflight::root_rows().rate_apply.is_none());
    rates_applied(&rates);
    assert_eq!(HOLDER.0.load(Ordering::Relaxed), 0);

    crate::preflight::install_linked_rows(crate::preflight::RootInstall {
        rate_apply: Some(&HOLDER),
        ..Default::default()
    });
    rates_applied(&rates);
    assert_eq!(HOLDER.0.load(Ordering::Relaxed), 1);
    println!("{WITNESS}");
}
