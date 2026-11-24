// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[cfg(feature = "timing")]
#[test]
fn smoke_records_and_the_scoped_dump_has_the_columns() {
    const CHILD: &str = "BUSBAR_TIMING_SMOKE_CHILD";
    const SPLIT: &str = "timing smoke after reset";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "smoke_records_and_the_scoped_dump_has_the_columns",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .expect("run the scoped timing dump");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "timing child failed: {stderr}");
        let (before, after) = stderr.split_once(SPLIT).expect("both dumps were attempted");
        let table = |text: &str| {
            text.lines()
                .filter_map(|line| line.strip_prefix("BUSBAR_TIMING scope=thread  "))
                .map(|line| {
                    line.split_whitespace()
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let columns = ["name", "count", "total", "mean", "p50", "p99", "min", "max"];
        let before = table(before);
        assert_eq!(
            before.first().expect("first table header").as_slice(),
            columns,
        );
        let mut counts = before[1..]
            .iter()
            .map(|row| {
                assert_eq!(row.len(), columns.len(), "timing row: {row:?}");
                (row[0].as_str(), row[1].as_str())
            })
            .collect::<Vec<_>>();
        counts.sort_unstable();
        assert_eq!(
            counts,
            vec![
                ("cold_expensive", "1"),
                ("hot_cheap", "1001"),
                ("scoped_call", "1")
            ],
        );
        let after = table(after);
        assert_eq!(
            after.len(),
            2,
            "one header and one post-reset row: {after:?}"
        );
        assert_eq!(after[0].as_slice(), columns);
        assert_eq!(after[1].len(), columns.len());
        assert_eq!(after[1][..2], ["after_reset", "1"]);
        return;
    }

    busbar_kernel::timing::set_enabled(true);
    assert!(
        busbar_kernel::timing::enabled(),
        "the embedding hook did not turn the runtime gate on"
    );
    busbar_kernel::timing::reset();

    for _ in 0..1000 {
        let _t = busbar_kernel::timing::timeit!("hot_cheap");
        std::hint::black_box(2u64 + 2);
    }
    busbar_kernel::timing::record("cold_expensive", 25_000);

    busbar_kernel::timing::record("hot_cheap", 480);
    let out = busbar_kernel::timing::scope("scoped_call", || 40 + 2);
    assert_eq!(out, 42);

    busbar_kernel::timing::dump_scoped();

    busbar_kernel::timing::reset();
    {
        let _t = busbar_kernel::timing::timeit!("after_reset");
        std::hint::black_box(());
    }
    eprintln!("{SPLIT}");
    busbar_kernel::timing::dump_scoped();
}
