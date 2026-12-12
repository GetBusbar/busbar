// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::open_refusal::{first, line, own};

#[test]
fn the_line_names_its_instance_and_reads_back() {
    let refusal = format!(
        "native candidate failed:\n{}\nmore",
        line(
            "hook",
            "cell",
            "config 5: settings.url must be an http:// URL"
        )
    );
    assert_eq!(
        line("plane", "x", "serving open 3: Unknown(\"y\")"),
        "instance open refused: plane `x`: serving open 3: Unknown(\"y\")"
    );
    assert_eq!(
        own(&refusal, "hook", "cell"),
        Some("config 5: settings.url must be an http:// URL")
    );
    assert_eq!(own(&refusal, "hook", "other"), None);
    assert_eq!(own(&refusal, "auth", "cell"), None);
    assert_eq!(
        first(&refusal),
        Some("hook `cell`: config 5: settings.url must be an http:// URL")
    );
    assert_eq!(first("config errors: x"), None);
}
