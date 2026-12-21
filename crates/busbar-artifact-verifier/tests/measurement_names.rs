// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SDK rc.2 (owner, pre-freeze): a signed metadata measurement class and a LEDGER thing are one name space with
//! ONE validator, the sdk's `ledger::valid_thing` (`[a-z0-9_.:]{1,64}`, `.` the qualifier separator), used by
//! both sides. A name the ledger cannot state is refused in signed metadata too.

use busbar_artifact_verifier::metadata::measurement::valid_name;
use busbar_plugin_sdk::records::ledger::valid_thing;

#[test]
fn a_measurement_class_is_a_ledger_thing() {
    let long = "a".repeat(65);
    for name in [
        "tokens.in",
        "output.priority",
        "cache_write.30m",
        "connections",
        "count",
        "a:b",
        "Tokens",
        "tokens-out",
        "tokens/in",
        "",
        long.as_str(),
        "t\u{e9}",
    ] {
        assert_eq!(
            valid_name(name.as_bytes()),
            valid_thing(name),
            "{name:?}: one validator for both sides"
        );
    }
    assert!(!valid_name(b"\xff"), "not text");
}
