// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The caller's own upstream key (BYOK): reading it from its one carrier, and the words of its absence.

use crate::byok::{absent, presented};
use crate::snapshot::Caller;
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer as _};
fn head(pairs: &[(&str, &str)]) -> Reply {
    let mut head = Reply::new();
    for (name, value) in pairs {
        head.put_pair(tag::PAIR, name, value.as_bytes())
            .expect("fits");
    }
    head
}

#[test]
fn the_callers_key_is_read_from_its_one_carrier_only() {
    let bearer = Caller {
        field: "authorization".into(),
        bearer: true,
    };
    let sent = head(&[
        ("Authorization", "Bearer  sk-own"),
        ("x-api-key", "sk-other"),
    ]);
    assert_eq!(
        presented(&bearer, Records::new(sent.as_bytes())),
        Some("sk-own")
    );
    let basic = head(&[("authorization", "Basic sk-own")]);
    assert_eq!(presented(&bearer, Records::new(basic.as_bytes())), None);
    let empty = head(&[("authorization", "Bearer ")]);
    assert_eq!(presented(&bearer, Records::new(empty.as_bytes())), None);
    assert_eq!(presented(&bearer, Records::new(head(&[]).as_bytes())), None);
    let header = Caller {
        field: "x-api-key".into(),
        bearer: false,
    };
    assert_eq!(
        presented(&header, Records::new(sent.as_bytes())),
        Some("sk-other")
    );
    let said = absent(&bearer);
    assert_eq!(
        said,
        "authentication required: present your own upstream key on `authorization` (BUSBAR-4074)"
    );
}
