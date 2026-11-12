// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Config-document reads for operator metadata-denylist additions not yet on [`busbar_config::Settled`].

use std::sync::LazyLock;

use busbar_plugin_sdk::net::METADATA_HOSTS;
use busbar_plugin_sdk::yaml::{self, prelude::*};

const METADATA_ADDRESSES: &[&str] = &[
    "169.254.0.0/16",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::254",
];
/// Canonical built-in cloud-metadata denylist (enforced across host egress, plane JUDGE, and `/config`).
pub static METADATA: LazyLock<Vec<&str>> = LazyLock::new(|| {
    [
        METADATA_ADDRESSES,
        METADATA_HOSTS,
        &[
            "fd00:ec2::23",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fd00:42::42",
            "fe80::/10",
        ],
    ]
    .concat()
});

pub fn blocked_hosts(text: &str) -> Option<Vec<String>> {
    let doc = yaml::from_str::<Value>(text).ok()?;
    let security = doc.get("security");
    let hosts = security.and_then(|s| s.get("blocked_metadata_hosts"));
    let items = hosts.and_then(Value::as_sequence).into_iter().flatten();
    Some(items.filter_map(Value::as_str).map(str::to_owned).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_operator_additions_follow_config_order() {
        let text = "security:\n  blocked_metadata_hosts: [\"a.example\", \"b.example\"]\n";
        assert_eq!(
            blocked_hosts(text),
            Some(vec!["a.example".to_owned(), "b.example".to_owned()])
        );
        assert_eq!(blocked_hosts("listen: x\n"), Some(Vec::new()));
        assert_eq!(blocked_hosts("a: [\n"), None);
    }
}
