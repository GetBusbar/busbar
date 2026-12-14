// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the admin side reads from the config document that [`busbar_config::Settled`] does not carry yet: the
//! operator's metadata denylist additions. They move into busbar-config's typed reading when it grows the `security`
//! section.

use busbar_plugin_sdk::yaml::{self, prelude::*};

/// Canonical built-in cloud-metadata denylist (enforced across host egress, plane JUDGE, and `/config`).
pub const METADATA: [&str; 17] = [
    "169.254.0.0/16",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::254",
    "metadata",
    "metadata.goog",
    "metadata.google.internal",
    "metadata.internal",
    "metadata.azure.com",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "metadata.platformequinix.com",
    "instance-data",
    "instance-data.ec2.internal",
    "fd00:ec2::23",
    "fe80::/10",
];

pub fn blocked_hosts(text: &str) -> Option<Vec<String>> {
    Some(
        yaml::from_str::<Value>(text)
            .ok()?
            .get("security")
            .and_then(|s| s.get("blocked_metadata_hosts"))
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
    )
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
