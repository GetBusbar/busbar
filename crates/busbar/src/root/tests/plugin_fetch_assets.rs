// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{pack_asset, per_target};

#[test]
fn a_pin_names_its_release_asset_for_a_target() {
    let a = pack_asset("busbar-store-stub", "v1.6.0", "x86_64-unknown-linux-gnu").expect("a pin");
    assert_eq!(
        a.filename,
        "busbar-store-stub-1.6.0-x86_64-unknown-linux-gnu.tar.gz"
    );
    assert_eq!(
        a.url,
        "https://getbusbar.com/download/busbar-store-stub/v1.6.0/\
         busbar-store-stub-1.6.0-x86_64-unknown-linux-gnu.tar.gz"
    );
    for (repo, tag) in [("", "v1"), ("busbar-store-stub", ""), ("a/b", "v1")] {
        assert!(pack_asset(repo, tag, "t").is_none(), "{repo}@{tag}");
    }
}

/// The asset's file name is joined under a staging directory, so a tag can never make it more
/// than one plain path component.
#[test]
fn a_tag_never_makes_the_asset_name_leave_its_directory() {
    for bad in ["v1/../../escape", "v1/x", "../v1", "v1\\..\\escape"] {
        assert!(pack_asset("busbar-store-stub", bad, "t").is_none(), "{bad}");
    }
    assert!(pack_asset("busbar-store-stub", "v1.6.0", "t").is_some());
}

#[test]
fn only_a_getbusbar_pack_url_falls_back_to_the_per_target_asset() {
    let url = "https://getbusbar.com/download/busbar-store-stub/v1.6.0/busbar-store-stub.tar.gz";
    let other = per_target(url).expect("a GetBusbar pack URL");
    assert!(
        other.starts_with(
            "https://getbusbar.com/download/busbar-store-stub/v1.6.0/busbar-store-stub-1.6.0-"
        ) && other.ends_with(".tar.gz"),
        "{other}"
    );
    for not in [
        "https://example.com/download/busbar-store-stub/v1.6.0/busbar-store-stub.tar.gz",
        "https://getbusbar.com/download/busbar-store-stub/v1.6.0/other.tar.gz",
        "https://github.com/Acme/busbar-store-stub/releases/download/v1.6.0/busbar-store-stub.tar.gz",
    ] {
        assert!(per_target(not).is_none(), "{not}");
    }
}
