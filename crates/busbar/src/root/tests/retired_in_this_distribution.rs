// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CC-51: the plugins this distribution retired come from its packaging data
//! (`[package.metadata.busbar.retired-plugins]`, generated into `RETIRED_PLUGINS`). Every spelling
//! an operator configured or installed a retired transport under is recognised, and no carrier
//! plugin this distribution still serves or installs is.

use crate::root::retired_carriers::retired;

#[test]
fn every_spelling_of_the_retired_transports_is_retired() {
    for (identity, spellings) in [
        (
            "busbar-transport-tcp",
            [
                "tcp",
                "transport-tcp",
                "busbar-transport-tcp",
                "busbar_transport_tcp",
                "busbar-transport-tcp-plugin",
                "libbusbar_transport_tcp_plugin.so",
                "Busbar-Transport-TCP",
            ],
        ),
        (
            "busbar-transport-stdio",
            [
                "stdio",
                "transport-stdio",
                "busbar-transport-stdio",
                "busbar_transport_stdio",
                "busbar-transport-stdio-plugin",
                "libbusbar_transport_stdio_plugin.dylib",
                "Busbar-Transport-STDIO",
            ],
        ),
    ] {
        for name in spellings {
            assert_eq!(
                retired(name).map(|plugin| plugin.plugin()),
                Some(identity),
                "{name}"
            );
        }
    }
}

#[test]
fn no_served_or_installed_carrier_plugin_is_retired() {
    for name in [
        "busbar-transport-http",
        "busbar-transport-ws",
        "busbar-transport-grpc",
        "busbar-transport-webrtc",
        "http",
        "ws",
        "grpc",
        "webrtc",
    ] {
        assert!(retired(name).is_none(), "{name}");
    }
}
