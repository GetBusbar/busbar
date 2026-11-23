// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::host_of;

#[test]
fn the_consent_host_is_the_host_the_browser_dials() {
    for (uri, host) in [
        ("https://evil.example\\@trusted.example/cb", "evil.example"),
        ("https://client.example@evil.example/cb", "evil.example"),
        ("https://%65vil.example/cb", "evil.example"),
        ("https://trusted.example/cb", "trusted.example"),
        ("http://127.0.0.1:9999/cb", "127.0.0.1:9999"),
        ("https://[::1]:8443/cb", "[::1]:8443"),
        ("not a uri", ""),
        ("alpha://%2Fvar%2Frun%2Fexample%2Fsock", ""),
        ("ftp://a%25b.example/cb", ""),
    ] {
        assert_eq!(host_of(uri), host, "{uri}");
    }
}
