// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// A dialled socket is 1.5.5's egress socket: Nagle off, and probed after 60 s idle.
#[test]
fn a_dialled_socket_has_1_5_5_s_options() {
    let l = TcpListener::bind("127.0.0.1:0").expect("a port");
    let s = connect(l.local_addr().expect("its address")).expect("a socket");
    let r = socket2::SockRef::from(&s);
    assert!(r.tcp_nodelay().expect("nodelay"));
    assert!(r.keepalive().expect("keepalive"));
    #[cfg(unix)]
    assert_eq!(r.tcp_keepalive_time().expect("its time"), KEEPALIVE_IDLE);
}

/// The published keepalive idle time is 60 s: a dialled socket asks the kernel to probe after exactly sixty
/// seconds idle (not 59, not 61), the setting the kernel reads back.
#[test]
fn keepalive_idle_is_exactly_sixty_seconds_on_a_dialled_socket() {
    assert_eq!(KEEPALIVE_IDLE, std::time::Duration::from_secs(60));
    let l = TcpListener::bind("127.0.0.1:0").expect("a port");
    let s = connect(l.local_addr().expect("its address")).expect("a socket");
    let r = socket2::SockRef::from(&s);
    assert!(r.keepalive().expect("keepalive"));
    #[cfg(unix)]
    assert_eq!(
        r.tcp_keepalive_time().expect("its time"),
        std::time::Duration::from_secs(60)
    );
}
