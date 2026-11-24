// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PATH_PROVEN acceptance. A session's own reachability proof is the session's word; core cannot read it, so it
//! takes it only where what core itself saw is consistent with return routability: core SENT a datagram to the
//! path's address, and afterwards RECEIVED one from that address on the session's own port, since the path was
//! made. Hearing alone is never enough (a spoofed source is heard too): a path core never sent to, a path heard
//! only before (or at the instant of) core's first send to it, a path whose last datagram predates the path, or
//! a record dated after `now` is refused.

use std::time::Instant;

use super::{Path, PathRefusal};

/// Judge a PATH_PROVEN for `path` at `now`: Ok only when core first sent to `path.addr` at or after
/// `path.made_at`, then heard from it strictly after that first send, and not after `now`; anything else is
/// [`PathRefusal::Rejected`].
pub fn accept_proven(path: &Path, now: Instant) -> Result<(), PathRefusal> {
    match (path.first_sent, path.last_heard) {
        (Some(sent), Some(heard)) if sent >= path.made_at && heard > sent && heard <= now => Ok(()),
        _ => Err(PathRefusal::Rejected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datagram::Paths;
    use std::net::SocketAddr;
    use std::time::Duration;

    fn addr() -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 7], 40_000))
    }

    fn path(made_at: Instant, first_sent: Option<Instant>, last_heard: Option<Instant>) -> Path {
        Path {
            id: 1,
            addr: addr(),
            made_at,
            last_heard,
            first_sent,
            verified: false,
            targeted: true,
            received: 0,
            sent_unverified: 0,
            grant: 0,
        }
    }

    #[test]
    fn a_targeted_path_never_heard_is_rejected() {
        let made = Instant::now();
        let now = made + Duration::from_secs(1);
        assert_eq!(
            accept_proven(&path(made, Some(made), None), now),
            Err(PathRefusal::Rejected)
        );
    }

    #[test]
    fn a_path_heard_only_before_it_was_made_is_rejected() {
        let base = Instant::now();
        let heard = base + Duration::from_secs(1);
        let made = base + Duration::from_secs(5);
        let now = base + Duration::from_secs(10);
        assert_eq!(
            accept_proven(&path(made, Some(made), Some(heard)), now),
            Err(PathRefusal::Rejected)
        );
    }

    #[test]
    fn a_path_heard_after_now_is_rejected() {
        let made = Instant::now();
        let now = made + Duration::from_secs(1);
        let heard = made + Duration::from_secs(5);
        assert_eq!(
            accept_proven(&path(made, Some(made), Some(heard)), now),
            Err(PathRefusal::Rejected)
        );
    }

    #[test]
    fn red_a_path_heard_but_never_sent_to_is_rejected() {
        let made = Instant::now();
        let heard = made + Duration::from_secs(1);
        let now = made + Duration::from_secs(2);
        assert_eq!(
            accept_proven(&path(made, None, Some(heard)), now),
            Err(PathRefusal::Rejected),
            "a spoofed source is heard too: hearing alone is no return routability"
        );
        assert_eq!(
            accept_proven(&path(made, None, Some(made)), made),
            Err(PathRefusal::Rejected),
            "a heard-only path (heard at the instant it was made) cannot be proven"
        );
    }

    #[test]
    fn red_a_path_heard_only_before_core_first_sent_to_it_is_rejected() {
        let made = Instant::now();
        let heard = made + Duration::from_secs(1);
        let sent = made + Duration::from_secs(2);
        let now = made + Duration::from_secs(3);
        assert_eq!(
            accept_proven(&path(made, Some(sent), Some(heard)), now),
            Err(PathRefusal::Rejected)
        );
        assert_eq!(
            accept_proven(&path(made, Some(sent), Some(sent)), now),
            Err(PathRefusal::Rejected),
            "heard at the instant core first sent is not heard after it"
        );
    }

    #[test]
    fn a_path_heard_after_core_first_sent_to_it_is_accepted() {
        let made = Instant::now();
        let sent = made + Duration::from_secs(1);
        let heard = made + Duration::from_secs(2);
        let now = made + Duration::from_secs(3);
        assert_eq!(
            accept_proven(&path(made, Some(sent), Some(heard)), now),
            Ok(())
        );
        assert_eq!(
            accept_proven(&path(made, Some(made), Some(heard)), heard),
            Ok(()),
            "heard at `now` counts"
        );
    }

    #[test]
    fn a_proof_for_an_address_only_targeted_is_rejected_until_core_hears_from_it() {
        let made = Instant::now();
        let mut paths = Paths::new();
        let id = paths.make(addr(), true, made).expect("room for a path");
        paths.sent(id, made);
        let later = made + Duration::from_secs(1);
        let p = paths.get(id).expect("the targeted path");
        assert_eq!(
            accept_proven(p, later),
            Err(PathRefusal::Rejected),
            "PATH_TARGET and a first send alone never prove an address"
        );

        let heard = made + Duration::from_secs(2);
        assert_eq!(paths.heard(addr(), heard), Some(id));
        let now = made + Duration::from_secs(3);
        let p = paths.get(id).expect("the heard path");
        assert_eq!(accept_proven(p, now), Ok(()));
    }

    #[test]
    fn red_a_heard_path_is_proven_only_by_a_datagram_after_core_first_sent() {
        let base = Instant::now();
        let mut paths = Paths::new();
        let id = paths.make(addr(), false, base).expect("room for a path");
        let at = |s: u64| base + Duration::from_secs(s);
        assert_eq!(paths.heard(addr(), at(1)), Some(id));
        assert_eq!(
            accept_proven(paths.get(id).expect("the heard path"), at(2)),
            Err(PathRefusal::Rejected),
            "never sent to"
        );
        paths.sent(id, at(3));
        paths.sent(id, at(5));
        assert_eq!(
            paths.get(id).and_then(|p| p.first_sent),
            Some(at(3)),
            "the first send is kept"
        );
        assert_eq!(
            accept_proven(paths.get(id).expect("the sent path"), at(4)),
            Err(PathRefusal::Rejected),
            "heard only before core sent"
        );
        assert_eq!(paths.heard(addr(), at(4)), Some(id));
        assert_eq!(
            accept_proven(paths.get(id).expect("the answered path"), at(6)),
            Ok(())
        );
    }
}
