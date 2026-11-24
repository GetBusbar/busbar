// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PATH_PROVEN acceptance. A session's own reachability proof is the session's word; core takes it only for an
//! address core itself received a datagram from, on the session's own port, since the path was made. A path
//! that only a PATH_TARGET named (never heard), a path whose last datagram predates the path (stale), or a
//! record dated after `now` is refused: neither a session nor a spoofer can make core treat a far address that
//! never sent to this port as proven.

use std::time::Instant;

use super::{Path, PathRefusal};

/// Judge a PATH_PROVEN for `path` at `now`: Ok only when core heard from `path.addr` at or after
/// `path.made_at` and not after `now`; anything else is [`PathRefusal::Rejected`].
pub fn accept_proven(path: &Path, now: Instant) -> Result<(), PathRefusal> {
    match path.last_heard {
        Some(heard) if heard >= path.made_at && heard <= now => Ok(()),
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

    fn path(made_at: Instant, last_heard: Option<Instant>) -> Path {
        Path {
            id: 1,
            addr: addr(),
            made_at,
            last_heard,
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
            accept_proven(&path(made, None), now),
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
            accept_proven(&path(made, Some(heard)), now),
            Err(PathRefusal::Rejected)
        );
    }

    #[test]
    fn a_path_heard_after_now_is_rejected() {
        let made = Instant::now();
        let now = made + Duration::from_secs(1);
        let heard = made + Duration::from_secs(5);
        assert_eq!(
            accept_proven(&path(made, Some(heard)), now),
            Err(PathRefusal::Rejected)
        );
    }

    #[test]
    fn a_path_heard_since_it_was_made_is_accepted() {
        let made = Instant::now();
        let heard = made + Duration::from_secs(1);
        let now = made + Duration::from_secs(2);
        assert_eq!(accept_proven(&path(made, Some(heard)), now), Ok(()));
        assert_eq!(
            accept_proven(&path(made, Some(made)), made),
            Ok(()),
            "heard at the instant the path was made counts"
        );
    }

    #[test]
    fn a_proof_for_an_address_only_targeted_is_rejected_until_core_hears_from_it() {
        let made = Instant::now();
        let mut paths = Paths::new();
        let id = paths.make(addr(), true, made).expect("room for a path");
        let later = made + Duration::from_secs(1);
        let p = paths.get(id).expect("the targeted path");
        assert_eq!(
            accept_proven(p, later),
            Err(PathRefusal::Rejected),
            "PATH_TARGET alone never proves an address"
        );

        let heard = made + Duration::from_secs(2);
        assert_eq!(paths.heard(addr(), heard), Some(id));
        let now = made + Duration::from_secs(3);
        let p = paths.get(id).expect("the heard path");
        assert_eq!(accept_proven(p, now), Ok(()));
    }
}
