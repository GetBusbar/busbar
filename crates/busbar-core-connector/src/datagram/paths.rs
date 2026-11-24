// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One datagram session's path table: every far address the session may exchange datagrams with, and what core
//! itself knows about each. A path is made by PATH_TARGET (after the egress judge said yes) or by a datagram heard
//! from a new address on the session's own port; it is verified only by a PATH_PROVEN core accepts; one verified
//! path at a time is bound (the one secured datagrams go to). No packet is read here: core records only what it
//! saw arrive and from where.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{PathId, PathRefusal, HEARD_MAX_PATHS, MAX_PATHS, NEW_SOURCES_PER_SECOND};

/// What core knows about one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// The path's id (never 0).
    pub id: PathId,
    /// The far address.
    pub addr: SocketAddr,
    /// When the path was made.
    pub made_at: Instant,
    /// The last datagram core received from `addr` on the session's port since the path was made; `None` = never.
    pub last_heard: Option<Instant>,
    /// Core accepted the session's PATH_PROVEN for this path.
    pub verified: bool,
    /// Made by PATH_TARGET after the egress judge admitted it (false = made by hearing from it).
    pub targeted: bool,
}

/// Why a datagram from an address with no path made no heard path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeardRefusal {
    /// The session already admitted [`NEW_SOURCES_PER_SECOND`] new sources this second: dropped and counted.
    Throttled,
    /// The table holds [`MAX_PATHS`] paths and none of them is a heard-only path that may give way.
    Full,
}

/// The table. Ids grow from 1 and are never reused within a session.
#[derive(Debug, Default)]
pub struct Paths {
    paths: Vec<Path>,
    next: PathId,
    bound: Option<PathId>,
    /// The admission window of new sources: when it opened and how many it admitted.
    window: Option<(Instant, u32)>,
}

impl Paths {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The path for `addr`, if one exists.
    #[must_use]
    pub fn by_addr(&self, addr: SocketAddr) -> Option<&Path> {
        self.paths.iter().find(|p| p.addr == addr)
    }

    /// The path `id`, if it exists.
    #[must_use]
    pub fn get(&self, id: PathId) -> Option<&Path> {
        self.paths.iter().find(|p| p.id == id)
    }

    /// Make a path for `addr` (PATH_TARGET, once the egress judge admitted it: `targeted` = true; or a datagram
    /// heard from a new address: `targeted` = false, with `last_heard` = now). An address that already has a path
    /// answers that path's id and makes nothing. A full table refuses.
    pub fn make(
        &mut self,
        addr: SocketAddr,
        targeted: bool,
        now: Instant,
    ) -> Result<PathId, PathRefusal> {
        if let Some(p) = self.paths.iter_mut().find(|p| p.addr == addr) {
            p.targeted |= targeted;
            if !targeted {
                p.last_heard = Some(now);
            }
            return Ok(p.id);
        }
        if self.paths.len() >= MAX_PATHS {
            return Err(PathRefusal::Full);
        }
        self.next = self.next.checked_add(1).ok_or(PathRefusal::Full)?;
        let id = self.next;
        self.paths.push(Path {
            id,
            addr,
            made_at: now,
            last_heard: (!targeted).then_some(now),
            verified: false,
            targeted,
        });
        Ok(id)
    }

    /// A datagram from `addr`, which has no path, makes a heard path (`targeted` = false, `last_heard` = now).
    /// Answers the new id and the path that gave way for it, if one did (its id is gone: the caller tells
    /// EV_PATH PATH_GONE and forgets what it kept for it).
    pub fn make_heard(
        &mut self,
        addr: SocketAddr,
        now: Instant,
    ) -> Result<(PathId, Option<Path>), HeardRefusal> {
        if self.by_addr(addr).is_some() {
            return self
                .make(addr, false, now)
                .map(|id| (id, None))
                .map_err(|_| HeardRefusal::Full);
        }
        if !self.admit(now) {
            return Err(HeardRefusal::Throttled);
        }
        // No id left: refuse before anything gives way.
        if self.next.checked_add(1).is_none() {
            return Err(HeardRefusal::Full);
        }
        let bound = self.bound;
        let heard_only = |p: &Path| !p.targeted && !p.verified && bound != Some(p.id);
        let held = self.paths.iter().filter(|p| heard_only(p)).count();
        let gone = if held >= HEARD_MAX_PATHS || self.paths.len() >= MAX_PATHS {
            let at = self
                .paths
                .iter()
                .enumerate()
                .filter(|(_, p)| heard_only(p))
                .min_by_key(|(_, p)| (p.last_heard, p.id))
                .map(|(at, _)| at)
                .ok_or(HeardRefusal::Full)?;
            Some(self.paths.remove(at))
        } else {
            None
        };
        let id = self
            .make(addr, false, now)
            .map_err(|_| HeardRefusal::Full)?;
        Ok((id, gone))
    }

    /// One more new source this second? A new window opens once the last one is a second old.
    fn admit(&mut self, now: Instant) -> bool {
        let (opened, admitted) = match self.window {
            Some((opened, admitted))
                if now.saturating_duration_since(opened) < Duration::from_secs(1) =>
            {
                (opened, admitted)
            }
            _ => (now, 0),
        };
        if admitted >= NEW_SOURCES_PER_SECOND {
            return false;
        }
        self.window = Some((opened, admitted + 1));
        true
    }

    /// A datagram arrived from `addr`: record it on its path and answer the path id; `None` = no path for that
    /// address (the caller decides whether to make one).
    pub fn heard(&mut self, addr: SocketAddr, now: Instant) -> Option<PathId> {
        let p = self.paths.iter_mut().find(|p| p.addr == addr)?;
        p.last_heard = Some(now);
        Some(p.id)
    }

    /// Mark `id` verified (the caller has already judged the PATH_PROVEN with `proof::accept_proven`).
    pub fn verify(&mut self, id: PathId) -> Result<(), PathRefusal> {
        let p = self
            .paths
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or(PathRefusal::Rejected)?;
        p.verified = true;
        Ok(())
    }

    /// PATH_BIND (`from` = None) or PATH_REBIND (`from` = the bound path): only a verified path is bound.
    pub fn bind(&mut self, id: PathId, from: Option<PathId>) -> Result<(), PathRefusal> {
        if from.is_some() && from != self.bound {
            return Err(PathRefusal::Rejected);
        }
        if !self.get(id).is_some_and(|p| p.verified) {
            return Err(PathRefusal::Rejected);
        }
        self.bound = Some(id);
        Ok(())
    }

    /// The bound path, if any.
    #[must_use]
    pub fn bound(&self) -> Option<&Path> {
        self.bound.and_then(|id| self.get(id))
    }

    /// Forget `id` (PATH_GONE). Forgetting the bound path unbinds it.
    pub fn remove(&mut self, id: PathId) {
        self.paths.retain(|p| p.id != id);
        if self.bound == Some(id) {
            self.bound = None;
        }
    }

    /// How many paths the session holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// No path yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn addr(n: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 1], 20_000 + n))
    }

    #[test]
    fn a_heard_path_past_its_slots_evicts_the_one_heard_from_longest_ago() {
        let t0 = Instant::now();
        let mut paths = Paths::new();
        for n in 0..HEARD_MAX_PATHS {
            let n = u16::try_from(n).unwrap();
            let at = t0 + Duration::from_millis(u64::from(n));
            let (id, gone) = paths.make_heard(addr(n), at).unwrap();
            assert_eq!(id, u32::from(n) + 1);
            assert!(gone.is_none());
        }
        // Path 1 is heard again: path 2 is now the one heard from longest ago.
        assert_eq!(
            paths.heard(addr(0), t0 + Duration::from_millis(100)),
            Some(1)
        );
        let (id, gone) = paths
            .make_heard(addr(99), t0 + Duration::from_millis(200))
            .unwrap();
        assert_eq!(id, 17);
        assert_eq!(gone.map(|p| (p.id, p.addr)), Some((2, addr(1))));
        assert!(paths.get(2).is_none() && paths.by_addr(addr(1)).is_none());
        assert_eq!(paths.len(), HEARD_MAX_PATHS);
    }

    #[test]
    fn targeted_verified_and_bound_paths_never_give_way() {
        let t0 = Instant::now();
        let mut paths = Paths::new();
        // A targeted path that was also heard, and a heard path verified and bound.
        let target = paths.make(addr(1000), true, t0).unwrap();
        assert_eq!(paths.heard(addr(1000), t0), Some(target));
        let (bound, _) = paths.make_heard(addr(1001), t0).unwrap();
        paths.verify(bound).unwrap();
        paths.bind(bound, None).unwrap();
        // Fill the rest of the table with targets, one second later so the admission rate is not in play.
        let t1 = t0 + Duration::from_secs(1);
        for n in 0..MAX_PATHS - 2 {
            paths
                .make(addr(u16::try_from(n).unwrap()), true, t1)
                .unwrap();
        }
        assert_eq!(paths.len(), MAX_PATHS);
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(
            paths.make_heard(addr(2000), t2),
            Err(HeardRefusal::Full),
            "no heard-only path to give way"
        );
        assert!(paths.get(target).is_some() && paths.bound().is_some_and(|p| p.id == bound));
    }

    #[test]
    fn a_target_finds_room_whatever_heard_paths_hold() {
        let t0 = Instant::now();
        let mut paths = Paths::new();
        for n in 0..40_u16 {
            let at = t0 + Duration::from_secs(u64::from(n));
            paths.make_heard(addr(n), at).unwrap();
        }
        assert_eq!(paths.len(), HEARD_MAX_PATHS);
        for n in 0..MAX_PATHS - HEARD_MAX_PATHS {
            let n = 100 + u16::try_from(n).unwrap();
            assert!(paths.make(addr(n), true, t0).is_ok(), "room for target {n}");
        }
    }

    #[test]
    fn new_sources_past_the_rate_are_throttled_until_the_next_second() {
        let t0 = Instant::now();
        let mut paths = Paths::new();
        for n in 0..NEW_SOURCES_PER_SECOND {
            let n = u16::try_from(n).unwrap();
            assert!(paths.make_heard(addr(n), t0).is_ok());
        }
        let next = u16::try_from(NEW_SOURCES_PER_SECOND).unwrap();
        let almost = t0 + Duration::from_millis(999);
        assert_eq!(
            paths.make_heard(addr(next), almost),
            Err(HeardRefusal::Throttled)
        );
        assert!(paths.by_addr(addr(next)).is_none());
        assert!(paths
            .make_heard(addr(next), t0 + Duration::from_secs(1))
            .is_ok());
    }
}
