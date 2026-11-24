// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One datagram session's path table: every far address the session may exchange datagrams with, and what core
//! itself knows about each. A path is made by PATH_TARGET (after the egress judge said yes) or by a datagram heard
//! from a new address on the session's own port; it is verified only by a PATH_PROVEN core accepts; one verified
//! path at a time is bound (the one secured datagrams go to). No packet is read here: core records only what it
//! saw arrive and from where.

use std::net::SocketAddr;
use std::time::Instant;

use super::{PathId, PathRefusal, MAX_PATHS, MAX_TARGETED_PATHS, REFLECTION_FACTOR, TARGET_GRANT};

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
    /// The bytes core received from `addr` on the session's port since the path was made.
    pub received: u64,
    /// The bytes core sent to the path while it was not verified.
    pub sent_unverified: u64,
    /// What core may send the unverified path before it answered: [`TARGET_GRANT`] when it was made by an
    /// admitted PATH_TARGET, 0 when it was made by hearing from it (a later PATH_TARGET naming it adds nothing).
    pub grant: u64,
}

impl Path {
    /// The one rule of an unverified path: may `len` more bytes go to it? Core never sends it more than its
    /// [`grant`](Self::grant) plus [`REFLECTION_FACTOR`] times what it received from it, in total.
    #[must_use]
    pub fn may_send_unverified(&self, len: u64) -> bool {
        let cap = self
            .grant
            .saturating_add(self.received.saturating_mul(REFLECTION_FACTOR));
        self.sent_unverified.saturating_add(len) <= cap
    }
}

/// The table. Ids grow from 1 and are never reused within a session.
#[derive(Debug, Default)]
pub struct Paths {
    paths: Vec<Path>,
    next: PathId,
    bound: Option<PathId>,
    /// Paths made by PATH_TARGET in the session's life (forgetting one gives nothing back).
    targeted_made: u32,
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
    /// answers that path's id and makes nothing. A full table refuses, and so does a new targeted path past the
    /// [`MAX_TARGETED_PATHS`] the session made in its life ([`Self::remove`] gives none back).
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
        if targeted && self.targeted_made >= MAX_TARGETED_PATHS {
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
            received: 0,
            sent_unverified: 0,
            grant: if targeted { TARGET_GRANT } else { 0 },
        });
        if targeted {
            self.targeted_made = self.targeted_made.saturating_add(1);
        }
        Ok(id)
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

    /// `len` bytes arrived from path `id` (counted toward what core may send it while it is unverified).
    pub fn count_received(&mut self, id: PathId, len: u64) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.id == id) {
            p.received = p.received.saturating_add(len);
        }
    }

    /// `len` bytes went to the unverified path `id`.
    pub fn count_sent_unverified(&mut self, id: PathId, len: u64) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.id == id) {
            p.sent_unverified = p.sent_unverified.saturating_add(len);
        }
    }

    /// How many paths PATH_TARGET made in the session's life (never lowered by [`Self::remove`]).
    #[must_use]
    pub fn targeted_made(&self) -> u32 {
        self.targeted_made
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
    use std::net::SocketAddr;
    use std::time::Instant;

    use super::Paths;
    use crate::datagram::{
        PathRefusal, MAX_PATHS, MAX_TARGETED_PATHS, TARGET_GRANT, UNPROVEN_MAX_DATAGRAM,
    };

    fn at(n: u32) -> SocketAddr {
        let port = u16::try_from(10_000 + n).unwrap();
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[test]
    fn the_grant_is_sixteen_full_datagrams() {
        assert_eq!(TARGET_GRANT, 16 * UNPROVEN_MAX_DATAGRAM as u64);
    }

    #[test]
    fn the_257th_targeted_path_is_refused_and_path_gone_refunds_nothing() {
        let now = Instant::now();
        let mut paths = Paths::new();
        // Each targeted path is forgotten (PATH_GONE) as soon as it is made: the live table never fills.
        for n in 0..MAX_TARGETED_PATHS {
            let id = paths.make(at(n), true, now).unwrap();
            paths.remove(id);
        }
        assert!(paths.is_empty());
        // The session made its 256 in its life: the next one is refused, however many slots are free.
        assert_eq!(
            paths.make(at(MAX_TARGETED_PATHS), true, now),
            Err(PathRefusal::Full)
        );
        assert!(paths.is_empty(), "the refusal made nothing");
        // A heard (inbound) path is not a targeted one: it is still made.
        assert!(paths.make(at(1_000), false, now).is_ok());
    }

    #[test]
    fn a_targeted_path_counts_once_and_the_live_cap_still_holds() {
        let now = Instant::now();
        let mut paths = Paths::new();
        let id = paths.make(at(0), true, now).unwrap();
        // Naming an address that already has a path makes nothing and counts nothing.
        for _ in 0..1_000 {
            assert_eq!(paths.make(at(0), true, now), Ok(id));
        }
        for n in 1..u32::try_from(MAX_PATHS).unwrap() {
            assert!(paths.make(at(n), true, now).is_ok());
        }
        assert_eq!(paths.make(at(999), true, now), Err(PathRefusal::Full));
    }
}
