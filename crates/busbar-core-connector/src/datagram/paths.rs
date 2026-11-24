// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One datagram session's path table: every far address the session may exchange datagrams with, and what core
//! itself knows about each. A path is made by PATH_TARGET (after the egress judge said yes) or by a datagram heard
//! from a new address on the session's own port; it is verified only by a PATH_PROVEN core accepts; one verified
//! path at a time is bound (the one secured datagrams go to). No packet is read here: core records only what it
//! saw arrive and from where.

use std::net::SocketAddr;
use std::time::Instant;

use super::{PathId, PathRefusal, MAX_PATHS};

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
    /// The first datagram core itself sent to `addr` on this path; `None` = core never sent to it. A proof is taken
    /// only for a path core heard from after this instant (return routability: the far address answered what core
    /// sent it).
    pub first_sent: Option<Instant>,
    /// Core accepted the session's PATH_PROVEN for this path.
    pub verified: bool,
    /// Made by PATH_TARGET after the egress judge admitted it (false = made by hearing from it).
    pub targeted: bool,
}

/// The table. Ids grow from 1 and are never reused within a session.
#[derive(Debug, Default)]
pub struct Paths {
    paths: Vec<Path>,
    next: PathId,
    bound: Option<PathId>,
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
            first_sent: None,
            verified: false,
            targeted,
        });
        Ok(id)
    }

    /// A datagram arrived from `addr`: record it on its path and answer the path id; `None` = no path for that
    /// address (the caller decides whether to make one).
    pub fn heard(&mut self, addr: SocketAddr, now: Instant) -> Option<PathId> {
        let p = self.paths.iter_mut().find(|p| p.addr == addr)?;
        p.last_heard = Some(now);
        Some(p.id)
    }

    /// Core sent a datagram to `id` at `now`: the first such instant is kept (later sends change nothing).
    pub fn sent(&mut self, id: PathId, now: Instant) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.id == id) {
            if p.first_sent.is_none() {
                p.first_sent = Some(now);
            }
        }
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
