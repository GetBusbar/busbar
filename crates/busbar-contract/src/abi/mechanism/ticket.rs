// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TICKET: how a host names the request or stream a call belongs to.

/// A ticket: `(slot, generation)`. UNIQUE PER INSTANCE across all workers, so a plugin may key its
/// per-ticket state by the whole `Ticket`. The encoding of `slot` is HOST-PRIVATE (a host may pack a
/// worker and an index into it); a plugin never decodes it.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ticket {
    /// The slot in the owning worker's ticket slab.
    pub slot: u32,
    /// The slot's generation; `0` is never minted.
    pub generation: u32,
}

impl Ticket {
    /// No ticket: the call may not pend.
    pub const NONE: Ticket = Ticket {
        slot: 0,
        generation: 0,
    };

    /// Whether this is [`Ticket::NONE`].
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.generation == 0
    }
}
