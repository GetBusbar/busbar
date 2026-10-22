// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SR5c: the host's side of a held request body (plane host services `plane::SVC_HOLD_BODY` and
//! `plane::SVC_RELEASE_BODY`, which `crate::ffi::raw::SERVICE_HOLD` / `SERVICE_RELEASE` restate). Safe Rust only.
//!
//! Core lends a plane's `request` call the body it already keeps refcounted (the request snapshot). For
//! that one call it sets an [`Offer`] on the calling thread: the owner of the memory the body lies in. A
//! plane that wants the body past the call asks HOLD with the blob it was lent; the host answers OK with a
//! handle only when that blob lies wholly inside the offered owner's bytes, and then keeps one more
//! reference to the owner until RELEASE of that handle (the plane's `HeldBytes` drop). So the
//! plane keeps no copy and the memory cannot go away under it. Outside an offer (every other call, every
//! other thread) HOLD is REFUSED and the plane copies, as before. The hold ledger itself is
//! `crate::ffi::host::lend`, beside the unborrowed read it makes sound; this file holds the offer.

use core::cell::RefCell;
use std::sync::Arc;

use crate::ffi::host::lend::within;
pub use crate::ffi::host::lend::{Lendable, Owner, held_count};

std::thread_local! {
    static OFFER: RefCell<Option<Owner>> = const { RefCell::new(None) };
}

/// The owner this thread lends for the duration of one call; restores the previous offer on drop
/// (and on unwind).
pub struct Offer {
    prev: Option<Owner>,
}

impl Offer {
    /// Offer `owner` until the guard drops.
    pub fn set(owner: Owner) -> Offer {
        Offer {
            prev: OFFER.with(|offer| offer.replace(Some(owner))),
        }
    }
}

impl Drop for Offer {
    fn drop(&mut self) {
        let prev = self.prev.take();
        OFFER.with(|offer| *offer.borrow_mut() = prev);
    }
}

/// Whether `body` lies inside this thread's current offer: core sets `plane::RQ_BODY_HELD` on the
/// request exactly then.
pub fn offered(body: &[u8]) -> bool {
    OFFER.with(|offer| {
        offer
            .borrow()
            .as_deref()
            .is_some_and(|owner| within(owner, body.as_ptr().addr(), body.len()))
    })
}

/// This thread's current offer, which HOLD ([`crate::ffi::host::lend`]) keeps a reference to.
pub(crate) fn offer() -> Option<Owner> {
    OFFER.with(|offer| offer.borrow().as_ref().map(Arc::clone))
}

#[cfg(test)]
mod tests {
    //! SR5c: a plane holds the request body core lent it past the `request` call, with no copy, and
    //! gives it back on drop; nothing else is ever held.

    use super::*;
    use crate::ffi::{Bytes, HeldBytes};

    struct Body(Vec<u8>);
    impl Lendable for Body {
        fn lent(&self) -> &[u8] {
            &self.0
        }
    }

    #[test]
    fn the_hold_services_are_the_plane_contract_s_own() {
        use crate::host::service_id;
        use crate::types::KindCode;
        assert_eq!(crate::plane::SVC_HOLD_BODY, service_id(KindCode::Plane, 1));
        assert_eq!(
            crate::plane::SVC_RELEASE_BODY,
            service_id(KindCode::Plane, 2)
        );
        assert_eq!(crate::ffi::raw::SERVICE_HOLD, crate::plane::SVC_HOLD_BODY);
        assert_eq!(
            crate::ffi::raw::SERVICE_RELEASE,
            crate::plane::SVC_RELEASE_BODY
        );
        assert_ne!(
            crate::plane::SVC_HOLD_BODY,
            crate::store::SERVICE_MIGRATE_ADMIT
        );
    }

    const BODY: &[u8] = br#"{"model":"m","messages":[]}"#;

    #[test]
    fn a_plane_holds_the_lent_body_past_the_call_with_no_copy() {
        let owner = Arc::new(Body(BODY.to_vec()));
        let addr = owner.0.as_ptr().addr();
        let held = {
            let _offer = Offer::set(Arc::clone(&owner) as Owner);
            assert!(offered(&owner.0), "the body lies in the offer");
            HeldBytes::hold(&crate::host_side::HOST, Bytes::new(&owner.0))
        };
        // The offer (the call) is over; the hold outlives it.
        let held = held.expect("the host holds the body it lent (HOLD answered OK)");
        assert_eq!(
            held.get().as_ptr().addr(),
            addr,
            "no copy: the held bytes are the lent memory"
        );
        assert_eq!(held.get(), BODY);
        assert_eq!(
            Arc::strong_count(&owner),
            2,
            "the hold keeps one owner reference past the call"
        );
        drop(held);
        assert_eq!(
            Arc::strong_count(&owner),
            1,
            "the drop RELEASEs the owner reference"
        );
    }

    #[test]
    fn nothing_outside_the_offer_is_held() {
        let owner = Arc::new(Body(BODY.to_vec()));
        // No offer on this thread: REFUSED, the plane copies.
        assert!(HeldBytes::hold(&crate::host_side::HOST, Bytes::new(&owner.0)).is_none());
        let other = BODY.to_vec();
        let _offer = Offer::set(Arc::clone(&owner) as Owner);
        assert!(
            !offered(&other),
            "another buffer of the same content is not the offer"
        );
        assert!(HeldBytes::hold(&crate::host_side::HOST, Bytes::new(&other)).is_none());
        assert!(HeldBytes::hold(&crate::host_side::HOST, Bytes::new(&[])).is_none());
        assert_eq!(
            Arc::strong_count(&owner),
            2,
            "only the offer refers to the owner"
        );
    }
}
