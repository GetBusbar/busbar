// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SR5c: the host's side of a held request body (plane host services `plane::SVC_HOLD_BODY` and
//! `plane::SVC_RELEASE_BODY`, which `busbar_ffi::raw::SERVICE_HOLD` / `SERVICE_RELEASE` restate). Safe Rust only.
//!
//! Core lends a plane's `request` call the body it already keeps refcounted (the request snapshot). For
//! that one call it sets an [`Offer`] on the calling thread: the owner of the memory the body lies in. A
//! plane that wants the body past the call asks HOLD with the blob it was lent; the host answers OK with a
//! handle only when that blob lies wholly inside the offered owner's bytes, and then keeps one more
//! reference to the owner in [`HELD`] until RELEASE of that handle (the plane's `HeldBytes` drop). So the
//! plane keeps no copy and the memory cannot go away under it. Outside an offer (every other call, every
//! other thread) HOLD is REFUSED and the plane copies, as before.

use core::cell::RefCell;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use busbar_ffi::{Call, RawOut, Status};

/// Memory core may lend past a call: immutable bytes behind a refcount (core's request snapshot).
pub trait Lendable: Send + Sync + 'static {
    /// The bytes, the same address and content for as long as any reference to the owner lives.
    fn lent(&self) -> &[u8];
}

/// One reference to lendable memory.
pub type Owner = Arc<dyn Lendable>;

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

/// Whether `span` lies wholly inside `owner`'s bytes (address range, never content).
fn within(owner: &dyn Lendable, addr: usize, len: usize) -> bool {
    let bytes = owner.lent();
    let start = bytes.as_ptr().addr();
    len != 0
        && addr >= start
        && addr
            .checked_add(len)
            .is_some_and(|end| end <= start.saturating_add(bytes.len()))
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

/// One held blob: the owner reference that keeps it alive, and the span it was held for.
struct Held {
    _owner: Owner,
    addr: usize,
    len: usize,
}

const SHARDS: usize = 64;

/// Every live hold, by handle, in shards so the request path's HOLD and RELEASE rarely share a lock.
static HELD: LazyLock<Vec<Mutex<HashMap<u64, Held>>>> =
    LazyLock::new(|| (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect());
static NEXT: AtomicU64 = AtomicU64::new(1);

fn shard(handle: u64) -> &'static Mutex<HashMap<u64, Held>> {
    let at = usize::try_from(handle % SHARDS as u64).unwrap_or(0);
    &HELD[at]
}

/// How many holds are live (tests, and a gauge's reading).
pub fn held_count() -> usize {
    HELD.iter()
        .map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).len())
        .sum()
}

/// HOLD: blob 0 inside the current offer → OK + the handle; otherwise REFUSED; a call without a blob or
/// an answer block without room for the handle is FAULT.
pub(crate) fn hold(call: &Call<'_>, out: &mut RawOut) -> Status {
    let Some(blob) = call.blobs().first() else {
        return Status::FAULT;
    };
    let bytes = blob.get();
    let (addr, len) = (bytes.as_ptr().addr(), bytes.len());
    let owner = OFFER.with(|offer| {
        offer
            .borrow()
            .as_ref()
            .filter(|owner| within(&***owner, addr, len))
            .map(Arc::clone)
    });
    let Some(owner) = owner else {
        return Status::REFUSED;
    };
    let handle = NEXT.fetch_add(1, Relaxed);
    if !busbar_ffi::host::answer(out, &handle.to_le_bytes()) {
        return Status::FAULT;
    }
    shard(handle)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(
            handle,
            Held {
                _owner: owner,
                addr,
                len,
            },
        );
    Status::OK
}

/// RELEASE: head = the handle; blob 0 = the held span. OK when that handle holds exactly that span (the
/// owner reference is dropped); FAULT otherwise, and nothing is released.
pub(crate) fn release(call: &Call<'_>) -> Status {
    let handle = call
        .head()
        .get(..8)
        .and_then(|head| head.try_into().ok())
        .map(u64::from_le_bytes);
    let (Some(handle), Some(blob)) = (handle, call.blobs().first()) else {
        return Status::FAULT;
    };
    let bytes = blob.get();
    let (addr, len) = (bytes.as_ptr().addr(), bytes.len());
    let mut held = shard(handle).lock().unwrap_or_else(PoisonError::into_inner);
    match held.get(&handle) {
        Some(entry) if entry.addr == addr && entry.len == len => {
            let gone = held.remove(&handle);
            drop(held);
            drop(gone);
            Status::OK
        }
        _ => Status::FAULT,
    }
}

#[cfg(test)]
mod tests {
    //! SR5c: a plane holds the request body core lent it past the `request` call, with no copy, and
    //! gives it back on drop; nothing else is ever held.

    use super::*;
    use busbar_ffi::{Bytes, HeldBytes};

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
        assert_eq!(busbar_ffi::raw::SERVICE_HOLD, crate::plane::SVC_HOLD_BODY);
        assert_eq!(
            busbar_ffi::raw::SERVICE_RELEASE,
            crate::plane::SVC_RELEASE_BODY
        );
        assert_ne!(
            crate::plane::SVC_HOLD_BODY,
            crate::host::SERVICE_STORE_MIGRATE_ADMIT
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
