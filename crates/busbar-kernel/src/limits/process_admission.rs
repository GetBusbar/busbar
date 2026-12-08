// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One boot-owned account for inbound payload and covered output backing. Data cannot consume
//! the operator reserve. Request-derived storage retains the original count; pre-request
//! connection storage reserves actual bytes without manufacturing a request admission.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

/// Shared inbound payload and covered output backing; not allocator overhead or process RSS.
pub const BODY_BYTES: u32 = 256 * 1024 * 1024;
/// The part of BODY_BYTES unavailable to data listeners.
pub const OPERATOR_BODY_BYTES: u32 = 32 * 1024 * 1024;
/// Most count places the Operator reserve adds above the Data limit (clipped only where the total
/// would pass `Semaphore::MAX_PERMITS`).
pub const OPERATOR_RESERVE_MAX: usize = 32;
/// Most Data credit one core draws from the process budget at once (BYTE-CREDIT).
const CREDIT_BATCH: u32 = 64 * 1024;

/// Resource class assigned by trusted boot listener construction, never request contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionClass {
    Data,
    /// Only the dedicated operator listener. This grants no operation authorization.
    Operator,
}

/// Capacity was unavailable; the caller must use its existing overload/termination path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityDenied;

impl std::fmt::Display for CapacityDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("inbound capacity is unavailable")
    }
}
impl std::error::Error for CapacityDenied {}

#[derive(Debug)]
struct Counts {
    total: Arc<Semaphore>,
    #[cfg(any(test, feature = "test-support"))]
    total_limit: usize,
    data: Arc<Semaphore>,
}

/// Construct once at boot; pass the same Arc to every ingress service and retain it on reload.
#[derive(Debug)]
pub struct ProcessAdmission {
    counts: Option<Counts>,
    byte_limit: u32,
    data_byte_limit: u32,
    /// Low word: all bytes. High word: Data bytes. Both change in one transaction. Data credit
    /// idle on a core is counted here as charged, so this word alone bounds the process.
    bytes: AtomicU64,
    /// Per-core Data credit. A budget too small to batch has batch 0: every charge but an empty
    /// one then falls through to the shared word on the same path.
    credit: CoreCredit,
    /// Test tally: read-modify-writes on `bytes`, the line every core shares.
    #[cfg(test)]
    shared_rmw: std::sync::atomic::AtomicUsize,
}

impl ProcessAdmission {
    /// `max_requests` is the Data requests in flight (`limits.max_inbound_concurrent`, as in 1.5.5,
    /// where it capped the data router alone); configuration validated it against
    /// Semaphore::MAX_PERMITS (1.5.5's ceiling). The Operator reserve sits above it, never inside
    /// it: the total is `max_requests + operator_reserve(max_requests)`, clipped to
    /// Semaphore::MAX_PERMITS at the extreme. Zero leaves count unlimited.
    #[must_use]
    pub fn new(max_requests: usize) -> Arc<Self> {
        Self::build(max_requests, BODY_BYTES, OPERATOR_BODY_BYTES)
    }

    /// Create once for a trusted listener/origin and clone for its pre-request connections.
    /// Class comes from boot assembly, never request contents. This reserves no bytes or count;
    /// consumers must acquire credit before every included backing allocation.
    #[must_use]
    pub fn connection_storage(self: &Arc<Self>, class: AdmissionClass) -> StorageSource {
        StorageSource::new(Arc::new(ConnectionAccount {
            budget: Arc::clone(self),
            class,
        }))
    }

    fn build(max_requests: usize, byte_limit: u32, operator_bytes: u32) -> Arc<Self> {
        assert!(byte_limit > 0 && operator_bytes <= byte_limit);
        let counts = (max_requests != 0).then(|| {
            // The reserve is added above the Data limit, never carved out of it; only a Data
            // limit within 32 of Semaphore::MAX_PERMITS clips it.
            let total_limit = max_requests
                .saturating_add(operator_reserve(max_requests))
                .min(Semaphore::MAX_PERMITS);
            Counts {
                total: Arc::new(Semaphore::new(total_limit)),
                #[cfg(any(test, feature = "test-support"))]
                total_limit,
                data: Arc::new(Semaphore::new(max_requests)),
            }
        });
        let data_byte_limit = byte_limit - operator_bytes;
        Arc::new(Self {
            counts,
            byte_limit,
            data_byte_limit,
            bytes: AtomicU64::new(0),
            credit: CoreCredit::new(data_byte_limit),
            #[cfg(test)]
            shared_rmw: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Small isolated fixture budgets; production uses the fixed policy in `new`.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_limits(max_requests: usize, byte_limit: u32, operator_bytes: u32) -> Arc<Self> {
        Self::build(max_requests, byte_limit, operator_bytes)
    }

    /// Retained total and Data payload for deterministic custody tests.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn used(&self) -> (usize, usize) {
        let (total, data) = unpack(self.bytes.load(Ordering::Relaxed));
        let idle = self.credit.idle();
        (
            total.saturating_sub(idle) as usize,
            data.saturating_sub(idle) as usize,
        )
    }

    /// Places (count permits, of either class) held now: one per request in flight.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn places_in_use(&self) -> usize {
        self.counts.as_ref().map_or(0, |counts| {
            counts.total_limit - counts.total.available_permits()
        })
    }

    /// Immediate admission for network listeners. Never wait behind another request.
    pub fn try_enter(
        self: &Arc<Self>,
        class: AdmissionClass,
    ) -> Result<RequestLease, CapacityDenied> {
        let mut permits = Permits::default();
        if let Some(counts) = &self.counts {
            if class == AdmissionClass::Data {
                permits.data = Some(
                    Arc::clone(&counts.data)
                        .try_acquire_owned()
                        .map_err(|_| denied("inbound"))?,
                );
            }
            // `permits` owns Data already. Every error/return destroys total before Data.
            permits.total = Some(
                Arc::clone(&counts.total)
                    .try_acquire_owned()
                    .map_err(|_| denied("inbound"))?,
            );
        }
        Ok(self.lease(class, permits))
    }

    /// Cancellable admission for the single stdio read loop. Network callers use try_enter.
    pub async fn enter(
        self: &Arc<Self>,
        class: AdmissionClass,
    ) -> Result<RequestLease, CapacityDenied> {
        let Some(counts) = &self.counts else {
            return Ok(self.lease(class, Permits::default()));
        };
        let data = if class == AdmissionClass::Data {
            Some(
                Arc::clone(&counts.data)
                    .acquire_owned()
                    .await
                    .map_err(|_| denied("inbound"))?,
            )
        } else {
            None
        };
        let permits = AcquirePair::new(Arc::clone(&counts.total), data)
            .await
            .map_err(|_| denied("inbound"))?;
        Ok(self.lease(class, permits))
    }

    /// A lease for answering one request the gateway had no place for (refusal row 1): it holds
    /// no place in the process count, so a full gateway can still say so. Its bytes are charged
    /// like any lease's, so the byte bound of the process still holds; a process out of bytes
    /// refuses this too and the connection ends as it did before.
    pub fn shed_lease(
        self: &Arc<Self>,
        class: AdmissionClass,
    ) -> Result<RequestLease, CapacityDenied> {
        Ok(self.lease(class, Permits::default()))
    }

    fn lease(self: &Arc<Self>, class: AdmissionClass, permits: Permits) -> RequestLease {
        RequestLease(Arc::new(LeaseInner {
            permits: std::sync::Mutex::new(permits),
            budget: Arc::clone(self),
            class,
        }))
    }

    /// Charge `bytes`. A Data charge up to one batch takes its core's credit; refilling that
    /// credit, a larger charge and every Operator charge use the shared word, exactly as before.
    fn reserve(&self, class: AdmissionClass, bytes: usize) -> Result<u32, CapacityDenied> {
        let bytes = u32::try_from(bytes).map_err(|_| CapacityDenied)?;
        let credit = &self.credit;
        if class == AdmissionClass::Data && bytes <= credit.batch {
            let core = credit.core();
            if core.take(bytes) {
                return Ok(bytes);
            }
            // Refill: draw one batch, keep this charge, leave the rest on this core.
            if self.draw(AdmissionClass::Data, credit.batch).is_ok() {
                core.0.fetch_add(credit.batch - bytes, Ordering::Relaxed);
                return Ok(bytes);
            }
        }
        self.reserve_shared(class, bytes)?;
        Ok(bytes)
    }

    /// The exact charge on the shared word. Before refusing, every core's idle credit returns to
    /// it, so a refusal means the process holds no room (up to credit re-drawn meanwhile).
    fn reserve_shared(&self, class: AdmissionClass, bytes: u32) -> Result<(), CapacityDenied> {
        if self.draw(class, bytes).is_ok() {
            return Ok(());
        }
        let idle = self.credit.reclaim();
        if idle == 0 {
            return Err(CapacityDenied);
        }
        self.give_back(AdmissionClass::Data, idle);
        self.draw(class, bytes)
    }

    /// One transaction on the shared word: charge both words, or neither.
    fn draw(&self, class: AdmissionClass, bytes: u32) -> Result<(), CapacityDenied> {
        #[cfg(test)]
        self.shared_rmw.fetch_add(1, Ordering::Relaxed);
        self.bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                let (total, data) = unpack(held);
                if bytes > self.byte_limit - total
                    || (class == AdmissionClass::Data && bytes > self.data_byte_limit - data)
                {
                    return None;
                }
                Some(pack(
                    total + bytes,
                    data + if class == AdmissionClass::Data {
                        bytes
                    } else {
                        0
                    },
                ))
            })
            .map(|_| ())
            .map_err(|_| CapacityDenied)
    }

    /// Release `bytes`. Data credit is fungible: a small release returns to this core's credit,
    /// which hands everything above one batch back once it holds more than two.
    fn release(&self, class: AdmissionClass, bytes: u32) {
        let credit = &self.credit;
        if class == AdmissionClass::Data && bytes <= credit.batch {
            if let Some(excess) = credit.core().deposit(bytes, credit.batch) {
                self.give_back(AdmissionClass::Data, excess);
            }
            return;
        }
        self.give_back(class, bytes);
    }

    fn give_back(&self, class: AdmissionClass, bytes: u32) {
        #[cfg(test)]
        self.shared_rmw.fetch_add(1, Ordering::Relaxed);
        // Each credit owns exactly this quantity in both words; the low-word subtraction
        // cannot borrow from the high word. One atomic release preserves the class invariant.
        self.bytes.fetch_sub(
            pack(
                bytes,
                if class == AdmissionClass::Data {
                    bytes
                } else {
                    0
                },
            ),
            Ordering::Relaxed,
        );
    }
}

/// BYTE-CREDIT: Data byte credit drawn from the shared word in batches and charged per core, so
/// a request's charges touch only its own core's line. Every idle byte here is already counted
/// as charged (both words) in `ProcessAdmission::bytes`: the process never admits more than its
/// limits. Idle credit is at most two batches per core (plus releases in progress); a refusal
/// first reclaims all of it, so a refusal under-admits by at most what other cores re-drew in
/// that instant: stripes x 2 x batch, never above an eighth of the Data budget by construction
/// (production with 16 data workers: 17 x 128 KiB = 2.1 MiB of the 224 MiB Data budget).
#[derive(Debug)]
struct CoreCredit {
    batch: u32,
    cores: Box<[CoreLine]>,
}

/// One core's idle Data credit, on its own cache line.
#[derive(Debug, Default)]
#[repr(align(128))]
struct CoreLine(AtomicU32);

impl CoreCredit {
    /// Batch so that idle credit can never hold more than an eighth of the Data budget; a budget
    /// too small for a batch of one byte gets batch 0, so no core ever holds idle credit.
    fn new(data_byte_limit: u32) -> Self {
        let stripes = crate::topology::worker_stripes().max(1);
        let per_core = u32::try_from(stripes)
            .unwrap_or(u32::MAX)
            .saturating_mul(16);
        let batch = (data_byte_limit / per_core).min(CREDIT_BATCH);
        Self {
            batch,
            cores: (0..stripes).map(|_| CoreLine::default()).collect(),
        }
    }

    fn core(&self) -> &CoreLine {
        &self.cores[crate::topology::worker_stripe(self.cores.len())]
    }

    /// Return every core's idle credit for the shared word; the slow path before a refusal.
    fn reclaim(&self) -> u32 {
        self.cores
            .iter()
            .filter(|core| core.0.load(Ordering::Relaxed) != 0)
            .map(|core| core.0.swap(0, Ordering::Relaxed))
            .sum()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn idle(&self) -> u32 {
        self.cores
            .iter()
            .map(|core| core.0.load(Ordering::Relaxed))
            .sum()
    }
}

impl CoreLine {
    fn take(&self, bytes: u32) -> bool {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |idle| {
                idle.checked_sub(bytes)
            })
            .is_ok()
    }

    /// Add released credit; past two batches, keep one and return the excess.
    fn deposit(&self, bytes: u32, batch: u32) -> Option<u32> {
        // Idle credit summed over every core never exceeds the Data limit, a u32.
        let held = self.0.fetch_add(bytes, Ordering::Relaxed) + bytes;
        if held <= batch.saturating_mul(2) {
            return None;
        }
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |idle| {
                (idle > batch).then_some(batch)
            })
            .ok()
            .map(|idle| idle - batch)
    }
}

/// Count places held for Operator above a nonzero Data limit: one per sixteen Data places, at
/// least one, at most OPERATOR_RESERVE_MAX.
fn operator_reserve(max_requests: usize) -> usize {
    (max_requests / 16).clamp(1, OPERATOR_RESERVE_MAX)
}
fn pack(total: u32, data: u32) -> u64 {
    u64::from(total) | (u64::from(data) << 32)
}
fn unpack(bytes: u64) -> (u32, u32) {
    (bytes as u32, (bytes >> 32) as u32)
}
fn denied(gate: &'static str) -> CapacityDenied {
    metrics::counter!(crate::snapshot::ADMISSION_DENIED_TOTAL, "gate" => gate).increment(1);
    CapacityDenied
}

#[derive(Default)]
struct Permits {
    // The explicit Drop also enforces this declaration order: total BEFORE covering Data.
    total: Option<OwnedSemaphorePermit>,
    data: Option<OwnedSemaphorePermit>,
    #[cfg(test)]
    after_total: Option<Box<dyn FnOnce() + Send + Sync>>,
}
impl Drop for Permits {
    fn drop(&mut self) {
        drop(self.total.take());
        #[cfg(test)]
        if let Some(observe) = self.after_total.take() {
            observe();
        }
        drop(self.data.take());
    }
}
impl std::fmt::Debug for Permits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Permits")
            .field("total", &self.total.is_some())
            .field("data", &self.data.is_some())
            .finish()
    }
}

type TotalAcquisition =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

struct AcquirePair {
    // Rust drops fields in declaration order. This MUST cancel any assigned-but-unobserved
    // total permit before Permits releases its covering Data permit. The one stdio waiter
    // boxes only this total-acquisition future; the network path never allocates a waiter.
    pending_total: TotalAcquisition,
    permits: Permits,
    #[cfg(test)]
    hold_after_acquire: bool,
}
impl AcquirePair {
    fn new(total: Arc<Semaphore>, data: Option<OwnedSemaphorePermit>) -> Self {
        let mut permits = Permits::default();
        permits.data = data;
        Self {
            pending_total: Box::pin(total.acquire_owned()),
            permits,
            #[cfg(test)]
            hold_after_acquire: false,
        }
    }
}
impl Future for AcquirePair {
    type Output = Result<Permits, AcquireError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.permits.total.is_none() {
            match self.pending_total.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(total)) => self.permits.total = Some(total),
            }
        }
        #[cfg(test)]
        if self.hold_after_acquire {
            return Poll::Pending;
        }
        Poll::Ready(Ok(std::mem::take(&mut self.permits)))
    }
}

#[derive(Debug)]
struct LeaseInner {
    /// The request's places while its flight lasts; empty once [`RequestLease::end_flight`] gave
    /// them back (its bytes stay charged to their credits).
    permits: std::sync::Mutex<Permits>,
    budget: Arc<ProcessAdmission>,
    class: AdmissionClass,
}

struct ConnectionAccount {
    budget: Arc<ProcessAdmission>,
    class: AdmissionClass,
}

impl StorageAccount for ConnectionAccount {
    fn try_reserve(&self, bytes: usize) -> Result<(), StorageDenied> {
        self.budget
            .reserve(self.class, bytes)
            .map(|_| ())
            .map_err(|_| StorageDenied)
    }

    fn release(&self, bytes: usize) {
        self.budget.release(
            self.class,
            u32::try_from(bytes).expect("conserved process credit"),
        );
    }
}

impl StorageAccount for LeaseInner {
    fn try_reserve(&self, bytes: usize) -> Result<(), StorageDenied> {
        self.budget
            .reserve(self.class, bytes)
            .map(|_| ())
            .map_err(|_| StorageDenied)
    }

    fn release(&self, bytes: usize) {
        self.budget.release(
            self.class,
            u32::try_from(bytes).expect("conserved process credit"),
        );
    }
}

/// Clones share one admission; retain a share in every detached task and retained input owner.
#[derive(Clone, Debug)]
pub struct RequestLease(Arc<LeaseInner>);

impl RequestLease {
    /// Share the exact admitted count owner with output/storage credits, without allocating.
    /// Repeated calls preserve origin identity; a different request cannot merge its credits.
    #[must_use]
    pub fn storage(&self) -> StorageSource {
        StorageSource::new(self.0.clone())
    }

    /// Whether two owners retain the same original process admission.
    /// Equal class or budget does not make independently admitted requests interchangeable.
    #[must_use]
    pub fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    #[must_use]
    pub fn class(&self) -> AdmissionClass {
        self.0.class
    }

    /// THE FLIGHT ENDED (PERF-1 B): give this request's places back, its total count then its
    /// covering Data count, the order a dropped lease gives them back in, while every byte
    /// credit it charged stays valid and charged. Called where the request's answer was
    /// delivered or its carrier retired; whatever custody of it is still retained (its audit
    /// line, its money, its notary receipt) then waits on bytes, never on a place. Idempotent:
    /// a lease whose flight ended, or a shed lease that held no place, gives back nothing.
    pub fn end_flight(&self) {
        let permits = std::mem::take(
            &mut *self
                .0
                .permits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        drop(permits);
    }

    /// Reserve before retaining decoded input or making an independent copy.
    pub fn try_reserve(&self, bytes: usize) -> Result<ByteCredit, CapacityDenied> {
        self.try_reserve_unreported(bytes)
            .map_err(|_| denied("inbound_body_bytes"))
    }

    /// Pure capacity operation for capture beneath registry/serializer guards: no recorder,
    /// logging, allocation or callbacks, including on refusal. The outer admin boundary reports
    /// a capacity refusal once, only after all capture guards have been released.
    pub(crate) fn try_reserve_unreported(
        &self,
        bytes: usize,
    ) -> Result<ByteCredit, CapacityDenied> {
        let bytes = self.0.budget.reserve(self.0.class, bytes)?;
        Ok(ByteCredit {
            bytes,
            request: self.clone(),
        })
    }

    /// Adopt a framer's transient decoded allocation before it is queued or retained.
    pub fn adopt_input(&self, bytes: Vec<u8>) -> Result<OwnedInput, CapacityDenied> {
        let credit = self.try_reserve(bytes.len())?;
        Ok(OwnedInput { bytes, credit })
    }

    /// Charge before making a new independent retained allocation.
    pub fn copy_input(&self, bytes: &[u8]) -> Result<OwnedInput, CapacityDenied> {
        let credit = self.try_reserve(bytes.len())?;
        Ok(OwnedInput {
            bytes: bytes.to_vec(),
            credit,
        })
    }
}

/// Move-only byte reservation. Its request share prevents count retirement before the input.
#[derive(Debug)]
pub struct ByteCredit {
    bytes: u32,
    request: RequestLease,
}
impl ByteCredit {
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes as usize
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }
    #[must_use]
    pub fn request(&self) -> &RequestLease {
        &self.request
    }

    /// Move already charged decoded storage into its owner, for staged and queued handoffs.
    /// A length mismatch discards both the supplied storage and credit; it cannot undercharge.
    pub fn into_input(self, bytes: Vec<u8>) -> Result<OwnedInput, CapacityDenied> {
        let input = OwnedInput {
            bytes,
            credit: self,
        };
        if input.bytes.len() != input.credit.len() {
            return Err(CapacityDenied);
        }
        Ok(input)
    }

    /// Transfer part of this reservation without changing process usage.
    pub fn split(&mut self, bytes: usize) -> Result<Self, CapacityDenied> {
        let bytes = u32::try_from(bytes).map_err(|_| CapacityDenied)?;
        if bytes > self.bytes {
            return Err(CapacityDenied);
        }
        self.bytes -= bytes;
        Ok(Self {
            bytes,
            request: self.request.clone(),
        })
    }

    /// Gather only one request's input. Cross-request merging would retire another count early;
    /// rejection returns that reservation intact to its owner.
    pub fn try_merge(&mut self, mut other: Self) -> Result<(), Self> {
        if !Arc::ptr_eq(&self.request.0, &other.request.0) {
            return Err(other);
        }
        let Some(combined) = self.bytes.checked_add(other.bytes) else {
            return Err(other);
        };
        self.bytes = combined;
        other.bytes = 0;
        Ok(())
    }
}
impl Drop for ByteCredit {
    fn drop(&mut self) {
        self.request
            .0
            .budget
            .release(self.request.0.class, self.bytes);
    }
}

/// Unique ingress storage; bytes drop before their credit. Expose backed Bytes only after gather.
pub struct OwnedInput {
    bytes: Vec<u8>,
    credit: ByteCredit,
}
impl OwnedInput {
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    #[must_use]
    pub fn request(&self) -> &RequestLease {
        self.credit.request()
    }

    /// Incremental read growth reserves before appending. Failure leaves the input unchanged.
    pub fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), CapacityDenied> {
        let credit = self.request().try_reserve(bytes.len())?;
        self.bytes.extend_from_slice(bytes);
        self.credit
            .try_merge(credit)
            .expect("growth reserves on this input's request");
        Ok(())
    }

    /// Discard logical payload before releasing credit; allocator slack is outside this budget.
    pub fn truncate(&mut self, len: usize) {
        if len < self.bytes.len() {
            let removed = self.bytes.len() - len;
            self.bytes.truncate(len);
            drop(
                self.credit
                    .split(removed)
                    .expect("owned storage matches its credit"),
            );
        }
    }
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Synchronous transfer of unique chunks. No source alias may escape this gather.
    pub fn try_append(&mut self, other: Self) -> Result<(), Self> {
        if !Arc::ptr_eq(&self.credit.request.0, &other.credit.request.0) {
            return Err(other);
        }
        let Self { bytes, credit } = other;
        if self.bytes.is_empty() {
            self.bytes = bytes;
        } else {
            self.bytes.extend_from_slice(&bytes);
            drop(bytes);
        }
        self.credit
            .try_merge(credit)
            .expect("gather owns same-request reservations within the process limit");
        Ok(())
    }

    /// Clones/slices share the backing owner; the final one retires input and request custody.
    #[must_use]
    pub fn into_bytes(self) -> bytes::Bytes {
        bytes::Bytes::from_owner(self)
    }

    /// Existing session pump ownership, preserved through stalled crossings and cancellation.
    #[must_use]
    pub fn into_session_input(self) -> crate::plane_driver::SessionInput {
        crate::plane_driver::SessionInput {
            bytes: self.bytes,
            custody: Some(Arc::new(self.credit)),
        }
    }
}
impl AsRef<[u8]> for OwnedInput {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl std::fmt::Debug for OwnedInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedInput")
            .field("len", &self.len())
            .field("class", &self.request().class())
            .finish()
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/process_admission_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/process_admission_credit_tests.rs"]
mod credit_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;

    #[test]
    fn credit_batch_admits_n_and_refuses_n_plus_one() {
        assert_eq!(CREDIT_BATCH, 64 * 1024);
        assert_eq!(CREDIT_BATCH, 65_536);
        let stripes = crate::topology::worker_stripes().max(1);
        let per_core = u32::try_from(stripes)
            .unwrap_or(u32::MAX)
            .saturating_mul(16);
        // The Data limit at which a core's batch first reaches the bound, and one byte below.
        if let Some(at_limit) = per_core.checked_mul(CREDIT_BATCH) {
            assert_eq!(CoreCredit::new(at_limit).batch, 65_536);
            assert_eq!(CoreCredit::new(at_limit - 1).batch, 65_535);
            assert_eq!(
                CoreCredit::new(at_limit.saturating_add(per_core)).batch,
                65_536
            );
        }
        // Past it a batch is never larger.
        assert_eq!(
            CoreCredit::new(u32::MAX).batch,
            (u32::MAX / per_core).min(65_536)
        );
    }

    #[test]
    fn operator_reserve_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(OPERATOR_RESERVE_MAX, 32);
        assert_eq!(operator_reserve(511), 31);
        assert_eq!(operator_reserve(512), 32);
        assert_eq!(operator_reserve(513), 32);
        assert_eq!(operator_reserve(usize::MAX), 32);
        // Above 1024 Data places the reserve is held at 32: all 32 are admitted, the 33rd refused.
        let budget = ProcessAdmission::new(1024);
        let data: Vec<_> = (0..1024)
            .map(|_| {
                budget
                    .try_enter(AdmissionClass::Data)
                    .expect("a Data place")
            })
            .collect();
        assert!(budget.try_enter(AdmissionClass::Data).is_err());
        let mut operators = Vec::new();
        for place in 0..32 {
            operators.push(
                budget
                    .try_enter(AdmissionClass::Operator)
                    .unwrap_or_else(|_| panic!("operator reserve place {place} of 32")),
            );
        }
        assert!(
            budget.try_enter(AdmissionClass::Operator).is_err(),
            "the 33rd reserve place is refused"
        );
        assert_eq!(budget.places_in_use(), 1024 + 32);
        drop((data, operators));
    }
}
