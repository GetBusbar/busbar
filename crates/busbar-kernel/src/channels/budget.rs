// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared channel account. Budget handles establish capacity, never invocation authority.
//! Root retains one process account and one instance account across serving/draining epochs.

use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use std::sync::{Arc, Mutex, PoisonError};

use super::frame::MAX_MESSAGE;

pub const UNIT_BYTES: usize = 16 << 20;
pub const REPLY_BYTES: usize = 2 * MAX_MESSAGE + 33;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Claim {
    pub bytes: usize,
    pub outbound_bytes: usize,
    pub leases: usize,
    pub keys: usize,
    pub replies: usize,
    pub asks: usize,
    pub messages: usize,
}

impl Claim {
    fn values(self) -> [usize; 7] {
        [
            self.bytes,
            self.outbound_bytes,
            self.leases,
            self.keys,
            self.replies,
            self.asks,
            self.messages,
        ]
    }

    fn from_values(
        [bytes, outbound_bytes, leases, keys, replies, asks, messages]: [usize; 7],
    ) -> Self {
        Self {
            bytes,
            outbound_bytes,
            leases,
            keys,
            replies,
            asks,
            messages,
        }
    }

    fn add(self, other: Self) -> Option<Self> {
        let a = self.values();
        let b = other.values();
        let mut next = [0; 7];
        for ((out, a), b) in next.iter_mut().zip(a).zip(b) {
            *out = a.checked_add(b)?;
        }
        Some(Self::from_values(next))
    }

    fn fits(self, limit: Self) -> bool {
        self.values()
            .into_iter()
            .zip(limit.values())
            .all(|(used, max)| used <= max)
    }

    fn subtract(self, other: Self) -> Self {
        let mut next = self.values();
        for (used, amount) in next.iter_mut().zip(other.values()) {
            // Only private move-only charges subtract their own previous reservation.
            *used -= amount;
        }
        Self::from_values(next)
    }

    fn reply_limit(self) -> Self {
        Self {
            bytes: self.bytes.min(REPLY_BYTES),
            outbound_bytes: self.outbound_bytes.min(MAX_MESSAGE + 1),
            replies: self.replies.min(1),
            messages: self.messages.min(1),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityDenied;

#[derive(Clone, Copy)]
enum Class {
    General,
    Reply,
    Watch,
}

struct Counts {
    cap: Claim,
    general: Claim,
    reply: Claim,
}

impl Counts {
    fn addable(&self, amount: Claim, class: Class) -> bool {
        let (used, cap) = match class {
            Class::General => (self.general, self.cap.subtract(self.cap.reply_limit())),
            Class::Reply => (self.reply, self.cap.reply_limit()),
            Class::Watch => (self.general, self.cap),
        };
        used.add(amount).is_some_and(|next| next.fits(cap))
    }

    fn used_mut(&mut self, class: Class) -> &mut Claim {
        match class {
            Class::General | Class::Watch => &mut self.general,
            Class::Reply => &mut self.reply,
        }
    }
}

struct Account(Mutex<Counts>);

impl Account {
    fn new(cap: Claim) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Counts {
            cap,
            general: Claim::default(),
            reply: Claim::default(),
        })))
    }

    #[cfg(test)]
    fn used(&self) -> Claim {
        let counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        counts.general.add(counts.reply).unwrap()
    }
}

/// Construct once at process composition, then share through every instance and draining epoch.
pub struct ChannelBudget {
    account: Arc<Account>,
    watch: Arc<Account>,
}

impl Default for ChannelBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ChannelBudget {
    pub fn new() -> Self {
        Self {
            watch: Account::new(Claim {
                bytes: 16 << 20,
                keys: usize::MAX,
                leases: usize::MAX,
                ..Claim::default()
            }),
            account: Account::new(Claim {
                bytes: 256 << 20,
                outbound_bytes: 256 << 20,
                leases: 1024,
                keys: 256,
                replies: 2048,
                asks: 2048,
                messages: 2048,
            }),
        }
    }

    /// One configured instance, retained across its runtime/config epochs.
    pub fn instance(&self) -> InstanceBudget {
        InstanceBudget {
            watch_process: self.watch.clone(),
            watch: Account::new(Claim {
                bytes: 16 << 20,
                keys: 256,
                leases: usize::MAX,
                ..Claim::default()
            }),
            process: Arc::clone(&self.account),
            account: Account::new(Claim {
                bytes: 64 << 20,
                outbound_bytes: 64 << 20,
                leases: 256,
                keys: 64,
                replies: 512,
                asks: 512,
                messages: 512,
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> Claim {
        self.account.used()
    }
}

#[derive(Clone)]
pub struct InstanceBudget {
    watch_process: Arc<Account>,
    watch: Arc<Account>,
    process: Arc<Account>,
    account: Arc<Account>,
}

impl InstanceBudget {
    /// Another generation, unit, link or outstanding charge retains this instance account.
    pub fn is_shared(&self) -> bool {
        Arc::strong_count(&self.account) > 1
    }

    /// One actual admitted unit. Clones retain this account; constructing another is not admission.
    pub fn unit(&self) -> UnitBudget {
        let scope = Scope {
            process: Arc::clone(&self.process),
            instance: Arc::clone(&self.account),
            unit: Some(Account::new(Claim {
                bytes: UNIT_BYTES,
                outbound_bytes: UNIT_BYTES,
                leases: 8,
                keys: usize::MAX,
                replies: 16,
                asks: 32,
                messages: 64,
            })),
            channel: None,
        };
        UnitBudget {
            storage: StorageSource::new(Arc::new(ChannelStorage(scope.clone()))),
            scope,
        }
    }

    fn watch_scope(&self) -> Scope {
        Scope {
            process: self.watch_process.clone(),
            instance: self.watch.clone(),
            unit: None,
            channel: None,
        }
    }

    /// Holds have separate key/lease/storage limits and never spend a caller's call capacity.
    pub(super) fn watch_reserve(&self, claim: Claim) -> Result<Charge, CapacityDenied> {
        self.watch_scope().reserve(claim, Class::Watch)
    }

    #[cfg(test)]
    pub(super) fn storage(&self) -> StorageSource {
        StorageSource::new(Arc::new(WatchStorage(self.watch_scope())))
    }

    /// Update limits on the retained account; existing charges remain counted across a reload.
    pub fn watch_limits(&self, lines: usize, bytes: usize) {
        let mut account = self.watch.0.lock().unwrap_or_else(PoisonError::into_inner);
        account.cap.keys = lines;
        account.cap.bytes = bytes;
        drop(account);
        self.watch_process
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cap
            .bytes = bytes;
    }

    /// Shared by every attachment to the same channel incarnation, not recreated for each unit.
    pub fn link(&self) -> LinkBudget {
        LinkBudget {
            instance: Arc::clone(&self.account),
            account: Account::new(Claim {
                outbound_bytes: 8 << 20,
                asks: 64,
                messages: 64,
                ..Claim::default()
            }),
        }
    }

    pub(super) fn accepts_unit(&self, unit: &UnitBudget) -> bool {
        Arc::ptr_eq(&self.account, &unit.scope.instance)
    }

    /// Only sessionless DEMUX control fallback may omit a unit. It never consumes protected reserve.
    pub(super) fn reserve_fallback(
        &self,
        link: &LinkBudget,
        bytes: usize,
        wire: usize,
    ) -> Result<(Charge, Charge), CapacityDenied> {
        if bytes > 4096 || !Arc::ptr_eq(&self.account, &link.instance) {
            return Err(CapacityDenied);
        }
        let scope = Scope {
            process: self.process.clone(),
            instance: self.account.clone(),
            unit: None,
            channel: None,
        };
        let payload = scope.reserve(
            Claim {
                bytes: bytes + 1,
                ..Claim::default()
            },
            Class::General,
        )?;
        let scope = Scope {
            process: self.process.clone(),
            instance: self.account.clone(),
            unit: None,
            channel: Some(link.account.clone()),
        };
        let outbound = scope.reserve(
            Claim {
                outbound_bytes: wire,
                messages: 1,
                ..Claim::default()
            },
            Class::General,
        )?;
        Ok((payload, outbound))
    }
}

#[derive(Clone)]
pub struct UnitBudget {
    scope: Scope,
    storage: StorageSource,
}

#[derive(Clone)]
pub struct LinkBudget {
    instance: Arc<Account>,
    account: Arc<Account>,
}

impl LinkBudget {
    pub(crate) fn same_link(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.account, &other.account) && Arc::ptr_eq(&self.instance, &other.instance)
    }
}

impl UnitBudget {
    /// Backing storage from this exact unit's existing general account. This cannot spend the
    /// protected reply reserve, mint another unit, or supply invocation authority.
    pub fn storage(&self) -> StorageSource {
        self.storage.clone()
    }
    pub(super) fn accepts_link(&self, link: &LinkBudget) -> bool {
        Arc::ptr_eq(&self.scope.instance, &link.instance)
    }

    pub fn reserve(
        &self,
        claim: Claim,
        link: Option<&LinkBudget>,
    ) -> Result<Charge, CapacityDenied> {
        self.reserve_class(claim, link, Class::General)
    }

    pub(super) fn reserve_reply(
        &self,
        claim: Claim,
        link: Option<&LinkBudget>,
    ) -> Result<Charge, CapacityDenied> {
        self.reserve_class(claim, link, Class::Reply)
    }

    fn reserve_class(
        &self,
        claim: Claim,
        link: Option<&LinkBudget>,
        class: Class,
    ) -> Result<Charge, CapacityDenied> {
        let mut scope = self.scope.clone();
        if let Some(link) = link {
            if !Arc::ptr_eq(&scope.instance, &link.instance) {
                return Err(CapacityDenied);
            }
            scope.channel = Some(Arc::clone(&link.account));
        }
        scope.reserve(claim, class)
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> Claim {
        self.scope.unit.as_ref().unwrap().used()
    }
}

#[derive(Clone)]
struct Scope {
    process: Arc<Account>,
    instance: Arc<Account>,
    unit: Option<Arc<Account>>,
    channel: Option<Arc<Account>>,
}

impl Scope {
    fn reserve(self, claim: Claim, class: Class) -> Result<Charge, CapacityDenied> {
        self.acquire(claim, class)?;
        Ok(Charge {
            scope: self,
            claim,
            class,
        })
    }

    fn acquire(&self, claim: Claim, class: Class) -> Result<(), CapacityDenied> {
        self.transaction(|accounts| {
            if !accounts.iter().all(|account| account.addable(claim, class)) {
                return Err(CapacityDenied);
            }
            for account in accounts {
                let used = account.used_mut(class);
                // Preflight above checks every dimension before any account is changed.
                if let Some(next) = used.add(claim) {
                    *used = next;
                }
            }
            Ok(())
        })
    }

    fn release(&self, claim: Claim, class: Class) {
        self.transaction(|accounts| {
            for account in accounts {
                let used = account.used_mut(class);
                *used = used.subtract(claim);
            }
        });
    }

    fn transaction<R>(&self, f: impl FnOnce(&mut [&mut Counts]) -> R) -> R {
        // Every reservation, transfer and release uses this order. No callbacks, logging or
        // allocations run in the transaction; the process lock makes the multi-scope change atomic.
        let mut process = self
            .process
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut instance = self
            .instance
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut unit = self
            .unit
            .as_ref()
            .map(|account| account.0.lock().unwrap_or_else(PoisonError::into_inner));
        let mut channel = self
            .channel
            .as_ref()
            .map(|account| account.0.lock().unwrap_or_else(PoisonError::into_inner));
        match (unit.as_mut(), channel.as_mut()) {
            (Some(unit), Some(channel)) => f(&mut [&mut process, &mut instance, unit, channel]),
            (Some(unit), None) => f(&mut [&mut process, &mut instance, unit]),
            (None, Some(channel)) => f(&mut [&mut process, &mut instance, channel]),
            (None, None) => f(&mut [&mut process, &mut instance]),
        }
    }
}

/// Move-only reservation. A payload owner must destroy its backing before dropping this charge.
pub struct Charge {
    scope: Scope,
    claim: Claim,
    class: Class,
}

impl Charge {
    pub fn claim(&self) -> Claim {
        self.claim
    }

    pub fn split(&mut self, claim: Claim) -> Result<Self, CapacityDenied> {
        if !claim.fits(self.claim) {
            return Err(CapacityDenied);
        }
        self.claim = self.claim.subtract(claim);
        Ok(Self {
            scope: self.scope.clone(),
            claim,
            class: self.class,
        })
    }

    /// Reclassify the entire retained charge immediately, or leave every account unchanged.
    /// The caller must separately pre-admit all effects before publishing a general answer.
    pub fn reclassify_general(&mut self) -> Result<(), CapacityDenied> {
        if matches!(self.class, Class::Watch) {
            return Err(CapacityDenied);
        }
        if matches!(self.class, Class::General) {
            return Ok(());
        }
        self.scope.transaction(|accounts| {
            if !accounts
                .iter()
                .all(|account| account.addable(self.claim, Class::General))
            {
                return Err(CapacityDenied);
            }
            for account in accounts {
                if let Some(next) = account.general.add(self.claim) {
                    account.general = next;
                }
                account.reply = account.reply.subtract(self.claim);
            }
            Ok(())
        })?;
        self.class = Class::General;
        Ok(())
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.scope.release(self.claim, self.class);
    }
}

/// Same account transaction and lock order as every existing channel charge; no external calls,
/// allocation, logging or asynchronous work inside either accounting operation.
struct ChannelStorage(Scope);
impl StorageAccount for ChannelStorage {
    fn try_reserve(&self, bytes: usize) -> Result<(), StorageDenied> {
        self.0
            .acquire(
                Claim {
                    bytes,
                    ..Claim::default()
                },
                Class::General,
            )
            .map_err(|_| StorageDenied)
    }
    fn release(&self, bytes: usize) {
        self.0.release(
            Claim {
                bytes,
                ..Claim::default()
            },
            Class::General,
        );
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod retained_instance_tests {
    use super::ChannelBudget;

    #[test]
    fn draining_unit_keeps_an_instance_account_live() {
        let account = ChannelBudget::new().instance();
        assert!(!account.is_shared());
        let unit = account.unit();
        assert!(account.is_shared());
        drop(unit);
        assert!(!account.is_shared());
    }
}

#[cfg(test)]
struct WatchStorage(Scope);
#[cfg(test)]
impl StorageAccount for WatchStorage {
    fn try_reserve(&self, bytes: usize) -> Result<(), StorageDenied> {
        self.0
            .acquire(
                Claim {
                    bytes,
                    ..Claim::default()
                },
                Class::Watch,
            )
            .map_err(|_| StorageDenied)
    }
    fn release(&self, bytes: usize) {
        self.0.release(
            Claim {
                bytes,
                ..Claim::default()
            },
            Class::Watch,
        );
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod watch_tests {
    use super::*;
    #[test]
    fn holds_have_their_own_keys_and_instance_owned_storage() {
        let process = ChannelBudget::new();
        let instance = process.instance();
        instance.watch_limits(1, 1024);
        let unit = instance.unit();
        let calls = unit
            .reserve(
                Claim {
                    keys: 64,
                    ..Claim::default()
                },
                None,
            )
            .unwrap();
        let hold = instance
            .watch_reserve(Claim {
                keys: 1,
                ..Claim::default()
            })
            .unwrap();
        assert!(instance
            .watch_reserve(Claim {
                keys: 1,
                ..Claim::default()
            })
            .is_err());
        let source = instance.storage();
        drop(unit);
        let buffer = crate::limits::output::OutputBuffer::with_source(&source, 512).unwrap();
        assert!(crate::limits::output::OutputBuffer::with_source(&source, 1024).is_err());
        drop(buffer);
        drop(hold);
        assert!(instance
            .watch_reserve(Claim {
                keys: 1,
                ..Claim::default()
            })
            .is_ok());
        drop(calls);
    }
}

/// One HTTP generation's immutable storage origin. A first hold may promote its byte accounting
/// without moving buffers; the original unit remains retained for provenance. Promotion is sticky
/// until the generation and all outstanding frame owners retire, including after the last hold.
pub(super) struct ChannelReadAccount {
    original: Scope,
    watch: Scope,
    state: Mutex<ReadAccountState>,
}
struct ReadAccountState {
    bytes: usize,
    promoted: bool,
}
impl ChannelReadAccount {
    pub(super) fn new(unit: &UnitBudget, instance: &InstanceBudget) -> Arc<Self> {
        Arc::new(Self {
            original: unit.scope.clone(),
            watch: instance.watch_scope(),
            state: Mutex::new(ReadAccountState {
                bytes: 0,
                promoted: false,
            }),
        })
    }
    pub(super) fn source(self: &Arc<Self>) -> StorageSource {
        StorageSource::new(self.clone())
    }
    pub(super) fn promote(&self) -> Result<(), CapacityDenied> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.promoted {
            return Ok(());
        }
        let claim = Claim {
            bytes: state.bytes,
            ..Claim::default()
        };
        // Reserve destination before releasing origin. Failure changes neither account nor mode.
        // Every read-storage mutation holds this mutex, so none can race the transfer.
        self.watch.acquire(claim, Class::Watch)?;
        self.original.release(claim, Class::General);
        state.promoted = true;
        Ok(())
    }
}
impl StorageAccount for ChannelReadAccount {
    fn try_reserve(&self, bytes: usize) -> Result<(), StorageDenied> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let total = state.bytes.checked_add(bytes).ok_or(StorageDenied)?;
        let (scope, class) = if state.promoted {
            (&self.watch, Class::Watch)
        } else {
            (&self.original, Class::General)
        };
        scope
            .acquire(
                Claim {
                    bytes,
                    ..Claim::default()
                },
                class,
            )
            .map_err(|_| StorageDenied)?;
        state.bytes = total;
        Ok(())
    }
    fn release(&self, bytes: usize) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (scope, class) = if state.promoted {
            (&self.watch, Class::Watch)
        } else {
            (&self.original, Class::General)
        };
        scope.release(
            Claim {
                bytes,
                ..Claim::default()
            },
            class,
        );
        state.bytes -= bytes;
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod read_account_tests {
    use super::*;
    #[test]
    fn promotion_rolls_back_then_transfers_once_and_retains_counts_across_reload() {
        let process = ChannelBudget::new();
        let instance = process.instance();
        let unit = instance.unit();
        let account = ChannelReadAccount::new(&unit, &instance);
        let source = account.source();
        let bytes = source.try_reserve(1024).unwrap();
        assert_eq!(unit.used().bytes, 1024);
        instance.watch_limits(10, 512);
        assert!(account.promote().is_err());
        assert_eq!(unit.used().bytes, 1024);
        assert_eq!(instance.watch.used().bytes, 0);
        instance.watch_limits(10, 2048);
        account.promote().unwrap();
        assert_eq!(unit.used().bytes, 0);
        assert_eq!(instance.watch.used().bytes, 1024);
        account.promote().unwrap();
        assert_eq!(instance.watch.used().bytes, 1024);
        // Reload retains the live charges and lowering the cap does not evict existing storage.
        instance.watch_limits(10, 1024);
        assert_eq!(instance.watch.used().bytes, 1024);
        assert!(source.try_reserve(1).is_err());
        drop(account);
        drop(source);
        assert_eq!(instance.watch.used().bytes, 1024);
        drop(bytes);
        assert_eq!(instance.watch.used().bytes, 0);
        assert_eq!(unit.used().bytes, 0);
    }
}
