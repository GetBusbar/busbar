// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc.2 HOSTDIGEST: the host's side of a plugin's digest streams (`alg::DIGEST_START` .. `alg::DIGEST_ABORT`,
//! the plugin's `host::HashStream`). Safe Rust only.
//!
//! A stream is one running digest of core's crypto backend ([`HostCrypto::digest_stream`], the same backend
//! the one-shot digests use), kept here for the instance whose entry started it: the table is keyed by that
//! entry's slot, so a handle is looked up only among its own instance's streams and any other instance's
//! use of it is INVALID. One instance holds at most `digest_stream::MAX_OPEN` streams. A stream's state is
//! wiped (dropped) when it is finished or aborted, and core wipes every stream a slot still holds when it
//! releases the slot ([`close_slot`]): a slot is released only after the last entry that can run under it
//! has returned, so no stream outlives its instance or reaches the next lease of the slot. Handles are never
//! reused: a stale one is INVALID, never another stream.
//!
//! Hashing runs under the stream's own lock, never the table's, so two instances' streams never wait on
//! each other's bytes.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use crate::host::{alg, crypto_status as status, digest_stream::MAX_OPEN, key_form};
use crate::host_side::host_vt::{CryptoOut, HostCrypto, Req, StreamDigest};

/// One open stream. `None` once a finish or an abort took its state.
type Running = Arc<Mutex<Option<Box<dyn StreamDigest>>>>;

/// Every open stream, by slot, then by handle.
static STREAMS: LazyLock<Mutex<HashMap<u32, HashMap<u64, Running>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
/// The next handle (never 0, never reused).
static NEXT: AtomicU64 = AtomicU64::new(1);

fn streams() -> MutexGuard<'static, HashMap<u32, HashMap<u64, Running>>> {
    STREAMS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `alg` is a digest-stream step, served here rather than by core's one-shot bodies.
pub(crate) const fn is_stream_step(alg: u32) -> bool {
    matches!(alg, alg::DIGEST_START..=alg::DIGEST_ABORT)
}

/// One digest-stream step for the instance of `slot` (the entry running on this thread). A step carries
/// no key, aux or aad (key form RAW); anything else is INVALID before any work.
pub(crate) fn serve<C: HostCrypto>(slot: u32, r: &Req<'_>) -> CryptoOut {
    if r.key_form != key_form::RAW || !r.key.is_empty() || !r.aux.is_empty() || !r.aad.is_empty() {
        return CryptoOut::status(status::INVALID);
    }
    match r.alg {
        alg::DIGEST_START => start::<C>(slot, r.param, r.data),
        alg::DIGEST_UPDATE => update(slot, r.param, r.data),
        alg::DIGEST_FINISH => finish(slot, r.param, r.data),
        alg::DIGEST_ABORT if r.data.is_empty() => abort(slot, r.param),
        _ => CryptoOut::status(status::INVALID),
    }
}

/// How many streams the instance of `slot` holds open (tests, and a gauge's reading).
pub fn open_count(slot: u32) -> usize {
    streams().get(&slot).map_or(0, HashMap::len)
}

/// Core's slot release: wipes every stream `slot` still holds. Called only once the last entry that can
/// run under the slot has returned, before the slot can be leased again.
pub fn close_slot(slot: u32) {
    let gone = streams().remove(&slot);
    for running in gone.into_iter().flat_map(HashMap::into_values) {
        drop(take_state(&running));
    }
}

/// The state out of `running` (None if a finish or an abort already took it).
fn take_state(running: &Running) -> Option<Box<dyn StreamDigest>> {
    running
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// START: room is checked before the backend is asked and again when the stream is entered, so a full
/// instance never holds more than `MAX_OPEN`. The answer is the handle; if that answer cannot be lent the
/// stream stays open, unreachable, until its instance closes.
fn start<C: HostCrypto>(slot: u32, param: u64, data: &[u8]) -> CryptoOut {
    let Ok(digest) = u32::try_from(param) else {
        return CryptoOut::status(status::INVALID);
    };
    let max = MAX_OPEN as usize;
    if open_count(slot) >= max {
        return CryptoOut::status(status::LIMIT);
    }
    let mut state = match C::digest_stream(digest) {
        Ok(state) => state,
        Err(refused) => return CryptoOut::status(refused),
    };
    state.update(data);
    let handle = NEXT.fetch_add(1, Relaxed);
    let refused = {
        let mut table = streams();
        let open = table.entry(slot).or_default();
        if open.len() >= max {
            Some(state)
        } else {
            open.insert(handle, Arc::new(Mutex::new(Some(state))));
            None
        }
    };
    if let Some(state) = refused {
        drop(state);
        return CryptoOut::status(status::LIMIT);
    }
    CryptoOut::written(8, |out| {
        out.copy_from_slice(&handle.to_le_bytes());
        Ok(())
    })
}

/// The stream `handle` of `slot`'s instance, still in the table.
fn running(slot: u32, handle: u64) -> Option<Running> {
    streams().get(&slot)?.get(&handle).map(Arc::clone)
}

/// The stream `handle` of `slot`'s instance, out of the table, with its state.
fn take(slot: u32, handle: u64) -> Option<Box<dyn StreamDigest>> {
    let running = {
        let mut table = streams();
        let open = table.get_mut(&slot)?;
        let running = open.remove(&handle)?;
        if open.is_empty() {
            table.remove(&slot);
        }
        running
    };
    take_state(&running)
}

fn update(slot: u32, handle: u64, data: &[u8]) -> CryptoOut {
    let Some(running) = running(slot, handle) else {
        return CryptoOut::status(status::INVALID);
    };
    let mut held = running.lock().unwrap_or_else(PoisonError::into_inner);
    match held.as_mut() {
        Some(state) => {
            state.update(data);
            CryptoOut::status(status::OK)
        }
        None => CryptoOut::status(status::INVALID),
    }
}

fn finish(slot: u32, handle: u64, data: &[u8]) -> CryptoOut {
    match take(slot, handle) {
        Some(mut state) => {
            state.update(data);
            state.finish()
        }
        None => CryptoOut::status(status::INVALID),
    }
}

fn abort(slot: u32, handle: u64) -> CryptoOut {
    match take(slot, handle) {
        Some(state) => {
            drop(state);
            CryptoOut::status(status::OK)
        }
        None => CryptoOut::status(status::INVALID),
    }
}

#[cfg(test)]
mod tests {
    //! HOSTDIGEST: an incremental digest over chunks is the one-shot digest of their concatenation; the
    //! per-instance bound is refused past `MAX_OPEN`; a finished, aborted or closed stream's state is wiped
    //! and its handle refused; and no instance reaches another's stream. Each test uses its own slots (the
    //! table is process-wide) and a fresh thread (the arena and the wipe counter are per thread).

    use super::*;
    use crate::ffi::{Bytes, CryptoReq, Host, HostFns};
    use crate::host::digest_stream::MAX_OPEN;
    use crate::host::{
        CryptoErr, Digest, Hash, HostExt as _, alg, crypto_status as status, key_form,
    };
    use crate::host_side::entry;
    use crate::host_side::host_vt::{HOST, TestCrypto, reset_arena, test_streams_wiped, vt};

    fn fresh<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
        std::thread::spawn(f).join().expect("test thread")
    }

    /// A host with no entries: the raw steps below need only its `Ctx` brand.
    const NO_HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );

    /// One raw step through `vt::crypto` inside an entry of `slot`: its status and a copy of its output.
    fn step(slot: u32, alg: u32, param: u64, data: &[u8]) -> (u32, Vec<u8>) {
        entry::within(slot, || {
            NO_HOST.scoped(|ctx| {
                let ret = vt::crypto::<TestCrypto>(
                    ctx,
                    &CryptoReq {
                        alg,
                        key_form: key_form::RAW,
                        param,
                        key: Bytes::EMPTY,
                        data: Bytes::new(data),
                        aux: Bytes::EMPTY,
                        aad: Bytes::EMPTY,
                    },
                );
                (ret.status, ret.out.get().to_vec())
            })
        })
    }

    /// A raw START of `digest` under `slot`: the handle.
    fn start_raw(slot: u32, digest: u32) -> u64 {
        let (st, out) = step(slot, alg::DIGEST_START, u64::from(digest), b"");
        assert_eq!(st, status::OK);
        u64::from_le_bytes(out.try_into().expect("an 8-byte handle"))
    }

    #[test]
    fn an_incremental_digest_over_chunks_is_the_one_shot_digest() {
        fresh(|| {
            let message = b"one upload part, arriving as chunks over time".repeat(9);
            for h in [Hash::Sha256, Hash::Sha384, Hash::Sha512, Hash::Sha1] {
                entry::within(0x0A_0001, || {
                    let mut one_shot = Digest::empty();
                    assert_eq!(HOST.digest_into(h, &message, &mut one_shot), Ok(()));
                    let mut stream = HOST.hash_stream(h).expect("a stream");
                    for chunk in message.chunks(7) {
                        assert_eq!(stream.update(chunk), Ok(()));
                    }
                    let mut streamed = Digest::empty();
                    assert_eq!(stream.finish_into(&mut streamed), Ok(()));
                    assert_eq!(streamed.as_slice(), one_shot.as_slice(), "{h:?}");
                    // An empty stream is the digest of nothing.
                    let mut empty = Digest::empty();
                    assert_eq!(HOST.digest_into(h, b"", &mut empty), Ok(()));
                    let mut none = Digest::empty();
                    let stream = HOST.hash_stream(h).expect("a stream");
                    assert_eq!(stream.finish_into(&mut none), Ok(()));
                    assert_eq!(none.as_slice(), empty.as_slice(), "{h:?} of nothing");
                });
                reset_arena();
            }
            assert_eq!(open_count(0x0A_0001), 0);
            // MD5 is no stream: refused before any call; a raw START of it is INVALID.
            entry::within(0x0A_0001, || {
                assert_eq!(HOST.hash_stream(Hash::Md5).err(), Some(CryptoErr::Invalid));
            });
            assert_eq!(
                step(0x0A_0001, alg::DIGEST_START, u64::from(alg::MD5), b"").0,
                status::INVALID
            );
        });
    }

    #[test]
    fn a_stream_lives_across_entries_of_its_instance() {
        fresh(|| {
            let slot = 0x0A_0002;
            let handle = start_raw(slot, alg::SHA256);
            assert_eq!(
                step(slot, alg::DIGEST_UPDATE, handle, b"first ").0,
                status::OK
            );
            reset_arena();
            assert_eq!(
                step(slot, alg::DIGEST_UPDATE, handle, b"second").0,
                status::OK
            );
            let (st, digest) = step(slot, alg::DIGEST_FINISH, handle, b" last");
            assert_eq!(st, status::OK);
            assert_eq!(
                digest,
                crate::host_side::host_vt::test_mix(alg::SHA256, b"", &[b"first second last"])
            );
        });
    }

    #[test]
    fn opening_past_the_instance_bound_is_refused() {
        fresh(|| {
            let (full, other) = (0x0A_0003, 0x0A_0004);
            let max = MAX_OPEN as usize;
            let mut handles = Vec::with_capacity(max);
            for _ in 0..max {
                handles.push(start_raw(full, alg::SHA256));
                reset_arena();
            }
            assert_eq!(open_count(full), max);
            let wiped = test_streams_wiped();
            assert_eq!(
                step(full, alg::DIGEST_START, u64::from(alg::SHA256), b"").0,
                status::LIMIT
            );
            assert_eq!(open_count(full), max, "the refused start holds nothing");
            assert_eq!(test_streams_wiped(), wiped, "the backend was not asked");
            entry::within(full, || {
                assert_eq!(HOST.hash_stream(Hash::Sha256).err(), Some(CryptoErr::Limit));
            });
            // The bound is per instance: another one still opens.
            let theirs = start_raw(other, alg::SHA256);
            assert_eq!(open_count(other), 1);
            // Ending one stream makes room for one more.
            let first = handles[0];
            assert_eq!(step(full, alg::DIGEST_ABORT, first, b"").0, status::OK);
            let again = start_raw(full, alg::SHA256);
            assert_eq!(open_count(full), max);
            assert_eq!(step(full, alg::DIGEST_ABORT, again, b"").0, status::OK);
            close_slot(full);
            assert_eq!(step(other, alg::DIGEST_ABORT, theirs, b"").0, status::OK);
            assert_eq!(open_count(full) + open_count(other), 0);
        });
    }

    #[test]
    fn a_finished_or_aborted_stream_is_wiped_and_its_handle_refused() {
        fresh(|| {
            let slot = 0x0A_0005;
            let handle = start_raw(slot, alg::SHA256);
            assert_eq!(
                step(slot, alg::DIGEST_UPDATE, handle, b"secret-ish").0,
                status::OK
            );
            let wiped = test_streams_wiped();
            assert_eq!(step(slot, alg::DIGEST_FINISH, handle, b"").0, status::OK);
            assert_eq!(test_streams_wiped(), wiped + 1, "finish wipes the state");
            assert_eq!(open_count(slot), 0);
            for alg in [alg::DIGEST_UPDATE, alg::DIGEST_FINISH, alg::DIGEST_ABORT] {
                assert_eq!(
                    step(slot, alg, handle, b""),
                    (status::INVALID, vec![]),
                    "{alg} on a finished stream"
                );
            }
            let handle = start_raw(slot, alg::SHA1);
            assert_eq!(step(slot, alg::DIGEST_ABORT, handle, b"").0, status::OK);
            assert_eq!(test_streams_wiped(), wiped + 2, "abort wipes the state");
            assert_eq!(
                step(slot, alg::DIGEST_UPDATE, handle, b"x").0,
                status::INVALID
            );
            // Through the plugin's type: dropping an unfinished stream aborts it.
            entry::within(slot, || {
                let mut stream = HOST.hash_stream(Hash::Sha256).expect("a stream");
                assert_eq!(stream.update(b"abandoned"), Ok(()));
                assert_eq!(open_count(slot), 1);
                drop(stream);
            });
            assert_eq!(open_count(slot), 0);
            assert_eq!(test_streams_wiped(), wiped + 3, "a dropped stream is wiped");
        });
    }

    #[test]
    fn closing_an_instance_wipes_every_stream_it_left_open() {
        fresh(|| {
            let slot = 0x0A_0006;
            let handles: Vec<u64> = (0..3).map(|_| start_raw(slot, alg::SHA256)).collect();
            assert_eq!(open_count(slot), 3);
            let wiped = test_streams_wiped();
            close_slot(slot);
            assert_eq!(test_streams_wiped(), wiped + 3);
            assert_eq!(open_count(slot), 0);
            // The slot's next lease does not inherit them.
            for handle in handles {
                assert_eq!(
                    step(slot, alg::DIGEST_UPDATE, handle, b"x").0,
                    status::INVALID
                );
            }
        });
    }

    #[test]
    fn another_instance_never_reaches_a_stream() {
        fresh(|| {
            let (mine, theirs) = (0x0A_0007, 0x0A_0008);
            let handle = start_raw(mine, alg::SHA256);
            assert_eq!(
                step(mine, alg::DIGEST_UPDATE, handle, b"mine").0,
                status::OK
            );
            for alg in [alg::DIGEST_UPDATE, alg::DIGEST_FINISH, alg::DIGEST_ABORT] {
                assert_eq!(
                    step(theirs, alg, handle, b""),
                    (status::INVALID, vec![]),
                    "{alg} from another instance"
                );
            }
            close_slot(theirs);
            assert_eq!(open_count(mine), 1, "untouched by the other instance");
            let (st, digest) = step(mine, alg::DIGEST_FINISH, handle, b"");
            assert_eq!(st, status::OK);
            assert_eq!(
                digest,
                crate::host_side::host_vt::test_mix(alg::SHA256, b"", &[b"mine"])
            );
        });
    }

    #[test]
    fn a_malformed_step_is_invalid_and_outside_an_entry_nothing_is_served() {
        fresh(|| {
            let slot = 0x0A_0009;
            let handle = start_raw(slot, alg::SHA256);
            let with = |key: &[u8], aux: &[u8], form: u32| {
                entry::within(slot, || {
                    NO_HOST.scoped(|ctx| {
                        vt::crypto::<TestCrypto>(
                            ctx,
                            &CryptoReq {
                                alg: alg::DIGEST_UPDATE,
                                key_form: form,
                                param: handle,
                                key: Bytes::new(key),
                                data: Bytes::new(b"x"),
                                aux: Bytes::new(aux),
                                aad: Bytes::EMPTY,
                            },
                        )
                        .status
                    })
                })
            };
            assert_eq!(with(&b"k"[..], &[], key_form::RAW), status::INVALID);
            assert_eq!(with(&[], &b"a"[..], key_form::RAW), status::INVALID);
            assert_eq!(with(&[], &[], key_form::SPKI_DER), status::INVALID);
            assert_eq!(
                step(slot, alg::DIGEST_ABORT, handle, b"data").0,
                status::INVALID,
                "abort carries no bytes"
            );
            assert_eq!(
                step(slot, alg::DIGEST_START, u64::MAX, b"").0,
                status::INVALID
            );
            // Outside an entry there is no instance to serve.
            let outside = NO_HOST.scoped(|ctx| {
                vt::crypto::<TestCrypto>(
                    ctx,
                    &CryptoReq {
                        alg: alg::DIGEST_ABORT,
                        key_form: key_form::RAW,
                        param: handle,
                        key: Bytes::EMPTY,
                        data: Bytes::EMPTY,
                        aux: Bytes::EMPTY,
                        aad: Bytes::EMPTY,
                    },
                )
                .status
            });
            assert_eq!(outside, status::RNG);
            assert_eq!(open_count(slot), 1, "the stream is still there");
            assert_eq!(step(slot, alg::DIGEST_ABORT, handle, b"").0, status::OK);
        });
    }
}
