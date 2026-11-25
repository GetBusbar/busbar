// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The connection table's off-path code (`crate::conns`, with its `listen` binding): what a need's
//! declaration, a registration's seal, a listener's bind and an instance's retirement build or let
//! go of, once per configuration or lifecycle, never per request. Beside it, the crate's test kit,
//! which no request ever runs.

use std::collections::BTreeMap;
use std::hash::Hash;
use std::sync::Arc;

use busbar_contract::conn::{ConnError, InstanceId, NeedId};
use foldhash::HashMap;

/// The test kit (a private test CA, the adoption observer) for this crate's tests and, behind
/// the `test-support` feature, for plugin repos' dev-dependencies.
#[cfg(any(test, feature = "test-support"))]
#[path = "../test_support.rs"]
pub mod test_support;

/// Loopback stand-ins for the far side of a dial (a scripted HTTP/1.1 provider and a CONNECT
/// proxy), beside the test kit: no request ever runs them.
#[cfg(any(test, feature = "test-support"))]
#[path = "../test_support_far_ends.rs"]
pub mod test_support_far_ends;

// A registration is held as it is sealed, at declaration: off the request path (callers:
// `seal_anchors` below).
impl<V> crate::conns::ByMember<V> {
    /// Hold `value` for `member`: a member already held keeps its name and takes the new value (the
    /// old one is answered); a new member's name is kept once, as it is first sealed.
    pub(crate) fn insert(
        &mut self,
        owner: InstanceId,
        need: NeedId,
        member: &str,
        value: V,
    ) -> Option<V> {
        let members = self.0.entry(owner).or_default().entry(need).or_default();
        if let Some(held) = members.get_mut(member) {
            return Some(std::mem::replace(held, value));
        }
        members.insert(member.to_owned(), value)
    }
}

/// Record `member`'s seal at its registration's destination, once, at declaration.
fn seal_registration<V>(members: &mut BTreeMap<String, V>, member: &str, sealed: V) {
    members.insert(member.to_owned(), sealed);
}

// A need is declared and its registrations sealed once per configuration (callers:
// `DeclaredConns::declare` and `declare_pinned`, and `PollConns::anchor`, which the root calls as it
// loads an instance or seats a plane's members): off the request path.
impl crate::Connector {
    /// [`DeclaredConns::declare`](busbar_contract::conn::DeclaredConns::declare): the need recorded
    /// over the entry serving its scheme, its target judged, or the refusal and its reason kept.
    pub(crate) fn declare_read_need(
        &self,
        owner: InstanceId,
        need: NeedId,
        spec: &busbar_contract::rendering::ReadNeed,
        target: Option<&str>,
        trust: Option<&str>,
    ) -> Result<(), ConnError> {
        use crate::conns::refusal_text;
        use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_OPERATOR_INFRASTRUCTURE};
        use busbar_contract::conn::NeedRefusal;

        let outbound = spec.direction == DIRECTION_OUTBOUND;

        let per_member = |path: &str| busbar_contract::section::member_target(path).is_some();

        let optional_trust = busbar_contract::section::owned_path(&spec.trust_from).is_some()
            || spec.trust_from.starts_with("settings.");
        let unresolved =
            (!spec.target_from.is_empty() && !per_member(&spec.target_from) && target.is_none())
                || (!spec.trust_from.is_empty()
                    && !per_member(&spec.trust_from)
                    && !optional_trust
                    && trust.is_none());

        let cleared = target
            .filter(|t| {
                crate::conns::settings_derived(&spec.target_from)
                    && crate::conns::carries_userinfo(t)
            })
            .and_then(without_userinfo);
        let target = cleared.as_deref().or(target);
        let credentialed = target.is_some_and(crate::conns::carries_userinfo);
        let untargeted_infrastructure = outbound
            && spec.egress_class == EGRESS_OPERATOR_INFRASTRUCTURE
            && spec.target_from.is_empty()
            && Self::dials_natively(&spec.transport);
        let anchored = match trust.filter(|_| outbound) {
            None => Ok(None),
            Some(pem) => operator_anchors(owner, need, &spec.trust_from, pem),
        };
        let untrusted = anchored.is_err();
        let mut why = None;
        let answer = match anchored {
            Ok(_) if !outbound => {
                if !spec.transport.is_empty() && !self.serves_scheme(&spec.transport) {
                    why = Some(NeedRefusal::Policy(refusal_text::UNSERVED));
                    Err(ConnError::Refused)
                } else {
                    self.declare_table(owner, need);
                    Ok(())
                }
            }
            Ok(_) if untargeted_infrastructure => {
                self.flag_once(
                    owner,
                    &busbar_kernel::diagnostics::PLUGIN_DECLARES_RETIRED_ABI_VALUE,
                    busbar_kernel::audit::auditlog::PluginRefusal::Need,
                    &crate::cold::conns::untargeted_infrastructure(&spec.transport),
                );
                self.set_native_need(owner, need, None);
                Err(ConnError::Refused)
            }
            Ok(tls) if !(spec.transport.is_empty() || unresolved || credentialed) => self
                .record(owner, need, &spec.transport, spec.egress_class, target, tls)
                .inspect_err(|_| {
                    why = Some(NeedRefusal::Policy(
                        if self.serves_scheme(&spec.transport) {
                            refusal_text::CHECKS
                        } else {
                            refusal_text::UNSERVED
                        },
                    ));
                })
                .and_then(|()| match target {
                    Some(pinned) => self
                        .admits_pinned(owner, need, pinned, spec.egress_class)
                        .map_err(|refused| {
                            self.set_native_need(owner, need, None);
                            why = Some(refused);
                            ConnError::Refused
                        }),
                    None => Ok(()),
                }),
            _ => {
                why = Some(if credentialed {
                    NeedRefusal::Policy(refusal_text::CREDENTIALED)
                } else if unresolved {
                    NeedRefusal::Policy(refusal_text::UNRESOLVED)
                } else if untrusted {
                    NeedRefusal::TRUST_ANCHORS
                } else {
                    NeedRefusal::Policy(refusal_text::CHECKS)
                });
                self.set_native_need(owner, need, None);
                Err(ConnError::Refused)
            }
        };
        self.hold_declared(owner, need, (spec.clone(), answer, why));
        answer
    }

    /// [`DeclaredConns::declare_pinned`](busbar_contract::conn::DeclaredConns::declare_pinned):
    /// an outbound need held to `roots` alone.
    pub(crate) fn declare_pinned_need(
        &self,
        owner: InstanceId,
        need: NeedId,
        spec: &busbar_contract::rendering::ReadNeed,
        roots: &[Vec<u8>],
    ) -> Result<(), ConnError> {
        use crate::conns::refusal_text;
        use busbar_contract::conn::codes::DIRECTION_OUTBOUND;
        use busbar_contract::conn::NeedRefusal;

        // Only an outbound need that names no target and no trust of its own: its roots are the pinned ones alone.
        let shaped = spec.direction == DIRECTION_OUTBOUND
            && spec.target_from.is_empty()
            && spec.trust_from.is_empty()
            && !spec.transport.is_empty();
        let mut why = None;
        let answer = match crate::off_path::tls::pinned_roots_config(roots) {
            Ok(config) if shaped => {
                let policy = busbar_contract::transport::trust::EgressTrust {
                    extra_anchors: roots.to_vec(),
                    ..Default::default()
                };
                self.record(
                    owner,
                    need,
                    &spec.transport,
                    spec.egress_class,
                    None,
                    Some((Arc::new(config), policy)),
                )
                .inspect_err(|_| why = Some(NeedRefusal::Policy(refusal_text::UNSERVED)))
            }
            Ok(_) => {
                why = Some(NeedRefusal::Policy(refusal_text::CHECKS));
                self.set_native_need(owner, need, None);
                Err(ConnError::Refused)
            }
            Err(_) => {
                why = Some(NeedRefusal::TRUST_ANCHORS);
                self.set_native_need(owner, need, None);
                Err(ConnError::Refused)
            }
        };
        self.hold_declared(owner, need, (spec.clone(), answer, why));
        answer
    }

    /// [`PollConns::anchor`](busbar_contract::conn::PollConns::anchor): the anchors are sealed
    /// against the authority the need's own entry locates `target` at, for the destination (no
    /// `member`) or for the registration `member`.
    pub(crate) fn seal_anchors(
        &self,
        owner: InstanceId,
        need: NeedId,
        member: &str,
        target: &str,
        anchors: &busbar_contract::transport::trust::Anchors,
    ) -> Result<(), ConnError> {
        let native = self.native_need(owner, need);
        // The need's own client config and its policy; else the connector's.
        let own = native
            .as_ref()
            .map(|n| (n.tls.as_deref(), n.tls_policy.as_ref()));
        let base = own.and_then(|(tls, _)| tls).or(self.tls.as_deref());
        let policy = match own {
            Some((Some(_), policy)) => policy,
            _ => self.tls_policy.as_ref(),
        };
        let located = self
            .place_of(owner, need, target)
            .flatten()
            .map(|(placed, _)| placed);
        if anchors.private_reach && (member.is_empty() || located.is_none()) {
            return Err(ConnError::Refused);
        }
        let located_secure = located.as_ref().is_some_and(|l| l.secure);
        let at = located.map(|l| {
            // The registration's own copy, held as long as it is sealed (off the request path).
            let mut authority = l.authority.as_str().to_owned();
            authority.make_ascii_lowercase();
            (owner, need, authority)
        });
        let sealed = match (&at, anchors.is_empty()) {
            (_, true) => None,
            (None, false) => return Err(ConnError::Refused),
            (Some(_), false) => Some(Arc::new(
                crate::conns::tls::client::seal_with_policy(base, policy, anchors)
                    .map_err(|_| ConnError::Refused)?,
            )),
        };

        if member.is_empty() {
            let Some(at) = at else {
                return Ok(());
            };
            let mut anchored = self.anchored.lock().expect("anchors");
            match sealed {
                Some(sealed) => {
                    anchored.insert(at, sealed);
                }

                None => {
                    anchored.remove(&at);
                }
            }
            return Ok(());
        }
        let mut by_member = self.member_anchored.lock().expect("anchors");
        let mut registered = self.registered.lock().expect("anchors");
        let before = match &at {
            Some((_, _, authority)) => by_member.insert(
                owner,
                need,
                member,
                (authority.clone(), sealed.clone(), Arc::<str>::from(member)),
            ),
            None => by_member.remove(owner, need, member),
        };
        if let Some((was, _, _)) = before {
            let was = (owner, need, was);
            if let Some(at_was) = registered.get_mut(&was) {
                at_was.members.remove(member);
                if at_was.members.is_empty() {
                    registered.remove(&was);
                }
            }
        }
        if at.is_none() {
            self.reaching
                .lock()
                .expect("reach")
                .remove(owner, need, member);
        }
        if let Some(at) = at {
            let mut reaching = self.reaching.lock().expect("reach");
            if anchors.private_reach {
                reaching.insert(owner, need, member, (at.2.clone(), located_secure));
            } else {
                reaching.remove(owner, need, member);
            }
            seal_registration(
                &mut registered.entry(at).or_default().members,
                member,
                sealed,
            );
        }
        Ok(())
    }
}

/// `target` without its userinfo: the authority's text up to and including its last `@` left out,
/// cleared once, at declaration.
pub(crate) fn without_userinfo(target: &str) -> Option<String> {
    busbar_contract::net::with_url_authority(target, |parts| {
        parts.userinfo?;
        Some(format!(
            "{}{}{}{}",
            parts.scheme.unwrap_or_default(),
            if parts.scheme.is_some() { "://" } else { "" },
            parts.host_port,
            parts.tail
        ))
    })
}

/// The client TLS a need declared with the operator CA `pem` (`trust_from`, deprecated) dials
/// with: its anchors logged, its configuration built, or the refusal's text kept for the need.
pub(crate) fn operator_anchors(
    owner: InstanceId,
    need: NeedId,
    trust_from: &str,
    pem: &str,
) -> Result<
    Option<(
        Arc<rustls::ClientConfig>,
        busbar_contract::transport::trust::EgressTrust,
    )>,
    String,
> {
    crate::conns::tls::client::operator_ca_anchors(pem.as_bytes()).and_then(|roots| {
        log_operator_anchors(owner, need, trust_from, &roots);
        let policy = busbar_contract::transport::trust::EgressTrust {
            extra_anchors: roots,
            ..Default::default()
        };
        crate::conns::tls::client::build_client_config(&policy)
            .map(|config| Some((Arc::new(config), policy)))
            .map_err(|e| e.to_string())
    })
}

/// CA via `trust_from` (deprecated, refused from 1.7.0 once the core trust store exists): one info
/// line naming the SHA-256 of each operator anchor a need was declared with. No operator warning:
/// there is nothing the operator can move it to yet.
fn log_operator_anchors(owner: InstanceId, need: NeedId, trust_from: &str, roots: &[Vec<u8>]) {
    for der in roots {
        let sha256 = busbar_contract::digest::lower_hex(&busbar_contract::crypto::sha256(der));
        tracing::info!(
            instance = owner.0,
            need = need.0,
            trust_from,
            sha256 = %sha256,
            "an outbound need trusts an operator CA from its plugin settings (deprecated: the core \
             trust store replaces it)"
        );
    }
}

// An instance's retirement lets go of what it bound and declared, once: off the request path
// (caller: `DeclaredConns::forget`, which the root calls when an instance is unloaded).
impl crate::Connector {
    /// THE INSTANCE IS GONE: its connections close (a member lease among them ends), then every
    /// listener it bound, need it declared, anchor, registration, reach, auth binding,
    /// authority or plaintext grant it held and ABI rule it was flagged for is let go.
    pub(crate) fn retire(&self, owner: InstanceId) {
        use busbar_contract::conn::Conns as _;

        // FAIL-CLOSED, FIRST: the owner's page leaves the need book in one publication (its needs,
        // their native records, its authority and plaintext grants together), so from here every
        // open of its needs is refused as undeclared before its connections are let go.
        let page = self.write_need_book(|book| book.owners.remove(&owner));
        drop(page);
        for conn in self.slab.forget(owner) {
            let _ = self.close(owner, conn);
        }
        flush_native_idle(&self.native_idle, Some(owner));

        forget_owned(
            &mut *self.declared.lock().expect("declared needs"),
            |(o, _)| *o == owner,
        );
        forget_owned(
            &mut *self.anchored.lock().expect("anchored"),
            |(o, _, _)| *o == owner,
        );
        self.member_anchored
            .lock()
            .expect("member anchored")
            .forget(owner);
        forget_owned(
            &mut *self.registered.lock().expect("registered"),
            |(o, _, _)| *o == owner,
        );
        self.reaching.lock().expect("reaching").forget(owner);
        self.flagged
            .lock()
            .expect("flagged")
            .retain(|(o, _)| *o != owner);
    }
}

// The need book is written by a declaration, a grant, a posture change and a retirement only (callers:
// `record`, `set_native_need`, `declare_table`, `hold_declared`, `accept_plaintext`,
// `set_posture`, `retire`): off the request path. An open, a read and a close only load it.
impl crate::Connector {
    /// Change the need book: one writer at a time (a lock no open takes), the change made on a copy and
    /// published whole, so an open loads the book before the change or after it, never part of it. Only the
    /// changed owner's page is copied; every other page is shared. CRASH: a writer that panics publishes
    /// nothing (the copy is dropped) and the book stays the last whole one, so the writer lock is taken past
    /// its poisoning.
    pub(crate) fn write_need_book<R>(
        &self,
        change: impl FnOnce(&mut crate::conns::native_conns::NeedBook) -> R,
    ) -> R {
        let writer = self
            .need_book_writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut book = crate::conns::native_conns::NeedBook::clone(&self.need_book.load());
        let answer = change(&mut book);
        self.need_book.store(Arc::new(book));
        drop(writer);
        answer
    }

    /// Change `owner`'s page of the need book (made where it held nothing).
    pub(crate) fn write_owner<R>(
        &self,
        owner: InstanceId,
        change: impl FnOnce(&mut crate::conns::native_conns::OwnerNeeds) -> R,
    ) -> R {
        self.write_need_book(|book| change(Arc::make_mut(book.owners.entry(owner).or_default())))
    }

    /// Change `owner`'s `need` in the need book (made where the book held none).
    pub(crate) fn write_need<R>(
        &self,
        owner: InstanceId,
        need: NeedId,
        change: impl FnOnce(&mut crate::conns::native_conns::NeedEntry) -> R,
    ) -> R {
        self.write_owner(owner, |page| change(page.needs.entry(need).or_default()))
    }

    /// Record that `owner` declared `need` to the connection table: the table's own need set first (its insert
    /// checks it), then the need book an open checks it by.
    pub(crate) fn declare_table(&self, owner: InstanceId, need: NeedId) {
        self.slab.declare(owner, need);
        self.write_need(owner, need, |entry| entry.table = true);
    }

    /// Keep `declared` as `owner`'s declaration of `need` (whole, its answer and its refusal), and in the need
    /// book its timeout, its answer and (in the need's own cell) its refusal, under the declarations' lock: an
    /// open reading the book finds what this declaration states.
    pub(crate) fn hold_declared(
        &self,
        owner: InstanceId,
        need: NeedId,
        declared: crate::conns::Declared,
    ) {
        let (timeout_ms, answer) = (declared.0.timeout_ms, declared.1);
        let refusal = declared.2.clone().map(Arc::new);
        let mut held = self.declared.lock().expect("declared needs");
        let before = held.insert((owner, need), declared);
        self.write_need(owner, need, |entry| {
            entry.timeout_ms = timeout_ms;
            entry.answer = Some(answer);
            entry.refusal.store(refusal);
        });
        drop(held);
        drop(before);
    }

    /// Publish the deployment's reuse posture in the need book (boot, bootstrap recovery or a config commit).
    pub(crate) fn set_posture(&self, posture: crate::reuse::ReusePosture) {
        self.write_need_book(|book| book.posture = posture);
    }
}

/// Let go of every entry of `map` whose key `owned` names, as an instance retires.
pub(crate) fn forget_owned<K: Eq + Hash, V>(map: &mut HashMap<K, V>, owned: impl Fn(&K) -> bool) {
    map.retain(|k, _| !owned(k));
}

/// An owned copy of an optional name (a dialled connection's reuse set key), once, as the connection is
/// dialled.
pub(crate) fn owned_name(name: Option<&str>) -> Option<String> {
    name.map(str::to_owned)
}

/// `text` lower-cased, the key a dialled connection is pooled and anchored under.
pub(crate) fn lowered(text: &str) -> String {
    text.to_ascii_lowercase()
}

/// The head an opener lent, copied into the dial's own owned fields once, as the connection is
/// dialled.
pub(crate) fn copied_fields(fields: &[(&str, &[u8])]) -> Vec<(String, Vec<u8>)> {
    fields
        .iter()
        .map(|(n, v)| ((*n).to_owned(), v.to_vec()))
        .collect()
}

/// The instance's client protocol offer as rustls takes it (one owned id per protocol), made once
/// for a dialled connection's own handshake config and dropped with the connection.
pub(crate) fn client_alpn(ids: &[Box<str>]) -> Vec<Vec<u8>> {
    ids.iter().map(|id| id.as_bytes().to_vec()).collect()
}

/// An owned copy of `bytes` (a dial's method or head target words), once, as the connection is
/// dialled or opened.
pub(crate) fn owned_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes.to_vec()
}

impl crate::conns::Connector {
    /// BOOT: the transport instances the build assigns the outbound carriers (HTTP today), and the account their
    /// framer sessions are charged to (the boot's process admission, Data class: the account inbound
    /// connections are charged to). Set once, before the connector serves a native dial; a second call is
    /// refused. Held for the process (a reload that changes transports is refused by the root).
    ///
    /// # Errors
    /// A second call.
    pub fn carry_natively(
        &self,
        carriers: Vec<crate::native_dial::NativeCarrier>,
        storage: busbar_contract::storage::StorageSource,
    ) -> Result<(), String> {
        // The first instance assigned a carrier serves it; its client head lines are made once
        // here, and every head completion shares them.
        let mut held = std::collections::BTreeMap::new();
        let mut client_lines = std::collections::BTreeMap::new();
        for one in carriers {
            if let std::collections::btree_map::Entry::Vacant(slot) = held.entry(one.carrier) {
                let lines: std::sync::Arc<[(Vec<u8>, Vec<u8>)]> = one
                    .port
                    .defaults(busbar_plugin_abi::transport::ROLE_CLIENT)
                    .iter()
                    .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
                    .collect();
                client_lines.insert(one.carrier, lines);
                slot.insert(one);
            }
        }
        let carriers = held;
        self.native
            .set(crate::conns::native_conns::Natives {
                carriers,
                client_lines,
                storage,
            })
            .map_err(|_| "the native carriers are set once, at boot".to_owned())
    }

    /// Whether [`Self::carry_natively`] was called.
    #[must_use]
    pub fn carries_natively(&self) -> bool {
        self.native.get().is_some()
    }
}

/// The facts of a native entry's connection, once it exists, as a caller asks for them (off the
/// request path: no proxied request asks; caller: `Conns::facts`).
pub(crate) fn native_facts(
    native: &crate::conns::native_conns::NativeHeld,
) -> Result<busbar_contract::transport::ConnFacts, ConnError> {
    let Some(exchange) = native.begin(std::task::Waker::noop()) else {
        return Err(ConnError::Pending);
    };
    let facts = exchange
        .connection()
        .map(connection_facts)
        .ok_or(ConnError::Pending);
    native.end(exchange);
    facts
}

/// One native connection's facts (for [`native_facts`]).
fn connection_facts(
    conn: &crate::native_dial::NativeConnection,
) -> busbar_contract::transport::ConnFacts {
    busbar_contract::transport::ConnFacts {
        sni: conn.located().name().map(str::to_owned),
        alpn: conn
            .agreed_alpn()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
        peer_cert: None,
        claim: None,
        peer_key_pin: conn.peer_key_pin().map(str::to_owned),
        client_identity: conn.client_identity(),
    }
}

// A core's connections in use are swept over every key only as a connection comes into shared use
// (a promotion) or a publication retires them (callers: `Idle::share`, `CoreIdle::shared_current`):
// never per request.
impl<K: Eq + Hash, C> crate::conns::native_conns::shared::InUse<K, C> {
    /// Keep, over every key, only the connections `keep` admits; a key left with none, and no dial in
    /// flight, is forgotten. Run when a connection comes into shared use, so what a key holds never
    /// outlives its idle timeout by more than the time to the next promotion on its core.
    pub(crate) fn sweep(&mut self, keep: impl Fn(&C) -> bool) {
        self.keys.retain(|_, keyed| {
            let before = keyed.conns.len();
            keyed.conns.retain(&keep);
            for _ in keyed.conns.len()..before {
                keyed.entry.conn_gone();
            }
            !(keyed.conns.is_empty() && keyed.entry.empty())
        });
    }
}

impl crate::conns::native_conns::Idle {
    /// The per-core idle sets: made once, at the first native connection kept, and read as they
    /// stand by every later one (no allocation after the first).
    pub(crate) fn made_cores(&self) -> &Arc<[crate::conns::native_conns::CoreIdle]> {
        self.cores.get_or_init(|| {
            let count = crate::reuse::shard_count().max(1);
            let mut cores = Vec::with_capacity(count);
            cores.resize_with(count, crate::conns::native_conns::CoreIdle::default);
            Arc::from(cores)
        })
    }
}

/// One core's sweep: every idle connection past the posture's timeout is closed (with no lock held), and the next
/// sweep is due when the oldest one left lapses.
pub(crate) fn sweep_native_idle(
    core: &crate::conns::native_conns::CoreIdle,
    epoch: std::time::Instant,
    now: std::time::Instant,
    posture: crate::reuse::ReusePosture,
) {
    let mut spent = Vec::new();
    let mut oldest = None::<std::time::Instant>;
    {
        let mut map = core.map.lock().expect("idle native connections");
        map.retain(|_, list| {
            let mut at = 0;
            while at < list.len() {
                if now.saturating_duration_since(list[at].1) >= posture.idle_timeout {
                    spent.push(list.swap_remove(at).0);
                } else {
                    oldest = Some(oldest.map_or(list[at].1, |o| o.min(list[at].1)));
                    at += 1;
                }
            }
            !list.is_empty()
        });
    }
    let due = oldest.map_or(u64::MAX, |oldest| {
        u64::try_from(
            oldest
                .saturating_duration_since(epoch)
                .saturating_add(posture.idle_timeout)
                .as_nanos(),
        )
        .unwrap_or(u64::MAX)
    });
    core.sweep_due
        .store(due, std::sync::atomic::Ordering::Release);
    for conn in spent {
        conn.close();
    }
}

/// Every idle native connection (of `owner` only, when named) closed, with no lock held: a posture change or an
/// instance's retirement.
pub(crate) fn flush_native_idle(
    idle: &crate::conns::native_conns::Idle,
    owner: Option<InstanceId>,
) {
    let Some(cores) = idle.cores.get() else {
        return;
    };
    let mut spent = Vec::new();
    for core in cores.iter() {
        let mut map = core.map.lock().expect("idle native connections");
        map.retain(|key, list| {
            if owner.is_some_and(|o| key.owner != o) {
                return true;
            }
            spent.extend(list.drain(..).map(|(conn, _)| conn));
            false
        });
    }
    for conn in spent {
        conn.close();
    }
}
