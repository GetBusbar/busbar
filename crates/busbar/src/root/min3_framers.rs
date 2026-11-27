// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Initial native listener suppliers and upgrade targets from one complete serving generation, and the
//! outbound carrier table: which admitted transport carries each dial carrier. Core names each carrier by its
//! own framing word; what a carrier's transport frames and which head fields it owns come only from the
//! image's declarations (`D_MESSAGES`, `D_OWNED_HEAD`), read once when the table is assembled.

use std::sync::Arc;

use busbar_plugin_abi::plane::{CARRIER_DATAGRAM, CARRIER_DEFAULT, CARRIER_STDIO};
use busbar_plugin_abi::transport::{FB_CLIENT, FB_DATAGRAM, FB_SERVER};
use busbar_plugin_abi::types::KindCode;
use busbar_ports::plane::core_carrier;

use super::min3_boot::transports::ServedTransport;

/// The four carriers a transport image can be assigned, with core's own word for each (its framing, never the
/// protocol of a transport that carries it): the word every printout, a claim's transport and the manifest's
/// `[package.metadata.busbar.carriers]` key name it by (`linked_gen.rs` `CARRIER_KEYS` holds the same words).
/// `CARRIER_STDIO` is core's own child-process path and `CARRIER_DEFAULT` means "the route's carrier": neither is
/// ever a slot of the table.
const CARRIERS: [(u32, &str); 4] = [
    (core_carrier::HTTP, "http"),
    (core_carrier::FRAMED_MESSAGES, "framed-messages"),
    (core_carrier::FRAMED_DUPLEX, "framed-duplex"),
    (CARRIER_DATAGRAM, "rtc"),
];

/// One carrier the build assigns, generated from `[package.metadata.busbar.carriers]` into `$OUT_DIR/linked.rs`
/// (`LINKED_CARRIERS`, `src/linked_gen.rs`): the carrier number and the admission of the linked row's own header,
/// which states the image's identity. The root's source names no plugin.
pub(crate) struct LinkedCarrier {
    pub(crate) carrier: u32,
    pub(crate) admit: fn() -> Result<
        busbar_plugin_loader::admit::Admitted,
        busbar_plugin_loader::refusal::Refusal,
    >,
}

/// One carrier the build assigns to a SEPARATELY INSTALLED transport image, generated from
/// `[package.metadata.busbar.installed-carriers]` into `$OUT_DIR/linked.rs` (`INSTALLED_CARRIERS`): the carrier number
/// and the identity of the image that carries it. The carrier has a supplier exactly when an admitted image of that
/// identity is installed (owner ruling: a former built-in transport is a separate plugin).
pub(crate) struct InstalledCarrier {
    pub(crate) carrier: u32,
    pub(crate) identity: &'static str,
}

/// Why a carrier number has no supplier. The number arrives in a plane's own record, so every value is checked
/// before it indexes anything; no value panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarrierRefused {
    /// `CARRIER_DEFAULT` reached the table: the route's carrier was not resolved first (a core fault).
    Unresolved,
    /// `CARRIER_STDIO` reached the table: the child-process carrier is core's, never a framer's (a core fault).
    Stdio,
    /// Not a carrier number at all (a plane fault: the exchange is refused and charged to the plane).
    OutOfRange(u32),
    /// A carrier this build assigns to no image. Configuration validation refuses a route that needs it, so at
    /// request time this is a core fault, never a fallback to another image.
    NoSupplier(u32),
}

impl std::fmt::Display for CarrierRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unresolved => f.write_str(
                "carrier 0 (the route's default) reached the carrier table unresolved: a core fault",
            ),
            Self::Stdio => f.write_str(
                "carrier 5 (a child process) is core's own carrier, never a transport's: a core fault",
            ),
            Self::OutOfRange(carrier) => {
                write!(f, "carrier {carrier} is not a carrier: the plane's exchange is refused")
            }
            Self::NoSupplier(carrier) => write!(
                f,
                "carrier `{}` has no supplying transport in this build",
                word(*carrier)
            ),
        }
    }
}

/// The table slot of a carrier number: the checked read every lookup goes through.
fn slot(carrier: u32) -> Result<usize, CarrierRefused> {
    match carrier {
        CARRIER_DEFAULT => Err(CarrierRefused::Unresolved),
        core_carrier::HTTP => Ok(0),
        core_carrier::FRAMED_MESSAGES => Ok(1),
        core_carrier::FRAMED_DUPLEX => Ok(2),
        CARRIER_DATAGRAM => Ok(3),
        CARRIER_STDIO => Err(CarrierRefused::Stdio),
        other => Err(CarrierRefused::OutOfRange(other)),
    }
}

fn word(carrier: u32) -> &'static str {
    CARRIERS
        .iter()
        .find(|(number, _)| *number == carrier)
        .map_or("?", |(_, word)| *word)
}

/// One supplier per carrier, indexed by carrier number minus one (`slot`). Built once at boot and held for the
/// process: transports are opened once, and a reload whose transport images or settings differ is refused
/// (`TransportSources::check`).
#[derive(Clone)]
pub(crate) struct Carriers<T> {
    slots: [Option<T>; 4],
}

impl<T> Carriers<T> {
    fn empty() -> Self {
        Self {
            slots: [None, None, None, None],
        }
    }

    /// The supplier of `carrier`, by a checked read: 0, the child-process carrier, a number out of range and an
    /// unassigned carrier are each refused.
    pub(crate) fn get(&self, carrier: u32) -> Result<&T, CarrierRefused> {
        self.slots
            .get(slot(carrier)?)
            .and_then(Option::as_ref)
            .ok_or(CarrierRefused::NoSupplier(carrier))
    }
}

impl Carriers<Arc<str>> {
    /// The table of image identities from (carrier, identity) pairs. Refused: a pair whose carrier is not one of
    /// the four, a carrier assigned twice, and one image under two carriers (an image frames one carrier: core
    /// cannot tell a framer which carrier a connection is for, and an instance has one client offer and one set
    /// of default head lines).
    fn of(
        pairs: impl IntoIterator<Item = Result<(u32, Arc<str>), String>>,
    ) -> Result<Self, String> {
        let mut table = Self::empty();
        for pair in pairs {
            let (carrier, identity) = pair?;
            let at = slot(carrier).map_err(|why| format!("an assigned carrier: {why}"))?;
            if let Some(held) = table.slots.get(at).and_then(Option::as_ref) {
                return Err(format!(
                    "carrier `{}` is assigned twice, to `{held}` and `{identity}`",
                    word(carrier)
                ));
            }
            if let Some(other) = table
                .slots
                .iter()
                .zip(CARRIERS)
                .find_map(|(held, (number, _))| {
                    held.as_ref()
                        .filter(|held| **held == identity)
                        .map(|_| number)
                })
            {
                return Err(format!(
                    "transport image `{identity}` is assigned two carriers, `{}` and `{}`: one image frames one \
                     carrier",
                    word(other),
                    word(carrier)
                ));
            }
            if let Some(entry) = table.slots.get_mut(at) {
                *entry = Some(identity);
            }
        }
        Ok(table)
    }

    /// Validation on DESCRIBED facts (nothing is opened: `--validate` opens nothing): every assigned image is an
    /// admitted transport with the carrier's role, the client role for every stream carrier and the datagram
    /// role for `CARRIER_DATAGRAM`. `described` answers an identity's kind and describe facts, `None` when it is
    /// not admitted.
    pub(crate) fn check(
        &self,
        described: impl Fn(&str) -> Option<(KindCode, u64)>,
    ) -> Result<(), String> {
        for (carrier, word) in CARRIERS {
            let Ok(identity) = self.get(carrier) else {
                continue;
            };
            let (kind, facts) = described(identity).ok_or_else(|| {
                format!("carrier `{word}`: its transport image `{identity}` is not admitted")
            })?;
            let role = if carrier == CARRIER_DATAGRAM {
                facts & FB_DATAGRAM != 0
            } else {
                facts & FB_CLIENT != 0 && facts & FB_DATAGRAM == 0
            };
            if kind != KindCode::Transport || !role {
                return Err(format!(
                    "carrier `{word}`: image `{identity}` is not a transport with the {} role",
                    if carrier == CARRIER_DATAGRAM {
                        "datagram"
                    } else {
                        "stream client"
                    }
                ));
            }
        }
        Ok(())
    }
}

/// The carrier a claim's transport word names: core's own word for it ([`CARRIERS`], compared case-insensitively).
/// The claims a build holds are core's own (the linked `claims` axis is retired), so no transport's protocol word
/// is a claim word; any other word names no carrier.
fn carrier_of_claim(word: &str) -> Option<u32> {
    CARRIERS
        .iter()
        .find(|(_, named)| named.eq_ignore_ascii_case(word))
        .map(|(carrier, _)| *carrier)
}

impl<T> Carriers<T> {
    /// Whether this table has a supplier for the carrier a claim's transport `word` names.
    pub(crate) fn serves_claim(&self, word: &str) -> bool {
        carrier_of_claim(word).is_some_and(|carrier| self.get(carrier).is_ok())
    }
}

/// THE CARRIER'S FRAMING AS ITS IMAGE DECLARES IT (transport 1.1 `D_MESSAGES`): the duplex carrier rides messages,
/// every other stream carrier a byte stream, so an image is offered a stream carrier only when its declaration
/// agrees. An image that declares no framing is never bridged onto the duplex carrier (fail closed: the
/// configuration, or the boot binding, is refused naming the carrier). The datagram carrier's role is its
/// `FB_DATAGRAM` fact ([`Carriers::check`]).
fn framing_agrees(carrier: u32, identity: &str, messages: bool) -> Result<(), String> {
    if carrier == CARRIER_DATAGRAM || messages == (carrier == core_carrier::FRAMED_DUPLEX) {
        return Ok(());
    }
    Err(format!(
        "carrier `{}`: transport image `{identity}` {} message framing (D_MESSAGES); the carrier is offered only \
         by an image whose declaration agrees",
        word(carrier),
        if messages {
            "declares"
        } else {
            "does not declare"
        }
    ))
}

/// [`framing_agrees`] for every assigned stream carrier, on what each assigned image declares (`messages` answers
/// an identity's `D_MESSAGES`, `None` when its declarations are not read here: [`Carriers::check`] already refused
/// an assigned image that is not admitted).
fn check_framing(
    carriers: &Carriers<Arc<str>>,
    messages: impl Fn(&str) -> Option<Result<bool, String>>,
) -> Result<(), String> {
    for (carrier, _) in CARRIERS {
        let Ok(identity) = carriers.get(carrier) else {
            continue;
        };
        if let Some(declared) = messages(identity).transpose()? {
            framing_agrees(carrier, identity, declared)?;
        }
    }
    Ok(())
}

/// The build's assignment: each generated row admitted (a read of its static header) for its identity.
pub(crate) fn assigned(rows: &[LinkedCarrier]) -> Result<Carriers<Arc<str>>, String> {
    assignment(rows, &[], |_| false)
}

/// The build's whole assignment for one deployment: each linked row admitted for its identity, and each separately
/// installed carrier whose image `installed` says the deployment has. An installed carrier whose image is absent has
/// no supplier (it is not a fault of the deployment until a route needs it). The refusals are [`Carriers::of`]'s.
pub(crate) fn assignment(
    linked: &[LinkedCarrier],
    installed: &[InstalledCarrier],
    present: impl Fn(&str) -> bool,
) -> Result<Carriers<Arc<str>>, String> {
    Carriers::of(
        linked
            .iter()
            .map(|row| {
                (row.admit)()
                    .map(|image| (row.carrier, Arc::from(image.identity())))
                    .map_err(|refusal| format!("an assigned carrier's image: {refusal}"))
            })
            .chain(
                installed
                    .iter()
                    .filter(|row| present(row.identity))
                    .map(|row| Ok((row.carrier, Arc::from(row.identity)))),
            ),
    )
}

/// Configuration validation (every config read: boot, reload, admin apply, `--validate`): the build's
/// assignment holds against these admitted images' described facts. An installed carrier's image, when admitted,
/// holds to the carrier's role as a linked one does.
pub(crate) fn validate(images: &busbar_plugin_loader::instance::Images) -> Result<(), String> {
    let carriers = assignment(
        crate::LINKED_CARRIERS,
        crate::INSTALLED_CARRIERS,
        |identity| images.described(identity).is_some(),
    )?;
    carriers.check(|identity| images.described(identity).map(|one| (one.kind, one.facts)))?;
    let declared = |identity: &str| {
        images.described(identity).map(|one| {
            let invalid = || format!("transport image `{identity}`: its declarations are invalid");
            let items = || one.items.iter().map(|(tag, body)| (*tag, body.as_slice()));
            let declares =
                busbar_ports::codec::transport::decode_declares(items()).map_err(|_| invalid())?;
            Ok((declares, declared_protocols(items()).ok_or_else(invalid)?))
        })
    };
    check_framing(&carriers, |identity| {
        declared(identity).map(|one| one.map(|(declares, _)| declares.messages))
    })?;
    install_schemes(&carriers, declared)
}

/// The protocol words a transport image's describe states (`D_PROTOCOL`, TEXT): the words a plane's `T_PROTOCOL`
/// names it by. `None` = one is not UTF-8.
fn declared_protocols<'a>(items: impl Iterator<Item = (u16, &'a [u8])>) -> Option<Box<[Box<str>]>> {
    items
        .filter(|(tag, _)| *tag == busbar_plugin_abi::transport::tag::D_PROTOCOL)
        .map(|(_, body)| std::str::from_utf8(body).ok().map(Box::from))
        .collect()
}

/// THE SCHEME TABLE FROM DECLARATIONS (BOUNDARY KA-F20, CC-50): each assigned carrier's transport states the
/// schemes it dials (`D_SCHEME`); the process table is built from those alone and installed once
/// (`busbar_kernel::config_validate::schemes::install`; a later read whose declarations differ is refused). A
/// carrier whose transport states no scheme and frames a byte stream rides another's stream scheme; a datagram
/// scheme is never a dial row. While no assigned transport states a scheme (images built before transport 1.1)
/// nothing is installed and the kernel's phase-1 bridge stays in force.
fn install_schemes(
    carriers: &Carriers<Arc<str>>,
    declares: impl Fn(&str) -> Option<Result<Declared, String>>,
) -> Result<(), String> {
    match declared_table(carriers, declares)? {
        Some(table) => busbar_kernel::config_validate::schemes::install(table),
        None => Ok(()),
    }
}

/// What one assigned transport declares of its wire, and the protocol words it is named by (`D_PROTOCOL`).
type Declared = (busbar_ports::transport::TransportDeclares, Box<[Box<str>]>);

/// The table [`install_schemes`] installs, built from the assigned carriers' declarations alone: their schemes,
/// and the protocol word each carrier's transport declares, so a plane's `T_PROTOCOL` picks the transport that
/// declares it (E01 phase 2: the word replaces the protocol carrier numbers). `None` = no assigned transport
/// states a scheme.
fn declared_table(
    carriers: &Carriers<Arc<str>>,
    declares: impl Fn(&str) -> Option<Result<Declared, String>>,
) -> Result<Option<busbar_kernel::config_validate::schemes::SchemeTable>, String> {
    use busbar_kernel::config_validate::schemes::{DeclaredCarrier, DeclaredScheme, SchemeTable};
    type Stated = (u32, Vec<DeclaredScheme>, bool, Box<[Box<str>]>);
    let mut stated: Vec<Stated> = Vec::new();
    for (carrier, _) in CARRIERS {
        let Ok(identity) = carriers.get(carrier) else {
            continue;
        };
        let Some((declared, protocols)) = declares(identity).transpose()? else {
            continue;
        };
        let rows = declared
            .schemes
            .iter()
            .filter(|one| !one.datagram)
            .map(|one| DeclaredScheme {
                scheme: one.scheme.clone(),
                secured: one.tls,
                default_port: one.default_port,
            })
            .collect();
        stated.push((carrier, rows, declared.messages, protocols));
    }
    if stated.iter().all(|(_, rows, _, _)| rows.is_empty()) {
        return Ok(None);
    }
    let declared: Vec<DeclaredCarrier<'_>> = stated
        .iter()
        .map(|(carrier, rows, messages, _)| DeclaredCarrier {
            carrier: *carrier,
            schemes: rows,
            rides_streams: rows.is_empty() && !*messages && *carrier != CARRIER_DATAGRAM,
            messages: *messages,
        })
        .collect();
    SchemeTable::from_declared(&declared)?
        .with_protocols(
            stated
                .iter()
                .map(|(carrier, _, _, protocols)| (*carrier, &**protocols)),
        )
        .map(Some)
}

/// `busbar --list-plugins`: each carrier and the image the build assigns it, the separately installed image that
/// carries it when installed, or `none`.
pub(crate) fn listing() -> Result<Vec<String>, String> {
    let carriers = assigned(crate::LINKED_CARRIERS)?;
    Ok(CARRIERS
        .iter()
        .map(|(carrier, word)| match carriers.get(*carrier) {
            Ok(identity) => format!("  {word:<10} {identity} (assigned by the build)"),
            Err(_) => match crate::INSTALLED_CARRIERS
                .iter()
                .find(|row| row.carrier == *carrier)
            {
                Some(row) => format!("  {word:<10} {} (when installed)", row.identity),
                None => format!("  {word:<10} none"),
            },
        })
        .collect())
}

/// The already admitted/opened transport table. Connections retain this immutable generation through
/// security preparation and any upgrade; publishing a new table cannot change their selected instance.
#[derive(Clone)]
pub(crate) struct NativeFramers {
    served: Arc<[ServedTransport]>,
    /// Each carrier's supplier, as its index into `served`: a lookup borrows from the generation the
    /// connection already holds, with no reference count taken per exchange.
    carriers: Carriers<usize>,
}

impl NativeFramers {
    /// Consume the boot's complete transport table after its protocol declarations were validated.
    pub(crate) fn new(served: Vec<ServedTransport>) -> Self {
        Self {
            served: served.into(),
            carriers: Carriers::empty(),
        }
    }

    /// Bind each assigned carrier to its opened instance (named by the image identity). An assigned image with
    /// no opened instance, or whose declared framing does not agree with its carrier ([`framing_agrees`]),
    /// refuses the boot: the carrier is never offered on a framing the image did not declare.
    pub(crate) fn carrying(mut self, assigned: &Carriers<Arc<str>>) -> Result<Self, String> {
        for (carrier, word) in CARRIERS {
            let Ok(identity) = assigned.get(carrier) else {
                continue;
            };
            let index = self
                .served
                .iter()
                .position(|one| one.instance == *identity)
                .ok_or_else(|| {
                    format!(
                        "carrier `{word}`: its transport image `{identity}` has no opened instance"
                    )
                })?;
            if let Some(one) = self.served.get(index) {
                framing_agrees(carrier, identity, one.port.messages())?;
            }
            let at = slot(carrier).map_err(|why| why.to_string())?;
            if let Some(entry) = self.carriers.slots.get_mut(at) {
                *entry = Some(index);
            }
        }
        Ok(self)
    }

    /// [`Self::carrying`] the build's whole assignment: the linked rows, and each separately installed carrier whose
    /// image this generation opened.
    pub(crate) fn carrying_assigned(self) -> Result<Self, String> {
        let assigned = assignment(
            crate::LINKED_CARRIERS,
            crate::INSTALLED_CARRIERS,
            |identity| self.served.iter().any(|one| &*one.instance == identity),
        )?;
        self.carrying(&assigned)
    }

    /// The instance that carries `carrier`, borrowed from this generation. The number is untrusted (it comes from
    /// a plane's record): 0, the child-process carrier, a number out of range and an unassigned carrier are refused.
    pub(crate) fn for_carrier(&self, carrier: u32) -> Result<&ServedTransport, CarrierRefused> {
        self.served
            .get(*self.carriers.get(carrier)?)
            .ok_or(CarrierRefused::NoSupplier(carrier))
    }

    /// The connector's view of the assignment: each assigned carrier's instance and port (two reference counts
    /// each, once at boot), and its framing exactly as the image declares it: whether it frames messages
    /// (`D_MESSAGES`) and the head fields it writes itself on its opening (`D_OWNED_HEAD`). Core adds no head
    /// field of its own for any carrier. `limits.stream_stall_ms` has no transport section to come from, so the
    /// kind's default holds (`None`), as for the listeners.
    pub(crate) fn native_carriers(&self) -> Vec<busbar_core_connector::native_dial::NativeCarrier> {
        CARRIERS
            .iter()
            .filter_map(|(carrier, _)| {
                self.for_carrier(*carrier).ok().map(|one| {
                    busbar_core_connector::native_dial::NativeCarrier {
                        instance: Arc::clone(&one.instance),
                        port: Arc::clone(&one.port),
                        carrier: *carrier,
                        stall_ms: None,
                        messages: one.port.messages(),
                        owned_head: Arc::from(one.port.owned_head()),
                    }
                })
            })
            .collect()
    }

    /// The boot's one line stating the assignment: each carrier's instance, or `none`.
    pub(crate) fn carrier_line(&self) -> String {
        let each: Vec<String> = CARRIERS
            .iter()
            .map(|(carrier, word)| {
                let supplier = self
                    .for_carrier(*carrier)
                    .map_or("none", |one| &*one.instance);
                format!("{word}={supplier}")
            })
            .collect();
        format!(
            "outbound carriers (assigned by the build): {}",
            each.join(" ")
        )
    }

    /// The admitted instance a ROUTE_UPGRADE connection is handed to: the one declaring an HTTP upgrade word
    /// (D_UPGRADE_WORD), if any. A listener hands an upgraded connection to one instance, so two admitted
    /// instances that both take upgrades refuse the candidate, naming both.
    pub(crate) fn for_upgrade(&self) -> Result<Option<ServedTransport>, String> {
        let mut takers = self
            .served
            .iter()
            .filter(|one| !one.port.upgrade_words().is_empty());
        let one = takers.next();
        if let (Some(one), Some(other)) = (one, takers.next()) {
            return Err(format!(
                "transport instances `{}` and `{}` both declare an upgrade word: a listener hands an upgraded \
                 connection to one instance; remove one of the two images",
                one.instance, other.instance
            ));
        }
        Ok(one.cloned())
    }

    /// Exactly one instance explicitly declares this configuration slot. Image names, ALPN and
    /// upgrade protocols are never fallback selectors. Unknown declarations create no listeners.
    pub(crate) fn for_slot(&self, slot: &str) -> Result<ServedTransport, String> {
        let mut suppliers = self.served.iter().filter(|one| {
            one.port
                .listener_slots()
                .iter()
                .any(|declared| declared.as_ref() == slot)
        });
        let one = suppliers.next().ok_or_else(|| {
            format!("{slot}: no native transport declares this initial listener slot")
        })?;
        if let Some(other) = suppliers.next() {
            return Err(format!(
                "{slot}: native transport instances `{}` and `{}` both declare this initial listener slot",
                one.instance, other.instance
            ));
        }
        if one.port.facts() & FB_SERVER == 0 || one.port.facts() & FB_DATAGRAM != 0 {
            return Err(format!(
                "{slot}: native transport `{}` is not an accepting stream framer",
                one.instance
            ));
        }
        Ok(one.clone())
    }
}

#[cfg(test)]
#[path = "tests/min3_framers.rs"]
mod tests;
