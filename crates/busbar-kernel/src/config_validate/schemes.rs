// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The scheme table: which carrier a destination URL's scheme is dialled over, BUILT FROM WHAT THE ADMITTED
//! TRANSPORTS DECLARE (transport kind 2.1 `D_SCHEME`: the scheme, whether it is secured, its default port).
//!
//! Core holds no scheme of its own. The root reads each assigned carrier's transport declarations once, at the
//! first configuration read, and [`install`]s the table for the process (a reload whose transports differ is
//! refused by the root). A row says whether the scheme is secured, its default port, the carrier
//! `CARRIER_DEFAULT` means for it (the carrier whose transport declared it), and the carriers a plane may name
//! explicitly instead: the declaring carrier, and for a stream scheme every carrier whose transport declares no
//! scheme of its own and frames its protocol over another's stream ([`DeclaredCarrier::rides_streams`]). Any
//! other scheme has no row and is refused. A datagram path has no destination URL (an association is reached
//! through its rendezvous) and a child process is `upstreams.<name>.command`: neither is a row.
//!
//! The carrier numbers are `busbar_plugin_abi::plane`'s; the number a row resolves to is what `Carriers::get` in
//! the root takes.
//!
//! The same table answers which carrier a plane's exchange rides when the plane names a PROTOCOL WORD instead of
//! a carrier number (plane `T_PROTOCOL` with `CARRIER_DEFAULT`, E01): the carrier whose transport declares that
//! word (transport `D_PROTOCOL`, [`SchemeTable::with_protocols`]). Core holds no protocol word of its own either.

use std::sync::{Arc, OnceLock};

use busbar_plugin_abi::plane::CARRIER_DEFAULT;

/// The carrier of an exchange whose plane named a protocol word (`T_PROTOCOL`) no assigned transport declares
/// ([`carrier_of_protocol`]): no transport carries it, so the exchange is never dialled (fail closed), exactly as
/// an exchange on a carrier no transport supplies is not. It is never a slot of the root's carrier table.
pub const UNCARRIED: u32 = u32::MAX;

/// One scheme a transport declares (`D_SCHEME`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredScheme {
    /// The scheme word, compared without case.
    pub scheme: Box<str>,
    /// The destination is secured (TLS) from its first byte (`SCH_TLS`).
    pub secured: bool,
    /// The port a destination without an explicit one is dialled on.
    pub default_port: u16,
}

/// One assigned carrier and what its transport declares.
#[derive(Debug, Clone, Copy)]
pub struct DeclaredCarrier<'a> {
    /// The carrier number the build assigned the transport.
    pub carrier: u32,
    /// The schemes it dials (its `D_SCHEME` items).
    pub schemes: &'a [DeclaredScheme],
    /// The transport declares no scheme of its own and frames a protocol over another carrier's stream
    /// destination: a plane may name it explicitly for any stream scheme whose own carrier frames bytes.
    pub rides_streams: bool,
    /// The transport frames messages (`D_MESSAGES`): its scheme carries no other carrier.
    pub messages: bool,
}

/// One row of the table, for a scheme that has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialScheme {
    /// Whether the destination is secured (TLS). Intent, as `ProviderDestination::secure` is.
    pub secured: bool,
    /// The port a destination without an explicit one is dialled on.
    pub default_port: u16,
    /// The scheme word as declared (lower case).
    word: Arc<str>,
    /// The carrier `CARRIER_DEFAULT` means for this scheme.
    default_carrier: u32,
    /// The carriers a plane may name explicitly for this scheme (always includes the default).
    allowed: Arc<[u32]>,
}

/// Why a destination or an explicit carrier choice is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemeRefused {
    /// The destination has no `scheme://` part. `accepted` = the table's schemes, for the text.
    Missing { accepted: Arc<str> },
    /// The scheme has no row: no admitted transport declares it.
    Unknown { scheme: String, accepted: Arc<str> },
    /// A plane named a carrier this scheme does not allow (a plane fault, refused at the exchange).
    CarrierNotAllowed {
        /// The scheme, lower case.
        scheme: Arc<str>,
        /// The carrier number the plane named.
        carrier: u32,
    },
}

impl std::fmt::Display for SchemeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing { accepted } => write!(
                f,
                "the destination has no scheme: it must begin with one of {accepted}"
            ),
            Self::Unknown { scheme, accepted } => write!(
                f,
                "scheme `{scheme}` is not one core dials: the accepted schemes are {accepted}"
            ),
            Self::CarrierNotAllowed { scheme, carrier } => write!(
                f,
                "carrier {carrier} cannot carry a `{scheme}` destination: the plane's exchange is refused"
            ),
        }
    }
}

/// The table: one row per declared scheme, in declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeTable {
    rows: Vec<DialScheme>,
    /// The accepted schemes as the refusal text names them (`` `a`, `b` and `c` ``; "no scheme" when empty).
    accepted: Arc<str>,
    /// The protocol words the assigned transports declare (`D_PROTOCOL`, lower case), each with the carrier of
    /// the transport that declares it ([`Self::with_protocols`]).
    protocols: Vec<(Arc<str>, u32)>,
    /// The carrier whose transport frames messages (`D_MESSAGES`), when one is assigned.
    message_carrier: Option<u32>,
}

/// A scheme word a transport may declare: `[a-z][a-z0-9+.-]{0,31}` (RFC 3986 section 3.1, lower case).
fn valid_word(word: &str) -> bool {
    let mut bytes = word.bytes();
    word.len() <= 32
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
        })
}

impl SchemeTable {
    /// The table from the assigned carriers' declarations. Refused: a scheme word that is not one, a default port
    /// of 0, a carrier of `CARRIER_DEFAULT`, and one scheme declared twice (by one transport or by two: a scheme
    /// is dialled by exactly one carrier, never a choice made at request time).
    ///
    /// # Errors
    /// The refusal, naming the scheme or the carrier.
    pub fn from_declared(carriers: &[DeclaredCarrier<'_>]) -> Result<Self, String> {
        let riders: Vec<u32> = carriers
            .iter()
            .filter(|one| one.rides_streams && one.schemes.is_empty() && !one.messages)
            .map(|one| one.carrier)
            .collect();
        let mut rows: Vec<DialScheme> = Vec::new();
        for one in carriers {
            if one.carrier == CARRIER_DEFAULT {
                return Err("a carrier of number 0 cannot declare a scheme".to_owned());
            }
            for declared in one.schemes {
                let word = declared.scheme.to_ascii_lowercase();
                if !valid_word(&word) {
                    return Err(format!(
                        "carrier {}: `{}` is not a scheme word",
                        one.carrier, declared.scheme
                    ));
                }
                if declared.default_port == 0 {
                    return Err(format!("scheme `{word}`: a default port of 0"));
                }
                if let Some(held) = rows.iter().find(|row| *row.word == *word) {
                    return Err(format!(
                        "scheme `{word}` is declared by carrier {} and carrier {}: one scheme, one carrier",
                        held.default_carrier, one.carrier
                    ));
                }
                let mut allowed = vec![one.carrier];
                if !one.messages {
                    allowed.extend(riders.iter().copied().filter(|rider| *rider != one.carrier));
                }
                rows.push(DialScheme {
                    secured: declared.secured,
                    default_port: declared.default_port,
                    word: Arc::from(word),
                    default_carrier: one.carrier,
                    allowed: Arc::from(allowed),
                });
            }
        }
        let accepted = match rows.as_slice() {
            [] => "no scheme (no admitted transport declares one)".to_owned(),
            [one] => format!("`{}`", one.word),
            [init @ .., last] => format!(
                "{} and `{}`",
                init.iter()
                    .map(|row| format!("`{}`", row.word))
                    .collect::<Vec<_>>()
                    .join(", "),
                last.word
            ),
        };
        Ok(Self {
            rows,
            accepted: Arc::from(accepted),
            protocols: Vec::new(),
            message_carrier: carriers
                .iter()
                .find(|one| one.messages)
                .map(|one| one.carrier),
        })
    }

    /// This table with the protocol words each assigned carrier's transport declares (its `D_PROTOCOL` items):
    /// the words a plane's `T_PROTOCOL` names, so the transport an exchange rides is picked by what the transports
    /// declare and never by a word of core's. Words compare without case. A declared word that is not a protocol
    /// word a plane can state (`[a-z][a-z0-9+.-]{0,31}`) can never be named and is no row. Refused: a carrier of
    /// `CARRIER_DEFAULT`, and one word declared by two carriers (one word, one transport: never a choice made at
    /// request time).
    ///
    /// # Errors
    /// The refusal, naming the word or the carrier.
    pub fn with_protocols<'w>(
        mut self,
        declared: impl IntoIterator<Item = (u32, &'w [Box<str>])>,
    ) -> Result<Self, String> {
        for (carrier, words) in declared {
            if carrier == CARRIER_DEFAULT {
                return Err("a carrier of number 0 cannot declare a protocol".to_owned());
            }
            for word in words {
                let word = word.to_ascii_lowercase();
                if !valid_word(&word) {
                    continue;
                }
                match self.protocols.iter().find(|(held, _)| **held == *word) {
                    Some((_, held)) if *held == carrier => {}
                    Some((_, held)) => {
                        return Err(format!(
                            "protocol `{word}` is declared by carrier {held} and carrier {carrier}: one protocol, \
                             one transport"
                        ));
                    }
                    None => self.protocols.push((Arc::from(word), carrier)),
                }
            }
        }
        Ok(self)
    }

    /// The carrier whose transport declares protocol `word` (a plane's `T_PROTOCOL`), compared without case;
    /// `None` = no assigned transport declares it.
    #[must_use]
    pub fn carrier_of_protocol(&self, word: &str) -> Option<u32> {
        self.protocols
            .iter()
            .find(|(held, _)| word.eq_ignore_ascii_case(held))
            .map(|(_, carrier)| *carrier)
    }

    /// The row for a scheme word, or the refusal. Schemes compare case-insensitively (the same rule as an
    /// `upstreams.<name>.url`), so an existing configuration's `HTTPS://` is not refused for its spelling.
    ///
    /// # Errors
    /// [`SchemeRefused::Unknown`].
    pub fn dial_scheme(&self, scheme: &str) -> Result<DialScheme, SchemeRefused> {
        self.rows
            .iter()
            .find(|row| scheme.eq_ignore_ascii_case(&row.word))
            .cloned()
            .ok_or_else(|| SchemeRefused::Unknown {
                scheme: scheme.to_owned(),
                accepted: Arc::clone(&self.accepted),
            })
    }

    /// The row for a destination URL: its scheme is the text before the first `://`.
    ///
    /// # Errors
    /// [`SchemeRefused::Missing`] or [`SchemeRefused::Unknown`].
    pub fn dial_scheme_of_url(&self, url: &str) -> Result<DialScheme, SchemeRefused> {
        let (scheme, _) = url
            .split_once("://")
            .ok_or_else(|| SchemeRefused::Missing {
                accepted: Arc::clone(&self.accepted),
            })?;
        self.dial_scheme(scheme)
    }

    /// The carrier whose assigned transport frames messages (`D_MESSAGES`), by this table; `None` when none does.
    #[must_use]
    pub fn message_carrier(&self) -> Option<u32> {
        self.message_carrier
    }

    /// The same destination spelled in the scheme whose own carrier is `carrier` and that is secured as the
    /// URL's own scheme is, the authority, path and query kept as written: the base URL a member's request on
    /// `carrier` dials. `None` = the URL's scheme already is one of `carrier`'s, or names no row, or `carrier`
    /// declares no scheme secured alike.
    #[must_use]
    pub fn spelled_for(&self, url: &str, carrier: u32) -> Option<String> {
        let (scheme, rest) = url.split_once("://")?;
        let row = self.dial_scheme(scheme).ok()?;
        if row.default_carrier == carrier {
            return None;
        }
        let spelled = self
            .rows
            .iter()
            .find(|other| other.default_carrier == carrier && other.secured == row.secured)?;
        Some(format!("{}://{rest}", spelled.word))
    }
}

impl DialScheme {
    /// The carrier for a plane's choice: `CARRIER_DEFAULT` resolves to this scheme's default, an explicit carrier
    /// must be one the scheme allows. The result is never 0, so it is safe to hand to `Carriers::get`.
    ///
    /// # Errors
    /// [`SchemeRefused::CarrierNotAllowed`].
    pub fn carrier(&self, named: u32) -> Result<u32, SchemeRefused> {
        if named == CARRIER_DEFAULT {
            return Ok(self.default_carrier);
        }
        if self.allowed.contains(&named) {
            return Ok(named);
        }
        Err(SchemeRefused::CarrierNotAllowed {
            scheme: Arc::clone(&self.word),
            carrier: named,
        })
    }

    /// The scheme word (lower case).
    #[must_use]
    pub fn word(&self) -> &str {
        &self.word
    }
}

/// The process's table, installed once by the root from the admitted transports' declarations.
static INSTALLED: OnceLock<SchemeTable> = OnceLock::new();

/// Install the process's table (the root, at the first configuration read). A second install of the same table
/// is accepted; a different one is refused (transports are fixed for the process).
///
/// # Errors
/// The table already installed differs.
pub fn install(table: SchemeTable) -> Result<(), String> {
    let Err(candidate) = INSTALLED.set(table) else {
        return Ok(());
    };
    if INSTALLED.get() == Some(&candidate) {
        Ok(())
    } else {
        Err(
            "the scheme table is fixed for the process: the transports' declared schemes changed"
                .to_owned(),
        )
    }
}

/// The process's table: the installed one; until the root installs it, the PHASE-1 BRIDGE (ARCH-E12): the
/// schemes the distribution's carriers declared before the transport kind 2.1 stated them itself (`D_SCHEME`).
/// The bridge goes once the root installs at every boot (NEEDS: E01 port accessors, E15 boot order).
fn table() -> &'static SchemeTable {
    static BRIDGE: OnceLock<SchemeTable> = OnceLock::new();
    INSTALLED
        .get()
        .unwrap_or_else(|| BRIDGE.get_or_init(bridge))
}

/// The phase-1 bridge rows (see [`table`]): the http carrier declares `http` and `https`, the upgraded message
/// carrier `ws` and `wss`, and the stream-riding carrier none.
fn bridge() -> SchemeTable {
    use busbar_ports::plane::core_carrier;
    let row = |scheme: &str, secured: bool, default_port: u16| DeclaredScheme {
        scheme: Box::from(scheme),
        secured,
        default_port,
    };
    let stream = [row("http", false, 80), row("https", true, 443)];
    let messages = [row("ws", false, 80), row("wss", true, 443)];
    let declared = [
        DeclaredCarrier {
            carrier: core_carrier::HTTP,
            schemes: &stream,
            rides_streams: false,
            messages: false,
        },
        DeclaredCarrier {
            carrier: core_carrier::FRAMED_MESSAGES,
            schemes: &[],
            rides_streams: true,
            messages: false,
        },
        DeclaredCarrier {
            carrier: core_carrier::FRAMED_DUPLEX,
            schemes: &messages,
            rides_streams: false,
            messages: true,
        },
    ];
    SchemeTable::from_declared(&declared).unwrap_or_else(|_| SchemeTable {
        rows: Vec::new(),
        accepted: Arc::from("no scheme"),
        protocols: Vec::new(),
        message_carrier: None,
    })
}

/// The process table's row for a scheme word ([`SchemeTable::dial_scheme`]).
///
/// # Errors
/// [`SchemeRefused::Unknown`].
pub fn dial_scheme(scheme: &str) -> Result<DialScheme, SchemeRefused> {
    table().dial_scheme(scheme)
}

/// The process table's row for a destination URL ([`SchemeTable::dial_scheme_of_url`]).
///
/// # Errors
/// [`SchemeRefused::Missing`] or [`SchemeRefused::Unknown`].
pub fn dial_scheme_of_url(url: &str) -> Result<DialScheme, SchemeRefused> {
    table().dial_scheme_of_url(url)
}

/// The carrier a plane's exchange rides when the plane states `T_PROTOCOL` `word` (with `CARRIER_DEFAULT`): the
/// carrier whose assigned transport declares the word, by the process table; [`UNCARRIED`] when none does. The
/// phase-1 bridge names no protocol, so until the root installs the declared table every word is uncarried.
#[must_use]
pub fn carrier_of_protocol(word: &str) -> u32 {
    table().carrier_of_protocol(word).unwrap_or(UNCARRIED)
}

/// The carrier whose assigned transport frames messages (`D_MESSAGES`), by the process table.
#[must_use]
pub fn message_carrier() -> Option<u32> {
    table().message_carrier()
}

/// The same destination spelled for the carrier whose transport frames messages (`D_MESSAGES`), by the process
/// table ([`SchemeTable::spelled_for`]); `None` when no transport frames messages.
#[must_use]
pub fn message_spelling(url: &str) -> Option<String> {
    table().spelled_for(url, table().message_carrier()?)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/schemes_tests.rs"]
mod tests;
