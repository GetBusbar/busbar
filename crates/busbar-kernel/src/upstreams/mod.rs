// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Configured upstreams: where each is, how its peer is authenticated, its outbound binding (IF §12.1).
//!
//! The types below are frozen (IF r35). [`UpstreamDef::from_config`] types one `upstreams.<name>` entry over the
//! `auth` and `upstream_credentials` keys the config grammar parsed ([`crate::config::min3::UpstreamCfg`]), and
//! [`ConfiguredUpstreams`] is the table every consumer reads through [`Upstreams`]. There is no egress judge here:
//! the connector's destination guard is it (§12.1).

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/connection_acceptance.rs"]
mod connection_acceptance;
mod declared;
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod declared_tests;
mod entry;
mod table;
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests;

pub use declared::{
    core_field_paths, core_secret_paths, declared, declared_with_library, Declared, DeclaredAuth,
};
pub use entry::{implicit_instance, DEFAULT_IDLE_S, MAX_NAME};
pub use table::ConfiguredUpstreams;

/// A configured upstream (operator vocabulary: `upstreams.<name>`; `Target::upstream` names it). Holds what a
/// plane used to keep in its own config: where it is, how its peer is authenticated, which client identity core
/// presents, and (stdio) the command core runs. Filled at boot from core config; a 1.5.x plane member that named its own upstream (url, TLS pins, client
/// identity, stdio command) arrives here as a CORE_CFG(UPSTREAM) fragment from that
/// plane's own `migrate` (§12.10), never from a core table that knows the plane.
#[derive(Clone)]
pub struct UpstreamDef {
    pub name: Box<str>,
    /// Core-owned selected-rate label, retained independently of plane normalization.
    pub resource: Option<Box<str>>,
    /// Private-address authority for this registration only; metadata and TLS policy still apply.
    pub allow_private: bool,
    pub url: Option<Box<str>>,
    /// CARRIER_STDIO: argv and env (env values may be secret references, resolved through custody at spawn).
    pub command: Option<StdioCommand>,
    pub tls: UpstreamTls,
    /// Round 21: the outbound binding OUTBOUND_DEFAULT uses for this upstream (§12.18 upstream bindings).
    /// None = no credential (round 22: and the upstream is never caller-mode).
    pub auth: Option<UpstreamAuth>,
    /// The connection's own `insecure_transport` (its library entry's `providers.<name>.insecure_transport`, or the
    /// inline registration's), as the operator's document states it: what every dial to this connection is judged
    /// by ([`Self::accept_or`]). `None` = the connection states none, and its plane section's acceptance judges it.
    /// Core's alone: never in a plane's bag.
    pub insecure_transport: Option<crate::config::min3::InsecureTransport>,
}

impl UpstreamDef {
    /// The acceptance a dial to this connection is judged by: its own, else `plane` (its plane section's
    /// `insecure_transport.accept`, `Accept::default()` = verified TLS only). One connection's acceptance never
    /// reaches another connection's dial.
    #[must_use]
    pub fn accept_or(
        &self,
        plane: busbar_plugin_sdk::host_side::caller::Accept,
    ) -> busbar_plugin_sdk::host_side::caller::Accept {
        self.insecure_transport
            .as_ref()
            .map_or(plane, |own| own.accept)
    }
}

/// The load-time record of one registration connection that states its own acceptance (`path` = the
/// registration's `<instance>:<name>`; a `providers.<name>` entry is announced once by
/// [`crate::config::min3::announce_instances`] as `provider:<name>:accept=<words>`): the BUSBAR-3162 line and one `config.insecure_transport_accepted` audit row,
/// as the listeners and the plane seats write theirs (TRANSPORT-SECURITY-POLICY §4 "Visibility"). The row names the
/// connection and the accepted words, never its URL; an empty acceptance writes nothing.
pub fn audit_connection_acceptance(path: &str, accepted: &crate::config::min3::InsecureTransport) {
    let words = accepted.accept_words();
    if words.is_empty() {
        return;
    }
    crate::audit_ring::AUDIT.record_by(
        crate::config::listener_acceptance::INSECURE_ACCEPTED,
        &format!("connection:{path}:accept={}", words.join(",")),
        crate::audit_ring::OUTCOME_APPLIED,
        "system",
    );
    tracing::warn!(
        "BUSBAR-3162: {path} runs with insecure_transport: accept [{}]. Anything sent to it, credentials \
         included, can be read and altered by anyone who can intercept the network path; a credential is sent \
         in clear to a loopback address only. Reason: \"{}\". Remove {path}.insecure_transport once the server \
         offers verifiable TLS.",
        words.join(", "),
        accepted.reason
    );
}
/// Round 21 (K1 parses, K6 resolves at config load, before 2c opens auth instances). `instance` = the auth
/// instance's configured name: the operator's `upstreams.<name>.auth: <instance>`, or the implicit
/// `auth.upstream-<name>-outbound` K6 builds from a core-vocabulary form (§12.18). `cache_max_s` caps the
/// CredKey cache entry for this upstream below the plugin's F_CACHE_S (a plane-stated credential lifetime, rounded up to whole
/// seconds); None = the plugin's F_CACHE_S alone. `connect_callback` = the path of the `connection` form's
/// `redirect_uri`, on which K10 serves the caller-connection callback (§12.12); None for every other form.
/// Round 22, derived by K6 from the binding's style flags (`Registry::style_flags`, D_STYLE_FLAGS), never from
/// the plane: `caller` = the style declared STYLE_CALLER (every exchange presents the verified caller's own grant,
/// O_CALLER_GRANT; none held = R_CONNECT_REQUIRED); `scoped` = the style declared STYLE_SCOPE (core passes the
/// plane's UP_SCOPE as O_SCOPE and keys `CredKey.scope` by it; otherwise UP_SCOPE is dropped and the key's scope
/// is zero). Round 24: `per_request` = the style declared STYLE_PER_REQUEST (its credential is bound to one
/// request, e.g. a request signature or a header read per call; §12.2 rule 5), likewise derived, never inferred
/// from an answer's F_CACHE_S.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamAuth {
    pub instance: Box<str>,
    pub cache_max_s: Option<u32>,
    pub connect_callback: Option<Box<str>>,
    pub caller: bool,
    pub scoped: bool,
    pub per_request: bool,
    /// STYLE_FRAME: a held member exchange carries a per-attempt auth chain.
    pub framed: bool,
    /// STYLE_CALLER | STYLE_CHALLENGE (auth revision 2, IF §12.12 C1-C6): connect after the member's challenge.
    /// A caller with no grant makes one uncredentialed first-contact attempt, the member's F_MEMBER_REFUSAL
    /// mints the connect URL with it and BEGIN is handed L_CHALLENGE and L_PRIOR_GRANT. Never true without
    /// `caller`.
    pub challenge: bool,
}
/// Round 6: `cwd` = the child's working directory (absolute, no NUL; None = inherit busbar's, exactly what 1.5.5
/// does for a member with no `cwd:`; a plane's `migrate` copies a member's `cwd:` into this field verbatim); `pin` = how the operator authenticated this program
/// (a plane's former `pin`, moved to core with the command). `ProgramPin::LocalProgram` requires `cwd` to be
/// Some and `key == argv[0]`, both absolute (the 1.5.5 local-program pin rules, enforced by core at config
/// load); `ProgramPin::Unpinned` = no approval claim.
#[derive(Clone)]
pub struct StdioCommand {
    pub argv: Vec<Box<str>>,
    pub env: Vec<(Box<str>, busbar_contract::secret_ref::SecretRef)>,
    pub cwd: Option<Box<str>>,
    pub pin: ProgramPin,
    pub idle_s: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgramPin {
    Unpinned,
    LocalProgram { key: Box<str> },
}
/// pin_spki = SHA-256 of acceptable SubjectPublicKeyInfo DER (any match passes; empty = no pin): checked by the
/// connector after the handshake and before any request byte, mismatch (or a certificate that does not name the host, or chains to no root it trusts) =
/// the attempt is refused not trusted, never charged to the breaker, and an exhausted walk answers R_NOT_TRUSTED;
/// it is recorded once as the connector's `egress.tls_verification_failed` audit row (BUSBAR-5047),
/// logged `upstream_untrusted` and counted on `busbar_upstream_untrusted_total`. client_identity = a secret holding a PEM cert chain + key, presented as
/// the TLS client certificate. trust = an operator CA added to the roots for this upstream only.
#[derive(Clone)]
pub struct UpstreamTls {
    pub pin_spki: Vec<[u8; 32]>,
    pub client_identity: Option<busbar_contract::secret_ref::SecretRef>,
    pub trust: Option<std::sync::Arc<crate::plugin_config::TrustAnchor>>,
}
pub trait Upstreams: Send + Sync + 'static {
    fn get(&self, name: &str) -> Option<std::sync::Arc<UpstreamDef>>;

    /// The configured destination and its resolved backend protocol word, if the registration supplies one.
    fn registration(&self, name: &str) -> Option<(std::sync::Arc<UpstreamDef>, Option<&str>)> {
        self.get(name).map(|definition| (definition, None))
    }
}
