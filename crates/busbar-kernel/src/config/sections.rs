// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

use busbar_kernel_ledger::cost::UnitRate;

use super::limits::default_usage_flush_interval_ms;

pub use busbar_contract::conn::inbound::TlsCfg;

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";

pub const DEFAULT_ADMIN_LISTEN_ADDR: &str = "127.0.0.1:8081";

/// Operator-owned security controls (config.yaml `security:` block).
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct SecurityCfg {
    /// Additional hosts/IPs APPENDED to the hardcoded cloud-metadata denylist. A provider `base_url`
    /// resolving to any of these is rejected at boot (unless carved out by an allow-override),
    /// exactly like the built-in metadata endpoints. This is the answer to "an unknown cloud's
    /// metadata IP/hostname is not in the built-in list" — add it here. Entries may be IP literals
    /// (matched against the resolved host, including the obfuscation-decoded forms) or DNS hostnames
    /// (matched case-insensitively, trailing dot stripped). Default empty.
    #[serde(default)]
    pub blocked_metadata_hosts: Vec<String>,
    /// Global SURGICAL allow-override: hosts/IPs to UNBLOCK from the cloud-metadata denylist for ALL
    /// providers. Carves a single exception out of the denylist everywhere (the everywhere-scoped
    /// twin of per-provider `allow_metadata_hosts`). An IP entry also unblocks its obfuscated
    /// spellings, mirroring how a block entry blocks all spellings. Default empty.
    #[serde(default)]
    pub allow_metadata_hosts: Vec<String>,
    /// Nuclear override: when true the cloud-metadata SSRF guard is FULLY DISABLED for every provider
    /// (every metadata/IMDS endpoint becomes reachable). Logs a startup WARNING. Default false.
    #[serde(default)]
    pub allow_all_metadata: bool,
}

/// The top-level `store:` block: the durable store as `{ module, settings }` - the same
/// module/settings shape as every other plugin instance. `settings` is the store module's OWN
/// config, passed through verbatim (each store module declares and judges its own keys).
/// Optional and literal (UD-09): a config with no `store:` block has no store and boots without
/// one; each feature that keeps records is then refused by name
/// (`config_validate::storeless_refusals`), and no linked row stands in as a default.
///
/// Read as the map form or the positional `[module, settings]` ([`positional`]); `insecure_transport`
/// is only ever a key beside `module` (TRANSPORT-SECURITY-POLICY §4), never a third position.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
#[serde(remote = "Self")]
pub struct StoreCfg {
    /// The store module, by plugin ALIAS or CANONICAL NAME: a linked row's name opens in process; any
    /// other name is a STORE PLUGIN resolved from the `plugins.*` registry - the shipped first-party
    /// stores (canonically `busbar-store-<x>-plugin`) or a third-party store by its manifest name -
    /// and REQUIRES `plugins.enabled: true`; anything else is a boot error naming the flag. Omitted,
    /// it is empty, which `--validate` refuses as 1.5.5 refused an empty one.
    #[serde(default)]
    pub module: String,

    /// The module's own opaque settings, passed through verbatim as its config JSON.
    #[serde(default)]
    pub settings: busbar_contract::plugin_settings::Settings,
    /// `insecure_transport` beside `module` (TRANSPORT-SECURITY-POLICY §4), as written: parsed
    /// and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub insecure_transport: Option<busbar_contract::yaml::Value>,
}
impl StoreCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize> {
            module: &'a String,
            settings: F0,
            #[serde(skip_serializing_if = "Option::is_none")]
            insecure_transport: Option<&'a busbar_contract::yaml::Value>,
        }
        View {
            module: &self.module,
            settings: self.settings.authoring(seal),
            insecure_transport: self.insecure_transport.as_ref(),
        }
    }
}

/// The refusal of a step that opens the configured store when the config names none. Config is literal
/// (UD-09, owner; RULES D12, G): a config with no `store:` block has no store and boots without one,
/// so only a caller that must open a store reaches this. A 1.5.5 config with no block ran on the store
/// built into 1.5.5, and the one-time upgrade writes that block (`store: { module: memory }`) into it.
pub fn store_required() -> String {
    "this config names no `store:`, so there is no store to open; add a `store:` block with the \
     Store module and its settings"
        .into()
}

/// The positional reading [`StoreCfg`] and [`SecretModuleCfg`] share: `[module]` or
/// `[module, settings]`, `module` defaulting to empty only where `module_default`. A third item is
/// refused: it would otherwise land in `insecure_transport`, which is a key beside `module`
/// (TRANSPORT-SECURITY-POLICY §4), never a position.
fn positional<'de, A: serde::de::SeqAccess<'de>>(
    mut seq: A,
    module_default: bool,
    expecting: &dyn serde::de::Expected,
) -> Result<(String, busbar_contract::plugin_settings::Settings), A::Error> {
    let module = match seq.next_element::<String>()? {
        Some(module) => module,
        None if module_default => String::new(),
        None => return Err(serde::de::Error::invalid_length(0, expecting)),
    };
    let settings = seq.next_element()?.unwrap_or_default();
    if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
        return Err(serde::de::Error::invalid_length(3, expecting));
    }
    Ok((module, settings))
}

impl<'de> Deserialize<'de> for StoreCfg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Block;
        impl<'de> serde::de::Visitor<'de> for Block {
            type Value = StoreCfg;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a store block `{ module, settings }` or `[module, settings]`")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<StoreCfg, A::Error> {
                StoreCfg::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<StoreCfg, A::Error> {
                let (module, settings) = positional(seq, true, &self)?;
                Ok(StoreCfg {
                    module,
                    settings,
                    insecure_transport: None,
                })
            }
        }
        deserializer.deserialize_any(Block)
    }
}

/// A secret instance without `module`: the 1.5.5 module-keyed shape, which the 1.6.0 upgrade
/// (migrate-on-boot) converts by naming the module after the instance key (IF §8.2).
pub(crate) const MODULE_KEYED_SECRET: &str = "missing field `module`: a 1.5.5 module-keyed secret \
     instance is converted by the 1.6.0 upgrade, which names `module` after the instance key; boot \
     the unstamped 1.5.5 config once so migrate-on-boot rewrites it, or add `module:` \
     (docs/migration-1.6)";

impl<'de> Deserialize<'de> for SecretModuleCfg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Block;
        impl<'de> serde::de::Visitor<'de> for Block {
            type Value = SecretModuleCfg;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a secret instance `{ module, settings }` or `[module, settings]`")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<SecretModuleCfg, A::Error> {
                use serde::de::Error as _;
                SecretModuleCfg::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map_err(|error| {
                        // 01149013b8: `module` is required; a 1.5.5 module-keyed instance reaches
                        // 1.6.0 through the upgrade, which names the module after the instance key.
                        if error.to_string().starts_with("missing field `module`") {
                            A::Error::custom(MODULE_KEYED_SECRET)
                        } else {
                            error
                        }
                    })
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> Result<SecretModuleCfg, A::Error> {
                let (module, settings) = positional(seq, false, &self)?;
                Ok(SecretModuleCfg {
                    module,
                    settings,
                    insecure_transport: None,
                })
            }
        }
        deserializer.deserialize_any(Block)
    }
}

/// One named secret instance (IF §8.2): its image identity and opaque opening settings.
/// References select the configured map key; shorthands select its unique instance.
/// Read as the map form or the positional `[module, settings]` ([`positional`]), as [`StoreCfg`].
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
#[serde(remote = "Self")]
pub struct SecretModuleCfg {
    /// Admitted image identity or declared former name. Required in canonical 1.6 configuration.
    pub module: String,
    /// The module's own opaque module-level settings, delivered to the plugin's `open()` as its config
    /// JSON. Any `SecretRef`-typed value (e.g. `token: { env: STORE_TOKEN }`) is resolved via the
    /// built-in env/file modules before it crosses the ABI.
    #[serde(default)]
    pub settings: busbar_contract::plugin_settings::Settings,
    /// `insecure_transport` beside the settings (TRANSPORT-SECURITY-POLICY §4), as written: parsed
    /// and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub insecure_transport: Option<busbar_contract::yaml::Value>,
}
impl SecretModuleCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize> {
            module: &'a str,
            settings: F0,
            #[serde(skip_serializing_if = "Option::is_none")]
            insecure_transport: Option<&'a busbar_contract::yaml::Value>,
        }
        View {
            module: &self.module,
            settings: self.settings.authoring(seal),
            insecure_transport: self.insecure_transport.as_ref(),
        }
    }
}

/// The `advanced:` block: the durability tuning (`usage_flush_interval_ms`, `wait_for_commit`)
/// and the data-plane worker count (`worker_threads`). Every other key here is an old one: REMOVED
/// (no longer a setting, ignored)
/// or MOVED (read, then carried to its own section when the document is read,
/// [`super::DeployCfg::carry_moved`]). Neither kind is ever written back.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AdvancedCfg {
    /// MOVED to top-level `shutdown`.
    #[serde(default, skip_serializing)]
    pub shutdown: Option<super::shutdown::ShutdownCfg>,
    /// REMOVED (was the budget-table sweep cadence): accepted from an old configuration, ignored,
    /// never written back; [`AdvancedCfg::removed`] names it so `config::resolve` logs one line.
    #[serde(default, skip_serializing)]
    pub rate_sweep_interval: Option<serde::de::IgnoredAny>,
    /// Write-behind flush cadence (ms) for the in-memory usage/budget counters. On an UNGRACEFUL
    /// crash (kill -9 / power loss) at most this many ms of accrued spend/requests can be lost; a
    /// graceful shutdown flushes fully. Default 100.
    #[serde(default = "default_usage_flush_interval_ms")]
    pub usage_flush_interval_ms: u64,
    /// Release a metered response only after its audit line is committed
    /// (`advanced.wait_for_commit`). Off by default: the line goes to the request's core outbox
    /// and is committed with every core's lines by the flusher every `usage_flush_interval_ms`, so
    /// an ungraceful crash can lose the lines of the last unflushed interval. On: the response's
    /// last byte waits for the group commit that holds its line. Money is recorded the same way in
    /// both modes. Administrative changes wait either way. Read from the generation a request was
    /// admitted under. A configuration without the key behaves as `false`.
    #[serde(default)]
    pub wait_for_commit: bool,
    /// The data-plane worker count (`advanced.worker_threads`), a positive integer: `0`, a
    /// negative number and a non-number are refused when the configuration is read, naming the
    /// key. Accepted and never read: the data-plane worker count is the cores this process may
    /// use ([`data_workers`]) whatever this says. Not in the settings patch.
    #[serde(
        default,
        deserialize_with = "deserialize_worker_threads",
        skip_serializing_if = "Option::is_none"
    )]
    pub worker_threads: Option<std::num::NonZeroUsize>,
    /// MOVED to `outbound.http1_only`.
    #[serde(default, skip_serializing)]
    pub upstream_http1_only: Option<bool>,
    /// MOVED to `outbound.h2_prior_knowledge`.
    #[serde(default, skip_serializing)]
    pub upstream_h2_prior_knowledge: Option<bool>,
    /// MOVED to `telemetry.response_headers`.
    #[serde(default, skip_serializing)]
    pub response_headers: Option<ResponseHeadersCfg>,
    /// MOVED to `outbound.block_private_addresses`.
    #[serde(default, skip_serializing)]
    pub block_private_addresses: Option<bool>,
    /// MOVED to `client_address.trusted_proxies`.
    #[serde(default, skip_serializing)]
    pub trusted_proxies: Option<Vec<String>>,
    /// MOVED to `client_address.header`.
    #[serde(default, skip_serializing)]
    pub forwarded_header: Option<String>,
    /// MOVED to `outbound.tls`.
    #[serde(default, skip_serializing)]
    pub tls: Option<super::tls::OutboundTlsCfg>,
    /// MOVED to `outbound.proxy_resolution`.
    #[serde(default, skip_serializing)]
    pub proxy_resolution: Option<super::tls::ProxyResolution>,
    /// REMOVED (was the global destination allowlist): accepted from an old configuration, ignored,
    /// never written back; [`AdvancedCfg::removed`] names it so `config::resolve` logs one line.
    #[serde(default, skip_serializing)]
    pub allow_destinations: Option<serde::de::IgnoredAny>,
}

fn is_local_resolution(r: &super::tls::ProxyResolution) -> bool {
    *r == super::tls::ProxyResolution::Local
}

pub const DEFAULT_BLOCK_PRIVATE_ADDRESSES: bool = true;

pub(crate) fn default_block_private_addresses() -> bool {
    DEFAULT_BLOCK_PRIVATE_ADDRESSES
}

/// The top-level `outbound:` section: how the engine dials out. Every key is read once at boot
/// (restart to apply).
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OutboundCfg {
    /// The destination guard refuses ordinary private-address dials (default `true`). A GLOBAL
    /// switch, kept until per-registration private reach replaces it: a core-selected
    /// registration may carry its own `allow_private`; configured providers retain reach only to
    /// their own base/token origins; operator-infrastructure Needs retain their declared-target
    /// policy. Metadata, own-listener protection and TLS policy remain enforced either way.
    #[serde(default = "default_block_private_addresses")]
    pub block_private_addresses: bool,
    /// The outbound TLS trust store: base roots, global trust anchors and per-destination entries,
    /// selected by the guard-judged dial host.
    #[serde(
        default,
        skip_serializing_if = "super::tls::OutboundTlsCfg::is_default"
    )]
    pub tls: super::tls::OutboundTlsCfg,
    /// `local` (default: the guard judges a proxied target by address and the CONNECT names the
    /// judged address) or `proxy` (CONNECT by name; a name that does not resolve here is the
    /// proxy's to check).
    #[serde(default, skip_serializing_if = "is_local_resolution")]
    pub proxy_resolution: super::tls::ProxyResolution,
    /// Speak only HTTP/1.1 to upstreams (default `false`: TLS negotiates h2 or http/1.1 by ALPN,
    /// cleartext is http/1.1). Dealt to the HTTP transport under the settings path its schema
    /// names (`advanced.upstream_http1_only`). Wins when `h2_prior_knowledge` is also true.
    #[serde(default)]
    pub http1_only: bool,
    /// Speak HTTP/2 without negotiation, including to cleartext upstreams (default `false`). Dealt
    /// to the HTTP transport under `advanced.upstream_h2_prior_knowledge`.
    #[serde(default)]
    pub h2_prior_knowledge: bool,
}

impl Default for OutboundCfg {
    fn default() -> Self {
        Self {
            block_private_addresses: DEFAULT_BLOCK_PRIVATE_ADDRESSES,
            tls: super::tls::OutboundTlsCfg::default(),
            proxy_resolution: super::tls::ProxyResolution::Local,
            http1_only: false,
            h2_prior_knowledge: false,
        }
    }
}

/// The top-level `client_address:` section: who may state a client's address for it. Read once
/// at boot (restart to apply).
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientAddressCfg {
    /// The ingresses and load balancers that may state a client's address (an IP or a CIDR each).
    /// Their `header` is honoured; nobody else's is. Default empty: the socket peer is the client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    /// The one forwarding header read from a trusted proxy: `x-forwarded-for` (default) or
    /// `forwarded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
}

/// The `advanced` keys that moved to their own section: the old key (under `advanced`) and its new
/// home. The one place a move is worded ([`moved_advanced_line`]).
const MOVED_ADVANCED: [(&str, &str); 9] = [
    ("shutdown.deregister_delay", "shutdown.deregister_delay"),
    ("trusted_proxies", "client_address.trusted_proxies"),
    ("forwarded_header", "client_address.header"),
    ("tls", "outbound.tls"),
    ("proxy_resolution", "outbound.proxy_resolution"),
    (
        "block_private_addresses",
        "outbound.block_private_addresses",
    ),
    ("upstream_http1_only", "outbound.http1_only"),
    ("upstream_h2_prior_knowledge", "outbound.h2_prior_knowledge"),
    (
        "response_headers.server_timing",
        "telemetry.response_headers.server_timing",
    ),
];

/// The line said when an old configuration carries `advanced.<old>`: carried over, or ignored
/// because the new home is written too (it wins).
#[must_use]
pub fn moved_advanced_line(old: &str, carried: bool) -> String {
    let new = MOVED_ADVANCED
        .iter()
        .find(|(from, _)| *from == old)
        .map_or(old, |(_, to)| to);
    if carried {
        format!("advanced.{old} moved to {new}; the value was carried over")
    } else {
        format!("advanced.{old} moved to {new}; {new} is also written and wins, the old value is ignored")
    }
}

/// THE DESTINATION GUARD'S INPUTS, as one deployment states them (`RootCfg::destinations`): the
/// connector builds its one guard from these. `Default` blocks nothing: state the owner default
/// (`block_private_addresses: true`) where it is meant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Destinations {
    /// `advanced.block_private_addresses`.
    pub block_private_addresses: bool,
    /// `security.blocked_metadata_hosts`: extra refusals inside the one guard.
    pub blocked: Vec<String>,
    /// The engine's own listen addresses as configured (`listen`, `admin_listen`): the front door
    /// no plugin connection may reach, in any class (IF 12.1).
    pub listens: Vec<String>,
}

impl super::RootCfg {
    /// The guard's inputs. The 1.5.5 cloud-metadata carve-outs (`security.allow_metadata_hosts`,
    /// `security.allow_all_metadata`, a provider's `allow_metadata_hosts`) are retired and refused
    /// at validation (BUSBAR-3136): cloud metadata is refused for every outbound connection, so none
    /// reaches the guard.
    #[must_use]
    pub fn destinations(&self) -> Destinations {
        Destinations {
            blocked: self.blocked_metadata_hosts.clone(),
            listens: self.own_listens().map(str::to_owned).to_vec(),
            ..self.guard.clone()
        }
    }

    /// The addresses the engine's own listeners take, as configured: the data door (`listen`)
    /// and the admin surface (`admin_listen`). The one source of both own-port lists.
    #[must_use]
    pub fn own_listens(&self) -> [&str; 2] {
        [self.listen.as_str(), self.admin_listen.as_str()]
    }
}

impl Default for AdvancedCfg {
    fn default() -> Self {
        Self {
            shutdown: None,
            rate_sweep_interval: None,
            usage_flush_interval_ms: default_usage_flush_interval_ms(),
            wait_for_commit: false,
            worker_threads: None,
            upstream_http1_only: None,
            upstream_h2_prior_knowledge: None,
            response_headers: None,
            block_private_addresses: None,
            tls: None,
            proxy_resolution: None,
            trusted_proxies: None,
            forwarded_header: None,
            allow_destinations: None,
        }
    }
}

/// The most worker threads the engine will start: the most the Tokio multi-thread scheduler can
/// run. It keeps its count of searching workers in the low 16 bits of one atomic word
/// (`UNPARK_SHIFT = 16` in `runtime/scheduler/multi_thread/idle.rs`), so 65,535 is its limit.
/// The engine's own earlier ceiling of 128 protected an audit write-through reserve that no longer
/// exists, so nothing the engine owns bounds the count any lower.
pub const MAX_WORKER_THREADS: usize = u16::MAX as usize;

/// The default data-plane worker count: one worker per CPU core this process may use.
/// `std::thread::available_parallelism` reads the process's CPU affinity and, on Linux, the
/// cgroup v1/v2 CPU quota, so a container gets its CPU limit and a pinned process its cpuset.
/// Where the operating system cannot say, one worker. Never more than the runtime can run
/// ([`MAX_WORKER_THREADS`]). Nothing overrides it.
#[must_use]
pub fn data_workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_WORKER_THREADS)
}

/// What a refused `advanced.worker_threads` is said to need: the key, by name.
const WORKER_THREADS_EXPECTED: &str = "advanced.worker_threads as a positive integer (at least 1)";

/// `advanced.worker_threads`: a positive integer, else refused naming the key. `null` is absent.
fn deserialize_worker_threads<'de, D>(d: D) -> Result<Option<std::num::NonZeroUsize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    d.deserialize_option(WorkerThreadsCount)
}

/// The visitor behind [`deserialize_worker_threads`].
struct WorkerThreadsCount;

impl<'de> serde::de::Visitor<'de> for WorkerThreadsCount {
    type Value = Option<std::num::NonZeroUsize>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(WORKER_THREADS_EXPECTED)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        usize::try_from(v)
            .ok()
            .and_then(std::num::NonZeroUsize::new)
            .map(Some)
            .ok_or_else(|| {
                E::invalid_value(serde::de::Unexpected::Unsigned(v), &WORKER_THREADS_EXPECTED)
            })
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        match u64::try_from(v) {
            Ok(v) => self.visit_u64(v),
            Err(_) => Err(E::invalid_value(
                serde::de::Unexpected::Signed(v),
                &WORKER_THREADS_EXPECTED,
            )),
        }
    }
}

/// The `advanced` keys that are no longer settings, each with what the engine does instead: the
/// one place that is worded. An old configuration carrying one still loads (the configuration
/// file, a settings patch, a document edit), and `config::resolve` says this line once per key.
const REMOVED_ADVANCED: [(&str, &str); 2] = [
    (
        "allow_destinations",
        "a private address is reached only by a registration that sets its own allow_private, \
         or by a provider's own origin",
    ),
    (
        "rate_sweep_interval",
        "the budget tables are swept on the usage writer's tick (advanced.usage_flush_interval_ms), \
         releasing every entry that holds nothing unwritten and whose window has passed",
    ),
];

/// The line said for a removed `advanced` key an old configuration carries.
#[must_use]
pub fn removed_advanced_line(key: &str) -> Option<String> {
    REMOVED_ADVANCED
        .iter()
        .find(|(removed, _)| *removed == key)
        .map(|(removed, instead)| {
            format!("advanced.{removed} is no longer a setting and is ignored: {instead}")
        })
}

impl AdvancedCfg {
    /// The removed keys this block still carries (an old configuration), in [`REMOVED_ADVANCED`]
    /// order.
    pub fn removed(&self) -> impl Iterator<Item = &'static str> + '_ {
        let Self {
            allow_destinations,
            rate_sweep_interval,
            ..
        } = self;
        [
            ("allow_destinations", allow_destinations.is_some()),
            ("rate_sweep_interval", rate_sweep_interval.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, carried)| carried.then_some(key))
    }
}

/// The `telemetry.response_headers:` block (formerly `advanced.response_headers:`): opt-in toggles for every busbar-INJECTED
/// response header, unified in ONE place instead of each header having its own bespoke gate. Every field defaults `false`
/// (invisible out of the box) — see each field's doc comment for the header it controls and why it
/// defaults off.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResponseHeadersCfg {
    /// Emit the `Server-Timing: busbar;dur=<ms>` response header (default `false`). MIGRATED from
    /// the 1.5.x `observability.emit_server_timing`; the old key is now
    /// an `unknown field` boot error (`deny_unknown_fields` on `ObservabilityCfg`); the boot's one-time
    /// upgrade of a 1.5.x config.yaml moves it. The header is a useful latency probe, but it is also an
    /// in-band busbar fingerprint on an otherwise anti-fingerprinting gateway — and the one
    /// fingerprint observable by an UNAUTHENTICATED client on every response — so it defaults OFF to
    /// preserve backend-facing indistinguishability. Operators who want the latency probe (and accept
    /// the product tell) opt IN by setting `true`.
    #[serde(default = "default_response_headers_server_timing")]
    pub server_timing: bool,
    /// Emit the `x-busbar-route-policy` / `x-busbar-route-target` transparency headers on a
    /// data-plane answer core routed (default `false`; the 1.5.5 `advanced.response_headers.
    /// route_policy`, carried by the upgrade). `x-busbar-route-policy` is the id of the route that
    /// served the answer; `x-busbar-route-target` is the name of the member core routed it to, as
    /// the operator wrote it (the provider-library entry or the registration). Neither ever
    /// carries a URL, host, address, credential, key id or upstream header. An answer that
    /// reached no member carries the policy header only; a refusal before routing carries
    /// neither. Off by default for the same fingerprinting reason as `server_timing`: both name
    /// the gateway's routing to any caller that is answered.
    #[serde(default = "default_response_headers_route_policy")]
    pub route_policy: bool,
}

impl Default for ResponseHeadersCfg {
    fn default() -> Self {
        Self {
            server_timing: default_response_headers_server_timing(),
            route_policy: default_response_headers_route_policy(),
        }
    }
}

pub const DEFAULT_RESPONSE_HEADERS_SERVER_TIMING: bool = false;
pub fn default_response_headers_server_timing() -> bool {
    DEFAULT_RESPONSE_HEADERS_SERVER_TIMING
}

/// `x-busbar-route-policy` / `x-busbar-route-target` are suppressed by default (the same
/// fingerprinting concern as `server_timing`); operators opt in.
const DEFAULT_RESPONSE_HEADERS_ROUTE_POLICY: bool = false;
fn default_response_headers_route_policy() -> bool {
    DEFAULT_RESPONSE_HEADERS_ROUTE_POLICY
}

/// Runtime config-management policy. Mutations persist exclusively through the base-config
/// `store:` instance; the Store's own durability determines whether they survive restart.
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct ConfigMgmtCfg {
    /// `false` (default) permits admin config mutations persisted through the configured Store.
    /// `true` selects immutable/GitOps management: edit config.yaml and reload instead.
    #[serde(default)]
    pub locked: bool,
}

/// How many request headers `records.labels` may name (ADMIN-API-1.6 §3.5).
pub const RECORDS_LABELS_MAX: usize = 8;

/// `records.user` (ADMIN-API-1.6 §3.5): what a unit's record keeps of the end user the plane
/// projected. `off` (the default) keeps nothing.
#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RecordsUser {
    /// Nothing is kept.
    #[default]
    Off,
    /// `"u_" + hex(HMAC-SHA256(K_user, value)[..16])`, `K_user` derived from the deployment keyset.
    Pseudonymous,
    /// The value itself, cut to 128 bytes on a character boundary.
    Plain,
}

impl RecordsUser {
    /// The configured spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RecordsUser::Off => "off",
            RecordsUser::Pseudonymous => "pseudonymous",
            RecordsUser::Plain => "plain",
        }
    }
}

/// The top-level `records:` block (ADMIN-API-1.6 §3.5): what `/records` keeps of each unit beyond
/// the engine's own facts. Never an aggregation dimension. Both parts are off by default, and off
/// costs a unit nothing. Read at boot.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(try_from = "RecordsDoc")]
pub struct RecordsCfg {
    /// `records.user`.
    pub user: RecordsUser,
    /// `records.labels`: request header names whose values each record keeps verbatim (at most
    /// [`RECORDS_LABELS_MAX`], each a header name at most once, none carrying a credential).
    pub labels: Vec<String>,
}

/// `records:` as written, before [`RecordsCfg`]'s checks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordsDoc {
    #[serde(default)]
    user: RecordsUser,
    #[serde(default)]
    labels: Vec<String>,
}

impl TryFrom<RecordsDoc> for RecordsCfg {
    type Error = String;

    fn try_from(doc: RecordsDoc) -> Result<Self, String> {
        if doc.labels.len() > RECORDS_LABELS_MAX {
            return Err(format!(
                "records.labels names {} headers; at most {RECORDS_LABELS_MAX} are kept",
                doc.labels.len()
            ));
        }
        for (at, name) in doc.labels.iter().enumerate() {
            let token = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
            if !token {
                return Err(format!("records.labels: `{name}` is not a header name"));
            }
            if doc.labels[..at]
                .iter()
                .any(|n| n.eq_ignore_ascii_case(name))
            {
                return Err(format!("records.labels names `{name}` twice"));
            }
            // A request header that carries a credential is never a label, since a label is sealed
            // into the audit chain and published with it: core's own withheld fields and the
            // owner's proof field, the one test the plane port withholds by, never a copy.
            if crate::plane_driver::port::is_withheld_by_core(name) {
                return Err(format!(
                    "records.labels: `{name}` carries a credential and is never sealed into a record"
                ));
            }
        }
        Ok(RecordsCfg {
            user: doc.user,
            labels: doc.labels,
        })
    }
}

/// One top-level `rate_card:` entry: the four per-token rates in MICRO-units (1e-6 abstract cost
/// unit) per token, one per pricing tier. An omitted (or `null`) `cache_write_utok` means "no
/// separate write tariff": cache writes price at `input_utok` ([`RateEntryCfg::cache_write_rate`]),
/// the floor every provider bills a write at, so an unpriced write never silently bills 0. An
/// explicit `0` is a configured free class; it reaches this type only through the admin API or a
/// version-2 overlay, because a root `rate_card:` YAML `0` is the 1.5.5 spelling of "no separate
/// tariff" and is removed before parse ([`zero_cache_write_lanes`]). Any other tier omitted in YAML
/// prices at 0 for that tier (e.g. a model with no cache-read pricing simply omits that rate).
/// Values must be finite and >= 0 (validated at boot). Floats exist ONLY here at the config
/// boundary: [`RateEntryCfg::raw_tier_rates`] converts them ONCE, exactly, to integer nano-units per
/// token, and nothing past it carries a float.
///
/// `units:` prices the OPEN meter classes a plane declares on this lane (for example
/// `search_units`, `hops`), keyed by the class string, each rate in micro-units per unit like
/// the four above but parsed EXACTLY, with no float, straight into the rate card's integer nano-unit
/// representation ([`UnitRate`]). Absent ⇒ no open class is priced
/// here, and a hit on one refuses (#42). A reserved class named under `units:` is refused at boot
/// (it would be priced twice). Omitted from the serialized form when empty, so an existing rate card
/// round-trips byte-identically.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct RateEntryCfg {
    #[serde(default)]
    pub input_utok: f64,
    #[serde(default)]
    pub output_utok: f64,
    #[serde(default)]
    pub cache_read_utok: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_utok: Option<f64>,
    #[serde(
        default,
        skip_serializing_if = "std::collections::BTreeMap::is_empty",
        deserialize_with = "units_by_class"
    )]
    pub units: std::collections::BTreeMap<String, UnitRate>,
}

/// `units:` as written, each rate read under its class: a rate the rate card cannot hold is refused
/// naming the class it prices (`units.<class>: ...`), on every path that reads a lane.
fn units_by_class<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<std::collections::BTreeMap<String, UnitRate>, D::Error> {
    struct ByClass;
    impl<'de> serde::de::Visitor<'de> for ByClass {
        type Value = std::collections::BTreeMap<String, UnitRate>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map from a meter class to its rate")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut units = std::collections::BTreeMap::new();
            while let Some(class) = map.next_key::<String>()? {
                let rate = map.next_value::<UnitRate>().map_err(|e| {
                    <A::Error as serde::de::Error>::custom(format_args!("units.{class}: {e}"))
                })?;
                units.insert(class, rate);
            }
            Ok(units)
        }
    }
    d.deserialize_map(ByClass)
}

impl RateEntryCfg {
    /// The cache-write rate this entry prices at: the configured `cache_write_utok`, else
    /// `input_utok` (an omitted write rate means "no separate write tariff", never 0).
    pub fn cache_write_rate(&self) -> f64 {
        self.cache_write_utok.unwrap_or(self.input_utok)
    }

    /// Whether this lane prices the token classes under `units` (the 1.6.0 rate card, ROOT-TERM-CUT:
    /// `units.{input,output,cache_read,cache_write}`): it names one of them there. Such a lane
    /// prices each token class only by `units`, and one it leaves out is UNPRICED, never 0. Any other
    /// lane keeps the 1.5.5 reading of the four `*_utok` fields (an omitted tier prices at 0).
    #[must_use]
    pub fn prices_tokens_by_units(&self) -> bool {
        busbar_contract::records::RESERVED_UNITS
            .iter()
            .any(|class| self.units.contains_key(*class))
    }

    /// The token classes this lane prices twice: a `units` lane ([`Self::prices_tokens_by_units`])
    /// that also writes a `*_utok` field. Each such class is named (`input` for `input_utok`);
    /// a lane that prices nothing twice names none.
    #[must_use]
    pub fn priced_twice(&self) -> Vec<&'static str> {
        if !self.prices_tokens_by_units() {
            return Vec::new();
        }
        let [input, output, cache_read, cache_write] = busbar_contract::records::RESERVED_UNITS;
        [
            (input, self.input_utok != 0.0),
            (output, self.output_utok != 0.0),
            (cache_read, self.cache_read_utok != 0.0),
            (cache_write, self.cache_write_utok.is_some()),
        ]
        .into_iter()
        .filter_map(|(class, written)| written.then_some(class))
        .collect()
    }

    /// The micro-unit rate of one token class as this lane prices it: its `units` rate on a
    /// [`Self::prices_tokens_by_units`] lane (`None` when it leaves the class out), else the
    /// 1.5.5 field. Routing reads this; money reads [`Self::raw_tier_rates`].
    #[must_use]
    pub fn token_micro_rate(&self, class: &str) -> Option<f64> {
        let [input, output, cache_read, cache_write] = busbar_contract::records::RESERVED_UNITS;
        if self.prices_tokens_by_units() {
            return self
                .units
                .get(class)
                .map(|rate| rate.nanos_per_unit() as f64 / 1_000.0);
        }
        match class {
            c if c == input => Some(self.input_utok),
            c if c == output => Some(self.output_utok),
            c if c == cache_read => Some(self.cache_read_utok),
            c if c == cache_write => Some(self.cache_write_rate()),
            _ => None,
        }
    }

    /// The four 1.5.5 rate fields by their serde key, in the position order of
    /// `busbar_contract::records::RESERVED_UNITS`: the earlier names a plane may declare a class for.
    pub const LEGACY_RATE_FIELDS: [&'static str; 4] = [
        "input_utok",
        "output_utok",
        "cache_read_utok",
        "cache_write_utok",
    ];

    /// THE GENERIC PRICE VIEW of this entry: every class it prices, at exact integer nano-units per
    /// unit, under the class name the declaration gives it.
    ///
    /// - A [`Self::prices_tokens_by_units`] lane: exactly its `units` map (each rate the exact nanos
    ///   the rate card parsed). A class it leaves out is absent, so unpriced.
    /// - A 1.5.5 lane: each of the four rate fields under the class a plane declared for the field's
    ///   serde key ([`crate::governance::units::legacy_class`]), converted once by the same exact
    ///   conversion [`Self::raw_tier_rates`] uses (`None` when the card cannot hold it), with the
    ///   1.5.5 rule that an absent `cache_write_utok` prices at the input rate
    ///   ([`Self::cache_write_rate`]); PLUS the entry's open `units`. If a declared class collides
    ///   with an open `units` class at a different rate, the class is recorded unrepresentable
    ///   ([`busbar_contract::billing::ClassRates::from_pairs`]) so a hit refuses, never picks one.
    #[must_use]
    pub fn class_rates(&self) -> busbar_contract::billing::ClassRates {
        if self.prices_tokens_by_units() {
            return busbar_contract::billing::ClassRates::from_pairs(self.open_unit_rates());
        }
        let nanos = busbar_kernel_ledger::cost::representable_nano_rate;
        let [input_field, output_field, cache_read_field, cache_write_field] =
            Self::LEGACY_RATE_FIELDS;
        let [input, output, cache_read, cache_write] = busbar_contract::records::RESERVED_UNITS;
        // Until row R-final: a field no plane has declared an earlier name for keeps today's
        // meaning, the constant at the same position.
        let class = |field: &str, fallback: &'static str| {
            crate::governance::units::legacy_class(field).unwrap_or(fallback)
        };
        let legacy: [(&str, Option<u64>); 4] = [
            (class(input_field, input), nanos(self.input_utok)),
            (class(output_field, output), nanos(self.output_utok)),
            (
                class(cache_read_field, cache_read),
                nanos(self.cache_read_utok),
            ),
            (
                class(cache_write_field, cache_write),
                nanos(self.cache_write_rate()),
            ),
        ];
        busbar_contract::billing::ClassRates::from_pairs(
            legacy.into_iter().chain(self.open_unit_rates()),
        )
    }

    /// The `units` map as `(class, exact nanos per unit)` pairs.
    fn open_unit_rates(&self) -> impl Iterator<Item = (&str, Option<u64>)> + '_ {
        self.units
            .iter()
            .map(|(class, rate)| (class.as_str(), Some(rate.nanos_per_unit())))
    }

    pub fn raw_tier_rates(&self) -> busbar_contract::billing::RawTierRates {
        if self.prices_tokens_by_units() {
            // Exact: each rate is the integer nano-units the rate card parsed, never a float.
            let unit = |class: &str| self.units.get(class).map(|rate| rate.nanos_per_unit());
            let [input, output, cache_read, cache_write] = busbar_contract::records::RESERVED_UNITS;
            return busbar_contract::billing::RawTierRates {
                input: unit(input),
                output: unit(output),
                cache_read: unit(cache_read),
                cache_write: unit(cache_write),
            };
        }
        self.legacy_raw_tier_rates()
    }

    /// The original 1.5.5 figures, before any exact rates stored under `units` take precedence.
    #[must_use]
    pub fn legacy_raw_tier_rates(&self) -> busbar_contract::billing::RawTierRates {
        let nanos = busbar_kernel_ledger::cost::representable_nano_rate;
        busbar_contract::billing::RawTierRates {
            input: nanos(self.input_utok),
            output: nanos(self.output_utok),
            cache_read: nanos(self.cache_read_utok),
            cache_write: nanos(self.cache_write_rate()),
        }
    }
}

/// The models of a root `rate_card:` mapping whose `cache_write_utok` is the number 0 (`0` or
/// `0.0`). In a root `rate_card:` that spelling is 1.5.5's "no separate write tariff" (1.5.5 billed
/// Text-generation cache writes inside the input and wrote `0` into every rate card), never a free write class. The
/// one predicate both the startup/migration unfold and the reload refusal use, so they cover the
/// same keys: root entries only (plane `rate_card:` blocks are not 1.5.5 shapes), and only a
/// number (a non-number is refused downstream as written).
pub fn zero_cache_write_lanes(root: &busbar_contract::yaml::Pairs) -> Vec<String> {
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    let Some(rate_card) = root.get_key("rate_card").and_then(Value::as_mapping) else {
        return Vec::new();
    };
    rate_card
        .iter()
        .filter(|(_, entry)| {
            entry
                .get("cache_write_utok")
                .and_then(Value::as_f64)
                .is_some_and(|rate| rate == 0.0)
        })
        .filter_map(|(model, _)| model.as_str())
        .filter(|model| !model.contains(busbar_kernel_ledger::cost::PLANE_LANE_SEP))
        .map(str::to_owned)
        .collect()
}

/// The lane's routing price: the mean of its input and output token rates, in micro-units per
/// token, as the lane prices them ([`RateEntryCfg::token_micro_rate`]; a class it leaves unpriced
/// counts 0 here, for ordering only, never for money).
pub fn rate_entry_per_mtok(r: &RateEntryCfg) -> f64 {
    let [input, output, ..] = busbar_contract::records::RESERVED_UNITS;
    let micro = |class| r.token_micro_rate(class).unwrap_or(0.0);
    (micro(input) + micro(output)) / 2.0
}

/// One entry in the top-level `export:` NAMED-DEFINITION map (1.5.3). The map KEY is the
/// exporter INSTANCE name; `module:` says which built-in exporter backs it and `settings:` is the
/// opaque per-module bag — the SAME shape as `hooks:` / `identity-providers:` / `store:`.
///
/// The whole point of the rename from the retired TYPE-KEYED `export:` block is that the SAME module
/// may back MULTIPLE named instances: two `request-log-webhook`s shipping to two different URLs is a
/// real deployment (app logs + SIEM) that the type-keyed shape could not express at all.
///
/// The four modules map onto the export-ABI flows: the pull exporter → Metrics (PULL
/// `/metrics`), `request-log-webhook` / `request-log-file` → Logs (PUSH per request), the trace exporter →
/// Traces. The trace exporter ABSORBS the DELETED `observability:` block's only remaining field (its URL), so
/// `export:` is now the single telemetry-egress surface.
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExportDefCfg {
    /// The built-in exporter module backing this instance: the pull exporter | `request-log-webhook` |
    /// `request-log-file` | the trace exporter (see [`EXPORT_MODULES`]). An unknown module is a boot error.
    pub module: String,
    /// `streams:` — WHAT this sink subscribes to, as tokens of the frozen
    /// `busbar_contract::export_stream::ExportStream` vocabulary. Each stream carries DOCUMENTED
    /// DEFAULT FIELDS. Absent ⇒ the flows the instance's `module:` itself carries (which is what
    /// every pre-projection config means), never "nothing".
    ///
    /// Deserialized as RAW STRINGS, not as the typed enum, so every diagnostic is ours: serde's
    /// "unknown variant" could not say that `audit` was REMOVED and why, nor that a stream exists in
    /// the vocabulary but has no producer in this release. Parsed + validated by busbar-core's
    /// `export::projection::resolve_projection`.
    #[serde(default)]
    pub streams: Option<Vec<String>>,
    /// `fields:` — an optional EXHAUSTIVE OVERRIDE of what this sink receives. If present it fully
    /// REPLACES the subscribed flows' default field sets; it is never additive.
    ///
    /// THE ASYMMETRY WITH `hooks:` IS DELIBERATE AND IS A SECURITY PROPERTY. `hooks:` lists COMBINE
    /// ADDITIVELY (see busbar-core's `config::overlay`) because hooks compose BEHAVIOUR. Projections
    /// bound DISCLOSURE, and if `fields:` were additive then a future release that adds a field to a
    /// stream's defaults would SILENTLY WIDEN what every already-configured sink receives. Override
    /// means the operator's list is exhaustive, so a field added next year can never leak into a
    /// sink someone configured today.
    ///
    /// It bounds DISCLOSURE but must not break STRUCTURE: omitting a PINNED field (the join key, the
    /// chain link) is a LOUD config error, never a silent no-op.
    #[serde(default)]
    pub fields: Option<Vec<String>>,
    /// `durable:` — should core SPOOL this sink's records before the request completes (core owns
    /// the completeness guarantee; the exporter drains, delayed and retried, and never blocks a
    /// request)? The key is part of the frozen surface; the spool that backs it is a later unit, so
    /// `true` is a LOUD "not yet implemented" error rather than a promise nothing keeps.
    #[serde(default)]
    pub durable: bool,

    /// The module's own settings bag. OPAQUE at this layer exactly like `hooks.<name>.settings` —
    /// typed per module by busbar-core's `resolve_export`, so a typo inside it still fails boot loudly.
    #[serde(default)]
    pub settings: busbar_contract::plugin_settings::Settings,
    /// `insecure_transport` beside `module` (TRANSPORT-SECURITY-POLICY §4), as written: parsed
    /// and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub insecure_transport: Option<busbar_contract::yaml::Value>,
    /// `uninstalled:` — the operator's explicit, reasoned acceptance that no installed export plugin
    /// may answer to this instance's `module:` (UD-36, UD-64). With it, such an instance is skipped
    /// with a warning at every resolve (it exports nothing) instead of refusing the configuration;
    /// once a plugin answers to the word the instance loads and the acceptance is inert. Without it
    /// an unanswered word stays a refusal. The 1.6.0 upgrade writes it on each instance of a 1.5.5
    /// exporter this distribution ships as a separately installed plugin.
    #[serde(default)]
    pub uninstalled: Option<UninstalledCfg>,
}

/// `export.<name>.uninstalled: { accept: skip, reason: "<why>" }` as written ([`ExportDefCfg::uninstalled`]).
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UninstalledCfg {
    /// What is accepted while no installed plugin answers to the word: the instance is skipped.
    pub accept: UninstalledAccept,
    /// The human's reason, required ([`UninstalledCfg::reason_at`]).
    #[serde(default)]
    pub reason: Option<String>,
}

/// The one `uninstalled.accept` word.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UninstalledAccept {
    /// The instance is not opened and exports nothing until a plugin answers to its word.
    Skip,
}

impl UninstalledCfg {
    /// The reason of the acceptance written at `at` (its full key): present, 1..=256 characters
    /// (the reason bound of every acceptance, TRANSPORT-SECURITY-POLICY §4) and no control character.
    /// `Err` names `<at>.reason`.
    pub fn reason_at(&self, at: &str) -> Result<&str, String> {
        let reason = self.reason.as_deref().map_or("", str::trim);
        if reason.is_empty() {
            return Err(format!(
                "{at}.reason is required: say why this instance may run without its plugin"
            ));
        }
        if reason.chars().count() > super::min3::MAX_REASON_CHARS {
            return Err(format!(
                "{at}.reason is longer than {} characters",
                super::min3::MAX_REASON_CHARS
            ));
        }
        if reason.chars().any(char::is_control) {
            return Err(format!(
                "{at}.reason must be one line with no control character"
            ));
        }
        Ok(reason)
    }
}

impl ExportDefCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize> {
            module: &'a String,
            streams: &'a Option<Vec<String>>,
            fields: &'a Option<Vec<String>>,
            durable: &'a bool,
            settings: F0,
            #[serde(skip_serializing_if = "Option::is_none")]
            insecure_transport: Option<&'a busbar_contract::yaml::Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            uninstalled: Option<&'a UninstalledCfg>,
        }
        View {
            module: &self.module,
            streams: &self.streams,
            fields: &self.fields,
            durable: &self.durable,
            settings: self.settings.authoring(seal),
            insecure_transport: self.insecure_transport.as_ref(),
            uninstalled: self.uninstalled.as_ref(),
        }
    }
}

pub type ExportDefs = indexmap::IndexMap<String, ExportDefCfg>;

/// The `audit.seal_every` default: one page stamp per millisecond (SEALING-FIX §3.4).
pub const DEFAULT_AUDIT_SEAL_EVERY_MS: u64 = 1;

/// The `audit:` block (SEALING-FIX r20 §3.4). BOOT-TIME. A 1.5.5 config does not set it.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditCfg {
    /// How often the audit notary signs the newest audit line's fingerprint, in whole
    /// milliseconds from 1 to 1000, written with no unit (`seal_every: 1`); default 1. One stamp
    /// vouches for every line before it; a crash leaves at most about this long of lines
    /// unstamped (each still durable and linked). Anything else (`0`, `1001`, `-1`, `"1ms"`,
    /// `1.5`) refuses the config.
    #[serde(default = "default_seal_every", deserialize_with = "seal_every_ms")]
    pub seal_every: u64,
}

impl Default for AuditCfg {
    fn default() -> Self {
        AuditCfg {
            seal_every: DEFAULT_AUDIT_SEAL_EVERY_MS,
        }
    }
}

fn default_seal_every() -> u64 {
    DEFAULT_AUDIT_SEAL_EVERY_MS
}

/// `audit.seal_every`: a plain integer from 1 to 1000. Every other form is refused, explained.
fn seal_every_ms<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    struct Ms;
    fn refused<E: serde::de::Error>(got: std::fmt::Arguments<'_>) -> E {
        E::custom(format_args!(
            "audit.seal_every must be a whole number of milliseconds from 1 to 1000 (got {got})"
        ))
    }
    impl serde::de::Visitor<'_> for Ms {
        type Value = u64;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a whole number of milliseconds from 1 to 1000")
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<u64, E> {
            if (1..=1000).contains(&v) {
                Ok(v)
            } else {
                Err(refused(format_args!("{v}")))
            }
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<u64, E> {
            match u64::try_from(v) {
                Ok(v) => self.visit_u64(v),
                Err(_) => Err(refused(format_args!("{v}"))),
            }
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<u64, E> {
            Err(refused(format_args!("{v}")))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<u64, E> {
            Err(refused(format_args!("{v:?}")))
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<u64, E> {
            Err(refused(format_args!("{v}")))
        }
    }
    deserializer.deserialize_any(Ms)
}

#[cfg(test)]
mod secret_instance_shape_tests {
    use super::SecretModuleCfg;
    #[test]
    fn a_secret_instance_requires_its_image_separately_from_its_name() {
        let configured: SecretModuleCfg =
            busbar_contract::yaml::from_str("module: source-image\nsettings: {}\n").unwrap();
        assert_eq!(configured.module, "source-image");
        assert!(busbar_contract::yaml::from_str::<SecretModuleCfg>("settings: {}\n").is_err());
        assert!(busbar_contract::yaml::from_str::<SecretModuleCfg>(
            "module: source-image\nunknown: true\n"
        )
        .is_err());
    }
}

#[cfg(test)]
mod class_rates_tests {
    use super::RateEntryCfg;
    use busbar_contract::records::RESERVED_UNITS;
    use busbar_kernel_ledger::cost::UnitRate;

    /// The class a 1.5.5 field at `position` prices under: a plane's declared class for the field's
    /// serde key, else the constant at that position (the fallback until row R-final).
    fn legacy_class_at(position: usize) -> &'static str {
        crate::governance::units::legacy_class(RateEntryCfg::LEGACY_RATE_FIELDS[position])
            .unwrap_or(RESERVED_UNITS[position])
    }

    fn raw_at(entry: &RateEntryCfg, position: usize) -> Option<u64> {
        let raw = entry.raw_tier_rates();
        [raw.input, raw.output, raw.cache_read, raw.cache_write][position]
    }

    fn with_widgets(mut entry: RateEntryCfg) -> RateEntryCfg {
        entry
            .units
            .insert("widgets".into(), UnitRate::from_nanos(7_000));
        entry
    }

    /// 1.5.5 entries: each field's class carries exactly the `raw_tier_rates` value at its position
    /// (an unrepresentable rate stays `Some(None)`, never 0), an absent write rate prices at the
    /// input rate, and the open class rides beside with its exact nanos.
    #[test]
    fn a_legacy_entry_prices_each_field_under_its_class_as_raw_tier_rates_does() {
        let fixtures = [
            RateEntryCfg {
                input_utok: 3.0,
                output_utok: 15.0,
                cache_read_utok: 0.3,
                cache_write_utok: None,
                ..Default::default()
            },
            RateEntryCfg {
                input_utok: 3.0,
                output_utok: 15.0,
                cache_read_utok: 0.3,
                cache_write_utok: Some(3.75),
                ..Default::default()
            },
            RateEntryCfg {
                input_utok: 0.0015,
                output_utok: 0.0014,
                cache_read_utok: 0.002,
                cache_write_utok: Some(0.0),
                ..Default::default()
            },
            RateEntryCfg::default(),
        ];
        for fixture in fixtures {
            let entry = with_widgets(fixture);
            assert!(!entry.prices_tokens_by_units());
            let rates = entry.class_rates();
            for position in 0..4 {
                assert_eq!(
                    rates.get(legacy_class_at(position)),
                    Some(raw_at(&entry, position)),
                    "position {position} of {entry:?}"
                );
            }
            assert_eq!(rates.get("widgets"), Some(Some(7_000)));
            assert_eq!(rates.get("gadgets"), None, "an unwritten class is unpriced");
        }
        let absent_write = with_widgets(RateEntryCfg {
            input_utok: 3.0,
            ..Default::default()
        })
        .class_rates();
        assert_eq!(absent_write.get(legacy_class_at(3)), Some(Some(3_000)));
    }

    /// `units` entries: the view is exactly the `units` map, so each position equals
    /// `raw_tier_rates` (a class left out is absent, `raw_tier_rates` gives `None`), and the open
    /// class appears with its exact nanos.
    #[test]
    fn a_units_entry_prices_exactly_its_units_map_as_raw_tier_rates_does() {
        let mut entry = RateEntryCfg::default();
        for (class, nanos) in RESERVED_UNITS.iter().zip([3_000u64, 15_000, 300]) {
            entry
                .units
                .insert((*class).into(), UnitRate::from_nanos(nanos));
        }
        let entry = with_widgets(entry);
        assert!(entry.prices_tokens_by_units());
        let rates = entry.class_rates();
        for (position, class) in RESERVED_UNITS.iter().enumerate() {
            assert_eq!(
                rates.get(class).flatten(),
                raw_at(&entry, position),
                "position {position}"
            );
        }
        assert_eq!(rates.get(RESERVED_UNITS[3]), None, "left out is unpriced");
        assert_eq!(rates.get("widgets"), Some(Some(7_000)));
        assert_eq!(rates.len(), entry.units.len());
    }
}
