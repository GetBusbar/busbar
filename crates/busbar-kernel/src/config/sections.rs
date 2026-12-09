// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

use busbar_kernel_ledger::cost::UnitRate;

use super::limits::default_usage_flush_interval_ms;

pub use busbar_contract::conn::inbound::{ClientAuth, TlsCfg};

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
    /// `private_reach` beside `module` (H-OUTBOUND-AUTHZ §3.10): the exact origins this instance may reach at a
    /// private or loopback address, as written; parsed and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub private_reach: Option<busbar_contract::yaml::Value>,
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
            #[serde(skip_serializing_if = "Option::is_none")]
            private_reach: Option<&'a busbar_contract::yaml::Value>,
        }
        View {
            module: &self.module,
            settings: self.settings.authoring(seal),
            insecure_transport: self.insecure_transport.as_ref(),
            private_reach: self.private_reach.as_ref(),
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
                    private_reach: None,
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
                    private_reach: None,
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
    /// `private_reach` beside `module` (H-OUTBOUND-AUTHZ §3.10): the exact origins this instance may reach at a
    /// private or loopback address, as written; parsed and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub private_reach: Option<busbar_contract::yaml::Value>,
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
            #[serde(skip_serializing_if = "Option::is_none")]
            private_reach: Option<&'a busbar_contract::yaml::Value>,
        }
        View {
            module: &self.module,
            settings: self.settings.authoring(seal),
            insecure_transport: self.insecure_transport.as_ref(),
            private_reach: self.private_reach.as_ref(),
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
    /// The data-plane worker count (`advanced.worker_threads`), a whole number of 1 or more: `0`, a
    /// negative number and a non-number are refused when the configuration is read, naming the key.
    /// A count above [`MAX_WORKER_THREADS`] loads and runs as that cap, said once at boot. Read once at boot
    /// ([`data_workers_for`]), after `BUSBAR_WORKER_THREADS` and before `TOKIO_WORKER_THREADS`, as
    /// 1.5.5 ordered them; none set, one worker per CPU core this process may use
    /// ([`data_workers`]). Not in the settings patch; a document edit or a reload that changes it
    /// is reported as pending a restart.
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
    /// registration may carry its own `allow_private`; a provider reaches a private address only
    /// when its `base_url` is written in config.yaml or it sets `allow_private: true` (a
    /// catalog's `base_url` needs it); operator-infrastructure Needs retain their declared-target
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
    /// `outbound.block_private_addresses`.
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

/// The most data workers one engine runs, for every source (the key, `BUSBAR_WORKER_THREADS`,
/// `TOKIO_WORKER_THREADS`, the per-core default). 1.5.5 and the August thread-per-core tree both
/// held 128. On Unix each worker is its own OS thread, runtime and `SO_REUSEPORT` listening
/// socket per data listener, and the admission stripes are sized by it, so the count is bounded
/// by what one process can start, not by the Tokio multi-thread scheduler (which the data plane
/// does not use). A larger stated count is run as this and said once ([`worker_count_held`]); it
/// is never refused.
pub const MAX_WORKER_THREADS: usize = 128;

/// The default data-plane worker count: one worker per CPU core this process may use.
/// `std::thread::available_parallelism` reads the process's CPU affinity and, on Linux, the
/// cgroup v1/v2 CPU quota, so a container gets its CPU limit and a pinned process its cpuset.
/// Where the operating system cannot say, one worker. Never more than [`MAX_WORKER_THREADS`]. A
/// launch variable or `advanced.worker_threads` overrides it ([`data_workers_for`]).
#[must_use]
pub fn data_workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_WORKER_THREADS)
}

/// Which source stated the data-plane worker count, in the order they are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerSource {
    /// `BUSBAR_WORKER_THREADS`.
    Launch,
    /// `advanced.worker_threads`.
    Key,
    /// `TOKIO_WORKER_THREADS`.
    Fallback,
}

/// The first source that states a count, in 1.5.5's order, with what it stated.
fn stated_count(
    launch: Option<std::num::NonZeroUsize>,
    configured: Option<std::num::NonZeroUsize>,
    fallback: Option<std::num::NonZeroUsize>,
) -> Option<(WorkerSource, usize)> {
    launch
        .map(|n| (WorkerSource::Launch, n))
        .or(configured.map(|n| (WorkerSource::Key, n)))
        .or(fallback.map(|n| (WorkerSource::Fallback, n)))
        .map(|(source, n)| (source, n.get()))
}

/// The data-plane worker count the engine starts, decided once at boot in the order 1.5.5 used
/// (docs/configuration.md `advanced.worker_threads`): the first that is set decides.
///
/// 1. `launch`: `BUSBAR_WORKER_THREADS`, when it is a positive integer;
/// 2. `configured`: `advanced.worker_threads`;
/// 3. `fallback`: `TOKIO_WORKER_THREADS`, when it is a positive integer;
/// 4. one per CPU core this process may use ([`data_workers`]).
///
/// The launch variables are read by `root::retired_env` (the one place that names them), which
/// passes `None` for one unset or not a positive integer. The count run is
/// `min(stated, MAX_WORKER_THREADS)`, also above the core count (the extra workers are not
/// pinned to a core).
#[must_use]
pub fn data_workers_for(
    launch: Option<std::num::NonZeroUsize>,
    configured: Option<std::num::NonZeroUsize>,
    fallback: Option<std::num::NonZeroUsize>,
) -> usize {
    stated_count(launch, configured, fallback)
        .map_or_else(data_workers, |(_, n)| n.min(MAX_WORKER_THREADS))
}

/// The source and the count it stated when [`data_workers_for`] runs fewer than that (the stated
/// count is above [`MAX_WORKER_THREADS`]), else `None`: what boot says once.
#[must_use]
pub fn worker_count_held(
    launch: Option<std::num::NonZeroUsize>,
    configured: Option<std::num::NonZeroUsize>,
    fallback: Option<std::num::NonZeroUsize>,
) -> Option<(WorkerSource, usize)> {
    stated_count(launch, configured, fallback).filter(|&(_, n)| n > MAX_WORKER_THREADS)
}

/// What a refused `advanced.worker_threads` is said to need: the key, by name.
const WORKER_THREADS_EXPECTED: &str =
    "advanced.worker_threads as a whole number of 1 or more (data-plane workers; at most 128 run)";

/// `advanced.worker_threads`: a whole number of 1 or more, else refused naming the key. A count
/// above [`MAX_WORKER_THREADS`] loads and runs as the cap ([`data_workers_for`]). `null` is
/// absent.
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
         or by a provider whose base_url you wrote in config.yaml or that sets allow_private",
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

/// The `telemetry.response_headers:` block (formerly `advanced.response_headers:`): every
/// busbar-INJECTED response header, unified in ONE place instead of each header having its own
/// bespoke gate. Two classes, two defaults:
///
/// - the FINGERPRINTING headers (`server_timing`, `route_policy`) name the gateway or its routing
///   to any caller, so each is an opt-in toggle, default `false`;
/// - the standard SECURITY headers (`strict_transport_security`, `content_type_options`) are what
///   any HTTPS origin is expected to send and name nothing about the gateway, so they are on by
///   default; each can be tuned or switched off.
///
/// No injected header ever replaces one the answer already carries (an upstream's own, or one an
/// engine page sets). Boot-time: restart to apply.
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
    /// `Strict-Transport-Security` (RFC 6797) on every answer over a TLS connection, never over
    /// plaintext (RFC 6797 §7.2). Default on: `max-age=31536000`, no `includeSubDomains`, no
    /// `preload` (both widen the pin beyond this host, so they are the operator's to opt into).
    #[serde(default)]
    pub strict_transport_security: StrictTransportSecurityCfg,
    /// `X-Content-Type-Options: nosniff` on every answer (default `true`): a browser never sniffs
    /// an answer into a type its `Content-Type` does not state. `false` sends nothing.
    #[serde(default = "default_response_headers_content_type_options")]
    pub content_type_options: bool,
}

impl Default for ResponseHeadersCfg {
    fn default() -> Self {
        Self {
            server_timing: default_response_headers_server_timing(),
            route_policy: default_response_headers_route_policy(),
            strict_transport_security: StrictTransportSecurityCfg::default(),
            content_type_options: default_response_headers_content_type_options(),
        }
    }
}

/// `telemetry.response_headers.strict_transport_security`: the HSTS policy a TLS listener states.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StrictTransportSecurityCfg {
    /// Send the header at all (default `true`). `false` sends no `Strict-Transport-Security`.
    #[serde(default = "default_hsts_enabled")]
    pub enabled: bool,
    /// The `max-age` directive in seconds (default `31536000`, one year). `0` tells a browser to
    /// forget the host's HSTS policy (RFC 6797 §6.1.1).
    #[serde(default = "default_hsts_max_age")]
    pub max_age: u64,
    /// Add `includeSubDomains` (default `false`): every subdomain of the host is then HTTPS-only
    /// in the browser too.
    #[serde(default)]
    pub include_subdomains: bool,
    /// Add `preload` (default `false`): consent to browser preload lists. The lists also require
    /// `include_subdomains` and a `max_age` of at least one year; the engine sends what is set.
    #[serde(default)]
    pub preload: bool,
}

impl Default for StrictTransportSecurityCfg {
    fn default() -> Self {
        Self {
            enabled: default_hsts_enabled(),
            max_age: default_hsts_max_age(),
            include_subdomains: false,
            preload: false,
        }
    }
}

/// HSTS is sent by default (testssl.sh rates its absence).
const DEFAULT_HSTS_ENABLED: bool = true;
fn default_hsts_enabled() -> bool {
    DEFAULT_HSTS_ENABLED
}

/// One year, in seconds: the common `max-age` and the preload lists' floor.
pub const DEFAULT_HSTS_MAX_AGE: u64 = 31_536_000;
fn default_hsts_max_age() -> u64 {
    DEFAULT_HSTS_MAX_AGE
}

/// `X-Content-Type-Options: nosniff` is sent by default.
const DEFAULT_RESPONSE_HEADERS_CONTENT_TYPE_OPTIONS: bool = true;
fn default_response_headers_content_type_options() -> bool {
    DEFAULT_RESPONSE_HEADERS_CONTENT_TYPE_OPTIONS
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
            // into the audit chain and published with it: core's own withheld fields, the client
            // credential fields the distribution stated before any configuration is read, and the
            // owner's proof field, the one test the plane port withholds by, never a copy. Nothing
            // an image declares is read here, so `--validate`, boot and apply answer alike.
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

/// One rate card entry: `units:`, each unit a plane ledgers priced under its own name, at its rate in
/// micro-units (1e-6 abstract cost unit) per unit, parsed EXACTLY, with no float, straight into the
/// rate card's integer nano-unit representation ([`UnitRate`]). A unit the entry does not name is
/// unpriced: on a present rate card a hit on it refuses (#42), and validation refuses an entry that
/// leaves out a unit its plane declares (0 explicitly makes a unit free). Omitted from the
/// serialized form when empty.
///
/// `units` is the entry's only key. Any other key is refused, naming the upgrade: an earlier
/// release's rate card is converted to this form once, by the upgrade the first 1.6.0 boot runs on
/// that release's config, never read here.
#[derive(Debug, Serialize, Clone, PartialEq, Default)]
pub struct RateEntryCfg {
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub units: std::collections::BTreeMap<String, UnitRate>,
}

/// The refusal of a key a rate card entry does not have.
fn not_an_entry_key(key: &str) -> String {
    format!(
        "unknown field `{key}`: a rate card entry prices every unit under `units: {{<unit>: \
         <rate>}}` by the unit's name. An earlier release's rate card is converted to this form \
         once, by the upgrade the first 1.6.0 boot runs on that release's unstamped config.yaml; \
         write this entry's rates under `units`"
    )
}

impl<'de> Deserialize<'de> for RateEntryCfg {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Entry;
        impl<'de> serde::de::Visitor<'de> for Entry {
            type Value = RateEntryCfg;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a rate card entry: `units: {<unit>: <rate>}`")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<RateEntryCfg, A::Error> {
                let mut units = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key != "units" {
                        return Err(<A::Error as serde::de::Error>::custom(not_an_entry_key(
                            &key,
                        )));
                    }
                    if units.is_some() {
                        return Err(<A::Error as serde::de::Error>::duplicate_field("units"));
                    }
                    units = Some(map.next_value::<UnitsByClass>()?.0);
                }
                Ok(RateEntryCfg {
                    units: units.unwrap_or_default(),
                })
            }
        }
        d.deserialize_struct("RateEntryCfg", &["units"], Entry)
    }
}

/// `units:` as written ([`units_by_class`]).
pub(crate) struct UnitsByClass(pub(crate) std::collections::BTreeMap<String, UnitRate>);

impl<'de> Deserialize<'de> for UnitsByClass {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        units_by_class(d).map(UnitsByClass)
    }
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
    /// An entry pricing exactly `units`, each at its exact rate in nano-units per unit.
    #[must_use]
    pub fn of<'u>(units: impl IntoIterator<Item = (&'u str, u64)>) -> Self {
        RateEntryCfg {
            units: units
                .into_iter()
                .map(|(unit, nanos)| (unit.to_owned(), UnitRate::from_nanos(nanos)))
                .collect(),
        }
    }

    /// This entry AS WRITTEN: every unit its `units` map names, at exact integer nano-units per
    /// unit, a sum under the sum's own name. A unit it leaves out is absent. Money never reads this
    /// view: the rate card is built from [`RateEntryCfg::class_rates_on`], which prices a sum
    /// through its member classes.
    #[must_use]
    pub fn class_rates(&self) -> busbar_contract::billing::ClassRates {
        busbar_contract::billing::ClassRates::from_pairs(
            self.units
                .iter()
                .map(|(class, rate)| (class.as_str(), Some(rate.nanos_per_unit()))),
        )
    }

    /// THE PRICE VIEW of this entry on the rate card key `lane` (`<plane><SEP><lane>`, or an
    /// unqualified lane of the fallback plane): every class it prices, at exact integer nano-units
    /// per unit ([`RateEntryCfg::priced_on`]). A sum the lane's plane declared is priced as each of
    /// its member classes at the sum's rate, so a count of the sum times the rate is exactly the
    /// members' counts times it and nothing is charged twice. A class the entry prices twice at two
    /// rates (a sum and its member: refused by validation) holds a rate the rate card cannot hold,
    /// so a hit refuses instead of charging either. A class it leaves out is absent, so unpriced.
    #[must_use]
    pub fn class_rates_on(&self, lane: &str) -> busbar_contract::billing::ClassRates {
        busbar_contract::billing::ClassRates::from_pairs(
            self.priced_on(lane)
                .into_iter()
                .map(|(class, rate)| (class, Some(rate.nanos_per_unit()))),
        )
    }

    /// Every `(class, rate)` this entry prices on the rate card key `lane`, in `units` order: a unit
    /// that names a sum the lane's plane declared (`governance::units::declared_sums`, a sum that
    /// owns the lane) gives each of the sum's member classes at its rate; any other unit gives
    /// itself. A common measurement lane prices its classes as written. A class appears more than
    /// once exactly when the entry prices it through more than one unit
    /// ([`RateEntryCfg::priced_twice`]), or two same-named sums of the plane add it.
    #[must_use]
    pub fn priced_on<'a>(&'a self, lane: &str) -> Vec<(&'a str, UnitRate)> {
        let measured = busbar_kernel_ledger::cost::split_measurement_lane(lane).is_some();
        let mut out = Vec::with_capacity(self.units.len());
        for (unit, rate) in &self.units {
            let mut summed = false;
            for sum in crate::governance::units::declared_sums()
                .iter()
                .filter(|sum| !measured && *sum.name == **unit && sum.owns(lane))
            {
                summed = true;
                out.extend(sum.classes.iter().map(|class| (&**class, *rate)));
            }
            if !summed {
                out.push((unit.as_str(), *rate));
            }
        }
        out
    }

    /// The member classes each unit of this entry that names a sum expands to on the rate card key
    /// `lane`, through the sums installed NOW (`governance::units::declared_sums`), exactly as
    /// [`RateEntryCfg::priced_on`] expands them: by unit, the classes of every sum of that name the
    /// lane's plane declared, in declaration order. A unit that names no sum is absent; a common
    /// measurement lane expands nothing. A rate card records this when it enters the rate history
    /// (`RateCardFields::with_sums_recorded`), so a later image's members never re-price it.
    #[must_use]
    pub fn sum_members_on(&self, lane: &str) -> std::collections::BTreeMap<String, Vec<String>> {
        let mut out = std::collections::BTreeMap::new();
        if busbar_kernel_ledger::cost::split_measurement_lane(lane).is_some() {
            return out;
        }
        for unit in self.units.keys() {
            let members: Vec<String> = crate::governance::units::declared_sums()
                .iter()
                .filter(|sum| *sum.name == **unit && sum.owns(lane))
                .flat_map(|sum| sum.classes.iter().map(|class| class.to_string()))
                .collect();
            if !members.is_empty() {
                out.insert(unit.clone(), members);
            }
        }
        out
    }

    /// Every `(class, rate)` this entry prices through RECORDED sum members, in `units` order: a
    /// unit `members` names gives each of its recorded classes at its rate; any other unit gives
    /// itself. The installed sums are never read, so a rate history entry prices what it priced
    /// when it was applied, whatever a later plane image declares under the same name.
    #[must_use]
    pub fn priced_through<'a>(
        &'a self,
        members: Option<&'a std::collections::BTreeMap<String, Vec<String>>>,
    ) -> Vec<(&'a str, UnitRate)> {
        let mut out = Vec::with_capacity(self.units.len());
        for (unit, rate) in &self.units {
            match members.and_then(|members| members.get(unit)) {
                Some(classes) => out.extend(classes.iter().map(|class| (class.as_str(), *rate))),
                None => out.push((unit.as_str(), *rate)),
            }
        }
        out
    }

    /// [`RateEntryCfg::priced_through`] as the rate card's price view, as
    /// [`RateEntryCfg::class_rates_on`] builds it from the installed sums.
    #[must_use]
    pub fn class_rates_through(
        &self,
        members: Option<&std::collections::BTreeMap<String, Vec<String>>>,
    ) -> busbar_contract::billing::ClassRates {
        busbar_contract::billing::ClassRates::from_pairs(
            self.priced_through(members)
                .into_iter()
                .map(|(class, rate)| (class, Some(rate.nanos_per_unit()))),
        )
    }

    /// Every class this entry prices on `lane` through more than one of its units, with those
    /// units in `units` order: a sum and one of its members, or two sums that both add the class.
    /// Validation refuses each, naming the class and the units.
    #[must_use]
    pub fn priced_twice<'a>(&'a self, lane: &str) -> Vec<(&'a str, Vec<&'a str>)> {
        let measured = busbar_kernel_ledger::cost::split_measurement_lane(lane).is_some();
        let mut by_class: Vec<(&'a str, Vec<&'a str>)> = Vec::new();
        for unit in self.units.keys() {
            let mut classes: Vec<&'a str> = crate::governance::units::declared_sums()
                .iter()
                .filter(|sum| !measured && *sum.name == **unit && sum.owns(lane))
                .flat_map(|sum| sum.classes.iter().map(|class| &**class))
                .collect();
            if classes.is_empty() {
                classes.push(unit.as_str());
            }
            for class in classes {
                match by_class.iter_mut().find(|(seen, _)| *seen == class) {
                    Some((_, units)) if units.contains(&unit.as_str()) => {}
                    Some((_, units)) => units.push(unit.as_str()),
                    None => by_class.push((class, vec![unit.as_str()])),
                }
            }
        }
        by_class
            .into_iter()
            .filter(|(_, units)| units.len() > 1)
            .collect()
    }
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
    /// `private_reach` beside `module` (H-OUTBOUND-AUTHZ §3.10): the exact origins this instance may reach at a
    /// private or loopback address, as written; parsed and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub private_reach: Option<busbar_contract::yaml::Value>,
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
            private_reach: Option<&'a busbar_contract::yaml::Value>,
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
            private_reach: self.private_reach.as_ref(),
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
#[cfg(busbar_unit_tests = "c")]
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
#[cfg(busbar_unit_tests = "c")]
mod class_rates_tests {
    use super::RateEntryCfg;
    use busbar_kernel_ledger::cost::UnitRate;

    /// The view is exactly the `units` map: each unit at its exact nanos, a unit left out absent
    /// (unpriced), nothing else.
    #[test]
    fn a_units_entry_prices_exactly_its_units_map() {
        let entry = RateEntryCfg::of([("widgets", 7_000), ("gadgets", 0), ("widget_points", 300)]);
        let rates = entry.class_rates();
        assert_eq!(rates.get("widgets"), Some(Some(7_000)));
        assert_eq!(
            rates.get("gadgets"),
            Some(Some(0)),
            "0 is a real, free price"
        );
        assert_eq!(rates.get("widget_points"), Some(Some(300)));
        assert_eq!(rates.get("gizmos"), None, "left out is unpriced");
        assert_eq!(rates.len(), entry.units.len());
    }

    /// `units` is the entry's only key: any other is refused naming the upgrade that converts an
    /// earlier release's rate card, never parsed and ignored; a rate the card cannot hold is refused
    /// naming its unit.
    #[test]
    fn a_rate_entry_refuses_every_key_but_units_and_names_the_upgrade() {
        let entry: RateEntryCfg =
            busbar_contract::yaml::from_str("units: { widgets: 2, gadgets: \"0.5\" }\n").unwrap();
        assert_eq!(entry.units["widgets"], UnitRate::from_nanos(2_000));
        assert_eq!(entry.units["gadgets"], UnitRate::from_nanos(500));
        assert_eq!(
            busbar_contract::yaml::from_str::<RateEntryCfg>("{}\n").unwrap(),
            RateEntryCfg::default(),
            "an entry naming no unit prices none"
        );
        let err = busbar_contract::yaml::from_str::<RateEntryCfg>("widget_points: 2\n")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unknown field `widget_points`: a rate card entry")
                && err.contains("upgrade the first 1.6.0 boot runs"),
            "{err}"
        );
        let err = busbar_contract::yaml::from_str::<RateEntryCfg>("units: { widgets: 0.5 }\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("units.widgets"), "{err}");
        let json = busbar_contract::json::to_vec(&entry).unwrap();
        assert_eq!(
            busbar_contract::json::parse_foreign::<RateEntryCfg>(&json).unwrap(),
            entry,
            "the stored form reads back to the same entry"
        );
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/audit_docs_truth.rs"]
mod audit_docs_truth;
