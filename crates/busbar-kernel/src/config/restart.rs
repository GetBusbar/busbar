// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Private boot-applied configuration comparisons. No readback or serialization of held values.
use super::{DeployCfg, PluginsCfg, RootCfg, SecretModuleCfg, StoreCfg, TlsCfg};
use std::collections::BTreeMap;

#[derive(Clone)]
pub(crate) struct Root {
    listen: String,
    admin_listen: String,
    tls: Option<TlsCfg>,
    admin_tls: Option<TlsCfg>,
    store: Option<StoreCfg>,
    secrets: BTreeMap<String, SecretModuleCfg>,
    plugins: PluginsCfg,
    limits: super::LimitsResolved,
}

fn same_yaml(
    a: &Option<busbar_contract::yaml::Value>,
    b: &Option<busbar_contract::yaml::Value>,
) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => busbar_contract::yaml::same_tree(a, b),
        (None, None) => true,
        _ => false,
    }
}

fn same_store(a: &Option<StoreCfg>, b: &Option<StoreCfg>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            a.module == b.module
                && a.settings == b.settings
                && same_yaml(&a.insecure_transport, &b.insecure_transport)
        }
        (None, None) => true,
        _ => false,
    }
}

fn same_secrets(
    a: &BTreeMap<String, SecretModuleCfg>,
    b: &BTreeMap<String, SecretModuleCfg>,
) -> bool {
    a.len() == b.len()
        && a.iter().all(|(name, a)| {
            b.get(name).is_some_and(|b| {
                a.module == b.module
                    && a.settings == b.settings
                    && same_yaml(&a.insecure_transport, &b.insecure_transport)
            })
        })
}

/// The established response spelling for the typed settings endpoint.
fn typed_name(path: &str) -> Option<&'static str> {
    Some(match path {
        "/listen" => "listen",
        "/tls" => "tls",
        "/admin_listen" => "admin_listen",
        "/admin_tls" => "admin_tls",
        "/admin_require_mtls" => "admin_require_mtls",
        "/store" => "store",
        "/limits/upstream_request_timeout_secs" => "limits.upstream_request_timeout_secs",
        "/limits/idle_conns_per_host" => "limits.idle_conns_per_host",
        "/limits/idle_conn_timeout_secs" => "limits.idle_conn_timeout_secs",
        "/limits/max_inbound_concurrent" => "limits.max_inbound_concurrent",
        "/telemetry/response_headers" => "advanced.response_headers",
        _ => return None,
    })
}

fn update_marker(paths: &mut Vec<String>, canonical: &str, changed: bool) {
    let alias = typed_name(canonical);
    paths.retain(|path| path != canonical && (changed || Some(path.as_str()) != alias));
    if changed {
        paths.push(canonical.to_owned());
    }
}

impl crate::state::App {
    /// Include the typed endpoint's established names for settings still awaiting restart.
    pub fn include_typed_restart_names(&mut self, touched: &[String]) {
        for field in touched {
            if self
                .config_pending_restart
                .iter()
                .any(|path| typed_name(path) == Some(field.as_str()))
                && !self.config_pending_restart.contains(field)
            {
                self.config_pending_restart.push(field.clone());
            }
        }
    }
}

impl Root {
    pub(crate) fn capture(cfg: &RootCfg, plugins: &PluginsCfg) -> Self {
        Self {
            listen: cfg.listen.clone(),
            admin_listen: cfg.admin_listen.clone(),
            tls: cfg.tls.clone(),
            admin_tls: cfg.admin_tls.clone(),
            store: cfg.store.clone(),
            secrets: cfg.secrets.clone(),
            plugins: plugins.clone(),
            limits: cfg.limits.clone(),
        }
    }

    pub(crate) fn update_pending(&self, boot: &Self, paths: &mut Vec<String>) {
        macro_rules! changed {
            ($path:literal, $a:expr, $b:expr) => {
                update_marker(paths, $path, $a != $b);
            };
        }
        changed!("/listen", self.listen, boot.listen);
        changed!("/admin_listen", self.admin_listen, boot.admin_listen);
        changed!("/tls", self.tls, boot.tls);
        changed!("/admin_tls", self.admin_tls, boot.admin_tls);
        changed!("/store", same_store(&self.store, &boot.store), true);
        changed!("/secrets", same_secrets(&self.secrets, &boot.secrets), true);
        changed!("/plugins", self.plugins, boot.plugins);
        changed!(
            "/limits/upstream_request_timeout_secs",
            self.limits.upstream_request_timeout_secs,
            boot.limits.upstream_request_timeout_secs
        );
        changed!(
            "/limits/idle_conns_per_host",
            self.limits.idle_conns_per_host,
            boot.limits.idle_conns_per_host
        );
        changed!(
            "/limits/idle_conn_timeout_secs",
            self.limits.idle_conn_timeout_secs,
            boot.limits.idle_conn_timeout_secs
        );
        changed!(
            "/limits/max_inbound_concurrent",
            self.limits.max_inbound_concurrent,
            boot.limits.max_inbound_concurrent
        );
        changed!(
            "/outbound/http1_only",
            self.limits.upstream_http1_only,
            boot.limits.upstream_http1_only
        );
        changed!(
            "/outbound/h2_prior_knowledge",
            self.limits.upstream_h2_prior_knowledge,
            boot.limits.upstream_h2_prior_knowledge
        );
    }

    #[cfg(test)]
    fn changed(&self, boot: &Self) -> Vec<String> {
        let mut paths = Vec::new();
        self.update_pending(boot, &mut paths);
        paths
    }
}

#[derive(Clone)]
pub(crate) struct Source {
    deregister_delay: std::time::Duration,
    headers: super::ResponseHeadersCfg,
    records: super::RecordsCfg,
    admin_mtls: bool,
    /// The boot-bound security settings: the destination guard, the login-limit source reader
    /// and the outbound trust store read them once at boot.
    trusted_proxies: Vec<String>,
    forwarded_header: Option<String>,
    block_private_addresses: bool,
    proxy_resolution: super::tls::ProxyResolution,
    tls: super::tls::OutboundTlsCfg,
    /// The data-plane worker count (`advanced.worker_threads`): the workers are started once at
    /// boot.
    worker_threads: Option<std::num::NonZeroUsize>,
    /// The operator's `node.id`: the node's stable identity is decided once at boot.
    node_id: Option<String>,
}

impl Source {
    const DEREGISTER_DELAY_PATH: &'static str = "/shutdown/deregister_delay";
    const RESPONSE_HEADERS_PATH: &'static str = "/telemetry/response_headers";

    fn update_pending(&self, boot: &Self, paths: &mut Vec<String>) {
        let markers = [
            (
                Self::DEREGISTER_DELAY_PATH,
                self.deregister_delay != boot.deregister_delay,
            ),
            (Self::RESPONSE_HEADERS_PATH, self.headers != boot.headers),
            ("/records", self.records != boot.records),
            ("/admin_require_mtls", self.admin_mtls != boot.admin_mtls),
            (
                "/client_address/trusted_proxies",
                self.trusted_proxies != boot.trusted_proxies,
            ),
            (
                "/client_address/header",
                self.forwarded_header != boot.forwarded_header,
            ),
            (
                "/outbound/block_private_addresses",
                self.block_private_addresses != boot.block_private_addresses,
            ),
            (
                "/outbound/proxy_resolution",
                self.proxy_resolution != boot.proxy_resolution,
            ),
            ("/outbound/tls", self.tls != boot.tls),
            (
                "/advanced/worker_threads",
                self.worker_threads != boot.worker_threads,
            ),
            ("/node/id", self.node_id != boot.node_id),
        ];
        for (path, changed) in markers {
            update_marker(paths, path, changed);
        }
    }

    fn capture(cfg: &DeployCfg) -> Self {
        Self {
            deregister_delay: cfg.shutdown.delay(),
            headers: cfg.telemetry.response_headers.clone(),
            records: cfg.records.clone(),
            admin_mtls: cfg.admin_require_mtls,
            trusted_proxies: cfg.client_address.trusted_proxies.clone(),
            forwarded_header: cfg.client_address.header.clone(),
            block_private_addresses: cfg.outbound.block_private_addresses,
            proxy_resolution: cfg.outbound.proxy_resolution,
            tls: cfg.outbound.tls.clone(),
            worker_threads: cfg.advanced.worker_threads,
            node_id: cfg.node.id.clone(),
        }
    }

    #[cfg(test)]
    fn changed(&self, boot: &Self) -> Vec<String> {
        let mut paths = Vec::new();
        self.update_pending(boot, &mut paths);
        paths
    }
}

impl crate::state::App {
    /// The operator's `node.id` as this process booted with it (the boot document's), `None`
    /// when it states none: the boot decides the node's stable identity from it once.
    #[must_use]
    pub fn boot_node_id(&self) -> Option<&str> {
        self.boot_restart_source.as_ref()?.node_id.as_deref()
    }
}

pub(crate) fn capture_documents(app: &mut crate::state::App, cfg: &DeployCfg) {
    let candidate = Source::capture(cfg);
    if let Some(boot) = &app.boot_restart_source {
        candidate.update_pending(boot, &mut app.config_pending_restart);
        app.config_pending_restart.sort();
        app.config_pending_restart.dedup();
    } else {
        app.boot_restart_source = Some(std::sync::Arc::new(candidate));
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod tests {
    use super::*;

    fn baseline() -> Root {
        Root {
            listen: "127.0.0.1:8080".into(),
            admin_listen: "127.0.0.1:8081".into(),
            tls: None,
            admin_tls: None,
            store: None,
            secrets: BTreeMap::new(),
            plugins: PluginsCfg::default(),
            limits: super::super::LimitsResolved::default(),
        }
    }

    #[test]
    fn reverted_root_marker_is_removed_without_losing_other_restart_reasons() {
        let boot = baseline();
        let mut candidate = boot.clone();
        candidate.limits.idle_conns_per_host += 1;
        let mut pending = vec!["/shutdown/deregister_delay".to_owned()];
        candidate.update_pending(&boot, &mut pending);
        assert_eq!(
            pending,
            ["/shutdown/deregister_delay", "/limits/idle_conns_per_host"]
        );
        boot.update_pending(&boot, &mut pending);
        assert_eq!(pending, ["/shutdown/deregister_delay"]);
    }

    #[test]
    fn boot_listener_changes_are_not_live_limits() {
        let boot = baseline();
        let mut next = boot.clone();
        next.listen = "127.0.0.1:9090".into();
        next.limits.request_body_max_bytes += 1;
        // Removed advanced keys remain refused by config's
        // removed_pre_release_limits_and_drain_keys_are_refused_as_unknown test;
        // they cannot become restart state.
        assert_eq!(next.changed(&boot), ["/listen"]);
        assert!(boot.changed(&boot).is_empty());
        // Rebuilding another generation cannot reset the immutable boot comparison.
        assert_eq!(next.clone().changed(&boot), next.changed(&boot));
        // A fresh process binds the new configuration as its baseline.
        assert!(next.changed(&next).is_empty());
    }

    #[test]
    fn changed_tls_reference_is_detected_even_when_readback_presence_is_unchanged() {
        let sources = crate::config::secret::fixture_sources();
        let tls = TlsCfg {
            cert: super::super::SecretRef::template("CERT_A", &sources).unwrap(),
            key: super::super::SecretRef::template("KEY_A", &sources).unwrap(),
            client_ca: None,
            client_auth: Default::default(),
        };
        let mut boot = baseline();
        boot.tls = Some(tls.clone());
        let mut next = boot.clone();
        next.tls = Some(TlsCfg {
            cert: super::super::SecretRef::template("CERT_B", &sources).unwrap(),
            ..tls
        });
        assert_eq!(next.changed(&boot), ["/tls"]);
    }

    #[test]
    fn connector_protocol_changes_use_authored_outbound_paths() {
        let boot = baseline();
        let mut next = boot.clone();
        next.limits.upstream_http1_only = !boot.limits.upstream_http1_only;
        next.limits.upstream_h2_prior_knowledge = !boot.limits.upstream_h2_prior_knowledge;
        assert_eq!(
            next.changed(&boot),
            ["/outbound/http1_only", "/outbound/h2_prior_knowledge"]
        );
        let mut live = boot.clone();
        live.limits.request_body_max_bytes += 1;
        assert!(live.changed(&boot).is_empty());
    }

    #[test]
    fn source_only_headers_and_mtls_changes_are_not_lost_by_resolution() {
        let mut deploy: DeployCfg = busbar_contract::yaml::from_str("{}").unwrap();
        let boot = Source::capture(&deploy);
        deploy.telemetry.response_headers.server_timing =
            !deploy.telemetry.response_headers.server_timing;
        deploy.admin_require_mtls = !deploy.admin_require_mtls;
        let next = Source::capture(&deploy);
        assert_eq!(
            next.changed(&boot),
            ["/telemetry/response_headers", "/admin_require_mtls"]
        );
        assert!(next.changed(&next).is_empty());
    }

    /// These five are read once at boot (the destination guard, the login-limit source reader, the
    /// outbound trust store), so a changed value is stored but not in force until a restart.
    #[test]
    fn boot_bound_security_settings_report_a_pending_restart() {
        let mut deploy: DeployCfg = busbar_contract::yaml::from_str("{}").unwrap();
        let boot = Source::capture(&deploy);
        deploy.client_address.trusted_proxies = vec!["10.0.0.0/8".to_owned()];
        deploy.client_address.header = Some("forwarded".to_owned());
        deploy.outbound.block_private_addresses = !deploy.outbound.block_private_addresses;
        deploy.outbound.proxy_resolution = crate::config::tls::ProxyResolution::Proxy;
        deploy.outbound.tls = busbar_contract::yaml::from_str("roots: none\n").unwrap();
        let next = Source::capture(&deploy);
        assert_eq!(
            next.changed(&boot),
            [
                "/client_address/trusted_proxies",
                "/client_address/header",
                "/outbound/block_private_addresses",
                "/outbound/proxy_resolution",
                "/outbound/tls"
            ]
        );
        let mut pending = next.changed(&boot);
        pending.push("/listen".to_owned());
        boot.update_pending(&boot, &mut pending);
        assert_eq!(pending, ["/listen"]);
        assert!(next.changed(&next).is_empty());
    }

    #[test]
    fn changing_only_a_secret_instance_module_requires_restart() {
        let mut boot = baseline();
        boot.secrets.insert(
            "credentials".into(),
            busbar_contract::yaml::from_str("module: source-a\nsettings: {key: unchanged}\n")
                .unwrap(),
        );
        let mut next = boot.clone();
        next.secrets.get_mut("credentials").unwrap().module = "source-b".into();
        assert_eq!(next.changed(&boot), ["/secrets"]);
        assert_eq!(next.clone().changed(&boot), ["/secrets"]);
        assert!(boot.changed(&boot).is_empty());
        assert!(next.changed(&next).is_empty());
    }

    #[test]
    fn opaque_store_and_secret_settings_compare_without_public_serialization() {
        let mut boot = baseline();
        boot.store = Some(
            busbar_contract::yaml::from_str("module: neutral\nsettings: {x: first}\n").unwrap(),
        );
        boot.secrets.insert(
            "secret".into(),
            busbar_contract::yaml::from_str("module: neutral-secret\nsettings: {x: first}\n")
                .unwrap(),
        );
        let mut next = boot.clone();
        next.store = Some(
            busbar_contract::yaml::from_str("module: neutral\nsettings: {x: second}\n").unwrap(),
        );
        next.secrets.insert(
            "secret".into(),
            busbar_contract::yaml::from_str("module: neutral-secret\nsettings: {x: second}\n")
                .unwrap(),
        );
        assert_eq!(next.changed(&boot), ["/store", "/secrets"]);
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod shutdown_tests {
    use super::*;

    #[test]
    fn stored_deregister_delay_changes_report_restart_without_rewriting_boot() {
        let mut document: DeployCfg = busbar_contract::yaml::from_str("{}").unwrap();
        let boot = Source::capture(&document);
        document.shutdown.deregister_delay = Some(std::time::Duration::from_secs(5));
        let changed = Source::capture(&document);
        assert_eq!(changed.changed(&boot), ["/shutdown/deregister_delay"]);
        assert_eq!(boot.deregister_delay, std::time::Duration::ZERO);
        assert!(
            changed.changed(&changed).is_empty(),
            "the next boot consumes the stored value"
        );
        document.shutdown = Default::default();
        let mut pending = vec!["/limits/idle_conns_per_host".to_owned()];
        changed.update_pending(&boot, &mut pending);
        assert_eq!(
            pending,
            ["/limits/idle_conns_per_host", "/shutdown/deregister_delay"]
        );
        Source::capture(&document).update_pending(&boot, &mut pending);
        assert_eq!(pending, ["/limits/idle_conns_per_host"]);
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod worker_threads_restart_tests {
    use super::*;

    /// PM-DECIDES-1124 item 13: the data-plane workers are started once at boot, so a generation
    /// (a reload or a document edit) that changes `advanced.worker_threads` reports a pending
    /// restart, and one that puts the boot value back clears it.
    #[test]
    fn a_changed_worker_count_reports_a_pending_restart() {
        let mut document: DeployCfg = busbar_contract::yaml::from_str("{}").unwrap();
        let boot = Source::capture(&document);
        document.advanced.worker_threads = std::num::NonZeroUsize::new(2);
        let changed = Source::capture(&document);
        assert_eq!(changed.changed(&boot), ["/advanced/worker_threads"]);
        let mut pending = Vec::new();
        changed.update_pending(&boot, &mut pending);
        assert_eq!(pending, ["/advanced/worker_threads"]);
        document.advanced.worker_threads = None;
        Source::capture(&document).update_pending(&boot, &mut pending);
        assert!(pending.is_empty(), "{pending:?}");
    }
}
