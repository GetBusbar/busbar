// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[path = "export_ports.rs"]
pub(crate) mod ports;

/// The root's export axis. Every export sink is a MIN-3 image: a module word is answered from the
/// read's admitted images (their signer and linkage), and the export instance itself is opened by the
/// boot walk (`min3_boot`) and pumped through `busbar_plugin_loader::export_pump`. Its
/// `ExportAxis` impl is asked only while a configuration is admitted, so it lives in
/// `off_path::exports`.
#[derive(Debug)]
pub struct RootExports;

pub static EXPORTS: RootExports = RootExports;
