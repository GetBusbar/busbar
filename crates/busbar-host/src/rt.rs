// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Single-threaded tokio runtime constructor.

pub fn current_thread() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_unpark(|| {
            busbar_plugin_sdk::host_side::refresh_mono_ns();
        })
        .build()
}
