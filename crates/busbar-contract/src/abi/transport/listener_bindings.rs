// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The old path of the listener bindings: their definitions live in
//! [`crate::transport::listener_bindings`]. This re-export goes when `abi/` does.

pub use crate::transport::listener_bindings::{
    read, resolve, ListenerBinding, EXT_LISTENER_BINDINGS,
};
