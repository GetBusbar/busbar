// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed ABI call proxies for each of the seven plugin kinds, delegating packing to the SDK.

pub mod auth;
pub mod export;
pub mod hook;
pub mod plane;
pub mod secret;
pub mod store;
pub mod transport;

macro_rules! proxy {
    ($Marker:ident) => {
        /// Typed call proxy bound to a live plugin instance of this kind.
        #[derive(Clone)]
        pub struct Proxy {
            to: $crate::call::Bound<busbar_plugin_sdk::ffi::kind::$Marker>,
        }

        impl Proxy {
            /// Binds `inst` to this kind's proxy, returning `None` if the instance has a different kind.
            pub fn bind(
                inst: std::sync::Arc<busbar_plugin_sdk::host_side::driver::Instance>,
            ) -> Option<Self> {
                Some(Proxy {
                    to: $crate::call::Bound::bind(inst)?,
                })
            }

            pub fn instance(
                &self,
            ) -> &std::sync::Arc<busbar_plugin_sdk::host_side::driver::Instance> {
                self.to.instance()
            }
        }
    };
}
pub(crate) use proxy;
