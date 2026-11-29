// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport request encoders and answer decoders (IF §8.8). `encode_path` and `encode_keying` write the
//! EV_PATH and EV_KEYING arguments, one record each (R6b, busbar#256). The codec lives in the SDK
//! (`busbar_plugin_sdk::host_side::codec::transport`); core calls it through here.

pub use busbar_plugin_sdk::host_side::codec::transport::{
    decode_declares, decode_listener_slots, decode_offer, encode_keying, encode_path, Offer,
};
