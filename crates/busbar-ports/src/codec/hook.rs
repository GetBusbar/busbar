// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook request encoders and describe decoders (IF §8.8). The bytes are read and written by the sdk
//! (`busbar_plugin_sdk::host_side::codec::hook`); this file hands core's fact values to it.

pub use busbar_plugin_sdk::host_side::codec::hook::{
    decode_verdict, decode_words, encode_view, CAPACITY_PREFIX, CONVERSATION_TYPE,
};
