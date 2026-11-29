// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Auth request encoders and answer/describe decoders (IF §8.8, §8.3). The bytes are read and written by the sdk
//! (`busbar_plugin_sdk::host_side::codec::auth`); these are the names core's callers have always used.

pub use busbar_plugin_sdk::host_side::codec::auth::{
    chain_state, decode_authorization_statement, decode_frame, decode_issued_shape, decode_serve,
    encode_frame, encode_login, encode_outbound, encode_serve, encode_verify_io, CHAIN_STATE,
};
