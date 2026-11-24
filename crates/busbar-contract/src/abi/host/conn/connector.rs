// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST CONNECTOR, mechanism-shaped (`BUSBAR-1.6.0.md` THE DESIGN, the connections section):

/// A need's `egress_class`: the connector's default class.
pub const EGRESS_DEFAULT: u32 = 0;
/// A need's `egress_class` `provider`: upstreams a plane reaches — the allow-list, and cloud
pub const EGRESS_PROVIDER: u32 = 1;
/// A need's `egress_class` `operator-infrastructure`: databases, secret services, directories —
///
/// The class is a property of a CONFIG-DECLARED target, never a plugin's choice: `dest.judge`
/// refuses it (BUSBAR-6014), and a need over a FRAMED transport in this class must
/// name its target from config (`target_from`) or it is refused at declaration (BUSBAR-6017). A
/// CARRIER need (`tcp`, `unix`) in this class without `target_from` is DEPRECATED: honoured in
/// 1.6.x, refused from 1.7.0.
pub const EGRESS_OPERATOR_INFRASTRUCTURE: u32 = 2;
/// A need's `egress_class` `open-web`: public destinations over a secure connection only.
pub const EGRESS_OPEN_WEB: u32 = 3;
/// A need's `egress_class` `loopback-allowed`: a secure connection, or plaintext to loopback; the
pub const EGRESS_LOOPBACK_ALLOWED: u32 = 4;
