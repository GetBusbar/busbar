// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MEDIA-ANSWER-FIRST (PM ruling): a session that holds an accepted media session answers its caller first and
//! states its one FORWARD after that answer; core has no stage at which a walk after the answer can be shown to
//! hooks. A route that can take media sessions (it has a media listen address, `<plane>.routes.<id>.media.listen`:
//! without one no media session is ever accepted on it) on a plane instance that hooks reach is therefore refused
//! here, when the configuration is validated, never at call time. The session's own call-time refusal of such a
//! walk stays as defence in depth.

use crate::config::RootCfg;
use crate::diagnostics::coded;
use crate::plane_driver::native_hook_bindings::Inputs;

/// One BUSBAR-3174 refusal per route with a media listen address whose plane instance hooks reach
/// ([`Inputs::attaches_hooks`]), in (plane instance, route) order. A plane instance whose hook inputs cannot be
/// captured is refused by its own rules elsewhere, not here.
pub(super) fn media_routes_with_hooks(cfg: &RootCfg) -> Vec<String> {
    let mut refused = Vec::new();
    let mut judged: Option<(&str, bool)> = None;
    for (plane, route) in cfg.min3.route_media.keys() {
        let hooked = match judged {
            Some((seen, hooked)) if seen == &**plane => hooked,
            _ => {
                let hooked = Inputs::capture(cfg, plane.to_string(), None)
                    .is_ok_and(|inputs| inputs.attaches_hooks());
                judged = Some((&**plane, hooked));
                hooked
            }
        };
        if hooked {
            refused.push(coded::config_media_route_hooked(plane, route).into());
        }
    }
    refused
}
