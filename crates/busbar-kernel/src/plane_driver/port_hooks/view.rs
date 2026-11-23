// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_abi::fail::fact::{
    PJ_END_USER, PJ_MAX_TOKENS, PJ_MESSAGE_COUNT, PJ_STREAM, PJ_SYSTEM_CHARS, PJ_TEXT_COMPLETE,
    PJ_TOTAL_CHARS,
};
use busbar_ports::{FactRef, FactVal};

use super::Call;

/// One hook call's signals, on the stack up to 32 (the projection's facts plus the call's own).
pub(super) type Signals<'a> = smallvec::SmallVec<[(u32, FactRef<'a>); 32]>;

/// One hook call's request projection fields (P_FIELD), name → value, on the stack.
pub(super) type Fields<'a> = smallvec::SmallVec<[(&'a str, FactRef<'a>); 12]>;

/// The name a projected request fact is handed to a hook under (P_FIELD). The plane answers the
/// generic projection keys (PJ_*); core names only the kind-level size, shape and grant keys and
/// copies no other key: every field the serving plane's own nouns describe (its subject member,
/// its counts of declared parts, anything derived from them) reaches a hook only by the name the
/// plane states for it (PROJECT_FIELD, declared as D_PROJECT_KEY).
fn field_name(key: u32) -> Option<&'static str> {
    Some(match key {
        PJ_TOTAL_CHARS => "total_chars",
        PJ_MESSAGE_COUNT => "message_count",
        PJ_SYSTEM_CHARS => "system_chars",
        PJ_STREAM => "stream",
        PJ_MAX_TOKENS => "max_tokens",
        PJ_END_USER => "end_user",
        PJ_TEXT_COMPLETE => "request_text_complete",
        _ => return None,
    })
}

/// Whether a field the plane stated by its own name (PROJECT_FIELD) is lent to a call: the end user
/// only when the call receives the identity, whether the text was read whole only beside the
/// content (as PJ_END_USER and PJ_TEXT_COMPLETE are); every other field always.
pub(super) fn lends_field(name: &str, identity: bool, content: bool) -> bool {
    (name != super::FIELD_END_USER || identity) && (name != super::FIELD_TEXT_COMPLETE || content)
}

/// The request projection fields of one call, from exactly the facts [`signals`] lent it (so a field
/// the call is not granted is never among them), plus the request's ingress protocol, then the
/// fields the plane stated by its own names that [`lends_field`] lends (`identity`: the call
/// receives the caller; `content`: it receives the content). A name the plane stated replaces
/// core's name for a generic key.
pub(super) fn fields<'a>(
    lent: &[(u32, FactRef<'a>)],
    plane: &'a [(Box<str>, Box<str>)],
    identity: bool,
    content: bool,
    ingress_protocol: &'a str,
) -> Fields<'a> {
    let named = || {
        plane
            .iter()
            .filter(move |(name, _)| lends_field(name, identity, content))
    };
    let stated = |name: &str| named().any(|(held, _)| &**held == name);
    let mut out = Fields::new();
    if !stated("ingress_protocol") {
        out.push(("ingress_protocol", FactRef::Text(ingress_protocol)));
    }
    for &(key, value) in lent {
        let Some(name) = field_name(key) else {
            continue;
        };
        if stated(name) {
            continue;
        }
        out.push((name, value));
    }
    out.extend(named().map(|(name, value)| (&**name, FactRef::Text(value))));
    out
}

/// Borrow the exact typed plane projection for one configured hook call: PJ_END_USER only when the
/// call receives the identity, PJ_TEXT_COMPLETE only when it receives the content.
pub(super) fn signals<'a>(facts: &'a [(u32, FactVal)], call: &Call, content: bool) -> Signals<'a> {
    let identity = super::call::lends_caller(call);
    let mut out = Signals::new();
    out.extend(
        facts
            .iter()
            .filter(|(key, _)| *key != PJ_END_USER || identity)
            .filter(|(key, _)| *key != PJ_TEXT_COMPLETE || content)
            .map(|(key, value)| {
                let value = match value {
                    FactVal::U(value) => FactRef::U(*value),
                    FactVal::Text(value) => FactRef::Text(value),
                };
                (*key, value)
            }),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PolicyOnError, PromptAccess, UserAccess};
    use busbar_plugin_abi::fail::fact::{PJ_MODEL, PJ_TOOL_COUNT};
    use busbar_plugin_abi::kinds::hook::hook as abi;
    use busbar_ports::hook::{HookCall, HookPort, HookView};
    use busbar_ports::CallCx;
    use std::sync::Arc;
    use std::time::Duration;

    struct WantsIdentity;
    impl HookPort for WantsIdentity {
        fn points(&self) -> u32 {
            1 << abi::POINT_ROUTE
        }
        fn facts(&self) -> u64 {
            // Every bit an image could declare, the retired identity bit (4) among them.
            u64::MAX
        }
        fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
            unreachable!("projection construction makes no plugin call")
        }
    }

    #[test]
    fn a_native_hook_demand_never_grants_end_user_access() {
        let call = Call {
            name: Arc::from("shape-only"),
            port: Arc::new(WantsIdentity),
            timeout: Duration::from_secs(1),
            output_window: crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
            prompt: PromptAccess::No,
            user: UserAccess::No,
            signals: Default::default(),
            on_error: PolicyOnError::Reject,
            on_empty: PolicyOnError::Reject,
            fallbacks: Vec::new(),
            strategy: None,
            child_dispatch: None,
            meter: Default::default(),
        };
        let facts = vec![
            (PJ_END_USER, FactVal::Text("private-user".into())),
            (
                busbar_plugin_abi::fail::fact::PJ_MESSAGE_COUNT,
                FactVal::U(7),
            ),
        ];
        let view = signals(&facts, &call, true);
        assert!(!view.iter().any(|(key, _)| *key == PJ_END_USER));
        assert!(matches!(view.as_slice(), [(_, FactRef::U(7))]));
    }

    fn call_with(prompt: PromptAccess, user: UserAccess) -> Call {
        Call {
            name: Arc::from("fields"),
            port: Arc::new(WantsIdentity),
            timeout: Duration::from_secs(1),
            output_window: crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
            prompt,
            user,
            signals: Default::default(),
            on_error: PolicyOnError::Reject,
            on_empty: PolicyOnError::Reject,
            fallbacks: Vec::new(),
            strategy: None,
            child_dispatch: None,
            meter: Default::default(),
        }
    }

    fn projected() -> Vec<(u32, FactVal)> {
        vec![
            (PJ_MODEL, FactVal::Text("asked-model".into())),
            (PJ_TOTAL_CHARS, FactVal::U(21)),
            (PJ_MESSAGE_COUNT, FactVal::U(2)),
            (PJ_TOOL_COUNT, FactVal::U(1)),
            (PJ_SYSTEM_CHARS, FactVal::U(4)),
            (PJ_STREAM, FactVal::U(0)),
            (PJ_MAX_TOKENS, FactVal::U(64)),
            (PJ_END_USER, FactVal::Text("end-user-9".into())),
            (PJ_TEXT_COMPLETE, FactVal::U(1)),
        ]
    }

    fn named<'a>(fields: &Fields<'a>) -> Vec<(&'a str, String)> {
        fields
            .iter()
            .map(|(name, value)| {
                let text = match value {
                    FactRef::U(n) => n.to_string(),
                    FactRef::Text(text) => (*text).to_owned(),
                };
                (*name, text)
            })
            .collect()
    }

    /// docs/hooks.md:271: every hook is shown the request's shape by name; the end user only with
    /// `user: ro`, and whether the content is whole only beside the content. The fields the
    /// plane's own nouns describe reach the hook only by the names the plane states for them.
    #[test]
    fn an_ungranted_call_is_shown_the_request_shape_by_name_and_nothing_more() {
        let facts = projected();
        let call = call_with(PromptAccess::No, UserAccess::No);
        let lent = signals(&facts, &call, false);
        let plane: Vec<(Box<str>, Box<str>)> = vec![
            ("model".into(), "asked-model".into()),
            ("has_tools".into(), "1".into()),
            ("tool_count".into(), "1".into()),
        ];
        assert_eq!(
            named(&fields(&lent, &plane, false, false, "alpha-chat")),
            [
                ("ingress_protocol", "alpha-chat".to_owned()),
                ("total_chars", "21".to_owned()),
                ("message_count", "2".to_owned()),
                ("system_chars", "4".to_owned()),
                ("stream", "0".to_owned()),
                ("max_tokens", "64".to_owned()),
                ("model", "asked-model".to_owned()),
                ("has_tools", "1".to_owned()),
                ("tool_count", "1".to_owned()),
            ]
        );
    }

    /// Core names no plane-noun key itself: a projected key the plane did not state by name is
    /// not handed to a hook under any core-chosen name.
    #[test]
    fn a_plane_noun_key_the_plane_did_not_name_is_not_shown() {
        let facts = projected();
        let call = call_with(PromptAccess::No, UserAccess::No);
        let lent = signals(&facts, &call, false);
        let shown = named(&fields(&lent, &[], false, false, "alpha-chat"));
        assert!(!shown
            .iter()
            .any(|(name, _)| *name == "model" || *name == "has_tools" || *name == "tool_count"));
        assert_eq!(shown.len(), 6);
    }

    #[test]
    fn a_call_granted_prompt_and_user_is_also_shown_the_end_user_and_the_content_flag() {
        let facts = projected();
        let call = call_with(PromptAccess::Ro, UserAccess::Ro);
        let lent = signals(&facts, &call, true);
        let shown = named(&fields(&lent, &[], true, true, "alpha-chat"));
        assert!(shown.contains(&("end_user", "end-user-9".to_owned())));
        assert!(shown.contains(&("request_text_complete", "1".to_owned())));
        assert_eq!(shown.len(), 8);
    }

    /// E01 phase 2 item 5 (ARCH-E13): the fields a plane states by its own names (PROJECT_FIELD)
    /// are shown by those names on the same grant as the generic ones (`end_user` only with
    /// `user: ro`, `request_text_complete` only beside the content), and a name the plane states
    /// replaces core's name for the same generic key: one `model`, the plane's.
    #[test]
    fn plane_named_fields_are_shown_by_their_names_on_the_same_grant() {
        let facts = projected();
        let plane: Vec<(Box<str>, Box<str>)> = vec![
            ("model".into(), "plane-model".into()),
            ("turns".into(), "3".into()),
            ("end_user".into(), "plane-user".into()),
            ("request_text_complete".into(), "1".into()),
        ];

        let call = call_with(PromptAccess::No, UserAccess::No);
        let lent = signals(&facts, &call, false);
        let shown = named(&fields(&lent, &plane, false, false, "alpha-chat"));
        assert!(shown.contains(&("model", "plane-model".to_owned())));
        assert!(!shown.contains(&("model", "asked-model".to_owned())));
        assert!(shown.contains(&("turns", "3".to_owned())));
        assert!(!shown
            .iter()
            .any(|(name, _)| *name == "end_user" || *name == "request_text_complete"));

        let call = call_with(PromptAccess::Ro, UserAccess::Ro);
        let lent = signals(&facts, &call, true);
        let shown = named(&fields(&lent, &plane, true, true, "alpha-chat"));
        assert!(shown.contains(&("end_user", "plane-user".to_owned())));
        assert!(!shown.contains(&("end_user", "end-user-9".to_owned())));
        assert!(shown.contains(&("request_text_complete", "1".to_owned())));
        assert_eq!(shown.iter().filter(|(name, _)| *name == "model").count(), 1);
        assert!(lends_field("turns", false, false));
        assert!(!lends_field("end_user", false, true));
        assert!(!lends_field("request_text_complete", true, false));
    }
}
