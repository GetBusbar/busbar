// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_abi::fail::fact::{
    PJ_END_USER, PJ_MAX_TOKENS, PJ_MESSAGE_COUNT, PJ_MODEL, PJ_STREAM, PJ_SYSTEM_CHARS,
    PJ_TEXT_COMPLETE, PJ_TOOL_COUNT, PJ_TOTAL_CHARS,
};
use busbar_ports::{FactRef, FactVal};

use super::Call;

/// One hook call's signals, on the stack up to 32 (the projection's facts plus the call's own).
pub(super) type Signals<'a> = smallvec::SmallVec<[(u32, FactRef<'a>); 32]>;

/// One hook call's request projection fields (P_FIELD), name → value, on the stack.
pub(super) type Fields<'a> = smallvec::SmallVec<[(&'static str, FactRef<'a>); 12]>;

/// The name a projected request fact is handed to a hook under (P_FIELD). The plane answers the
/// generic projection keys (PJ_*); until it states its fields by name (PROJECT_FIELD), core names
/// each key it copies, and copies no key it cannot name.
fn field_name(key: u32) -> Option<&'static str> {
    Some(match key {
        PJ_MODEL => "model",
        PJ_TOTAL_CHARS => "total_chars",
        PJ_MESSAGE_COUNT => "message_count",
        PJ_TOOL_COUNT => "tool_count",
        PJ_SYSTEM_CHARS => "system_chars",
        PJ_STREAM => "stream",
        PJ_MAX_TOKENS => "max_tokens",
        PJ_END_USER => "end_user",
        PJ_TEXT_COMPLETE => "request_text_complete",
        _ => return None,
    })
}

/// The request projection fields of one call, from exactly the facts [`signals`] lent it (so a field
/// the call is not granted is never among them), plus the request's ingress protocol and
/// `has_tools` (`1` when the request declares a tool).
pub(super) fn fields<'a>(lent: &[(u32, FactRef<'a>)], ingress_protocol: &'a str) -> Fields<'a> {
    let mut out = Fields::new();
    out.push(("ingress_protocol", FactRef::Text(ingress_protocol)));
    for &(key, value) in lent {
        let Some(name) = field_name(key) else {
            continue;
        };
        if let (PJ_TOOL_COUNT, FactRef::U(count)) = (key, value) {
            out.push(("has_tools", FactRef::U(u64::from(count > 0))));
        }
        out.push((name, value));
    }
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
            prompt: PromptAccess::No,
            user: UserAccess::No,
            signals: Default::default(),
            on_error: PolicyOnError::Reject,
            on_empty: PolicyOnError::Reject,
            fallbacks: Vec::new(),
            strategy: None,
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
            prompt,
            user,
            signals: Default::default(),
            on_error: PolicyOnError::Reject,
            on_empty: PolicyOnError::Reject,
            fallbacks: Vec::new(),
            strategy: None,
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

    fn named(fields: &Fields<'_>) -> Vec<(&'static str, String)> {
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
    /// `user: ro`, and whether the content is whole only beside the content.
    #[test]
    fn an_ungranted_call_is_shown_the_request_shape_by_name_and_nothing_more() {
        let facts = projected();
        let call = call_with(PromptAccess::No, UserAccess::No);
        let lent = signals(&facts, &call, false);
        assert_eq!(
            named(&fields(&lent, "openai-chat")),
            [
                ("ingress_protocol", "openai-chat".to_owned()),
                ("model", "asked-model".to_owned()),
                ("total_chars", "21".to_owned()),
                ("message_count", "2".to_owned()),
                ("has_tools", "1".to_owned()),
                ("tool_count", "1".to_owned()),
                ("system_chars", "4".to_owned()),
                ("stream", "0".to_owned()),
                ("max_tokens", "64".to_owned()),
            ]
        );
    }

    #[test]
    fn a_call_granted_prompt_and_user_is_also_shown_the_end_user_and_the_content_flag() {
        let facts = projected();
        let call = call_with(PromptAccess::Ro, UserAccess::Ro);
        let lent = signals(&facts, &call, true);
        let shown = named(&fields(&lent, "openai-chat"));
        assert!(shown.contains(&("end_user", "end-user-9".to_owned())));
        assert!(shown.contains(&("request_text_complete", "1".to_owned())));
        assert_eq!(shown.len(), 11);
    }
}
