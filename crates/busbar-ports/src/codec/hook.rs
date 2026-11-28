// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook request encoders and describe decoders (IF §8.8). The bytes are read and written by the sdk
//! (`busbar_plugin_sdk::host_side::codec::hook`); this file hands core's fact values to it.

use busbar_plugin_sdk::host_side::codec::hook::ViewFact;

use crate::FactRef;

pub use busbar_plugin_sdk::host_side::codec::hook::{
    decode_verdict, decode_words, encode_view, CAPACITY_PREFIX, CONVERSATION_TYPE,
};

impl<'o> From<FactRef<'o>> for ViewFact<'o> {
    fn from(f: FactRef<'o>) -> Self {
        match f {
            FactRef::U(n) => ViewFact::U(n),
            FactRef::Text(s) => ViewFact::Text(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook::HookView;
    use busbar_plugin_sdk::kinds::hook::hook::tag;
    use busbar_plugin_sdk::records::{Records, Reply};

    /// Core's own fact values reach the wire through the sdk writer.
    #[test]
    fn a_view_of_core_facts_is_written_by_the_sdk() {
        let fields = [("tool_count", FactRef::U(3)), ("model", FactRef::Text("m"))];
        let v = HookView {
            signals: &[],
            fields: &fields,
            candidates: &[],
            budgets: &[],
            conversation: None,
            content_type: None,
            body: None,
            identity: None,
        };
        let mut w = Reply::new();
        encode_view(&mut w, &v).unwrap();
        let got: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].tag, tag::P_FIELD);
        assert_eq!(got[0].pair().unwrap(), ("tool_count", b"3".as_slice()));
        assert_eq!(got[1].pair().unwrap(), ("model", b"m".as_slice()));
    }
}
