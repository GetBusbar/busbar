// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The answer side of a connection ([`crate::carriers::Respond`]).

use super::*;

/// An answer that is never upgraded: only the required methods.
#[derive(Default)]
struct Plain {
    cut: bool,
}

impl Respond for Plain {
    fn emit(&mut self, _pieces: u32, _arg: u32, _parts: &[&[u8]]) -> Result<(), String> {
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn cut(&mut self) {
        self.cut = true;
    }
}

#[test]
fn an_answer_with_no_message_session_is_never_upgraded_and_its_caller_is_gone() {
    let mut plain = Plain::default();
    assert!(!plain.upgrade());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    assert_eq!(runtime.block_on(plain.message()), Msg::Gone);
    plain.close(busbar_plugin_sdk::transport::CR_DRAIN);
    assert!(plain.cut, "core's close of a plain answer cuts it");
}

#[test]
fn inbox_recycle_drops_body_capacity_for_idle_connections() {
    let mut inbox = Inbox::default();
    let req = Request {
        body: vec![0u8; 4096],
        ..Request::default()
    };
    inbox.recycle(req);
    let retained = inbox.spare.as_ref().map_or(0, |r| r.body.capacity());
    assert_eq!(
        retained, 0,
        "recycled spare Request must not retain uncharged body allocation across idle connections"
    );
}
