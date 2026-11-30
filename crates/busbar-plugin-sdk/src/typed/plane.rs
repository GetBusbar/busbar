// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE KIND, typed: a plane maps one protocol. `request` opens a session; core calls `upstream` per attempt;
//! every byte or core answer after that is a `piece`; `end` states the final usage. The cold methods are defaulted.
//! Inputs are borrowed views; answers go through a `Sink`. The views, sinks, the `Answers` reader and the describe
//! `Items` are the adapter's (`plane_adapter`), re-exported here.

use super::Ctx;
pub use super::plane_adapter::surface::*;

/// A plane. `Res` is `Result<_, Fail>`; `Out` is the call's answer buffer.
pub trait Plane: super::Plugin {
    /// One request's protocol state, from `request` (or `probe`) to `end`.
    type Session: Send + 'static;
    /// The D_METHODS mask (M_* bits) stated before the schema, as most planes state it; 0: stated in `describe`, or not.
    const METHODS: u64 = 0;
    /// The plane writes its methods, facts and schema itself, in `describe` (generic `Describe` calls), where its
    /// legacy order put them; the adapter then writes nothing before `describe`.
    const SCHEMA_IN_DESCRIBE: bool = false;
    /// Start one request: answer locally, FORWARD with wants, or state intents.
    fn request(&self, cx: Ctx, r: &Req, body: Body, o: &mut Out) -> Res<Self::Session>;
    /// Encode upstream exchange 0 for one attempt (core retries and reroutes).
    fn upstream(&self, cx: Ctx, s: &mut Self::Session, t: &Target, o: &mut Out) -> Res;
    /// Bytes or a core answer for one exchange.
    fn piece(&self, cx: Ctx, s: &mut Self::Session, p: Piece, o: &mut Out) -> Res;
    /// The request is over: final facts and usage.
    fn end(&self, cx: Ctx, s: Self::Session, o: &mut Out) -> Res;
    /// Apply a hook's rewrite (conversation JSON) to the held request.
    fn rewrite(&self, _: Ctx, _: &mut Self::Session, _: &[u8], _: &mut Out) -> Res {
        unsupported()
    }
    /// Render a core decision (`what`: RENDER_*; `arg` read with `Answers`) in the caller's protocol.
    fn render(&self, _: Ctx, _: &Req, _: u32, _: &[u8], _: &mut Out) -> Res {
        unsupported()
    }
    /// Cold instance work (`op`: ADMIN_*), with host I/O through `cx.need`.
    fn admin(
        &self,
        _: Ctx<'static>,
        _: u32,
        _: Arg,
        _: &mut Staged,
    ) -> impl Future<Output = Res> + Send {
        async { unsupported() }
    }
    /// Open a health-probe session: answer as `upstream`.
    fn probe(&self, _: Ctx, _: &Target, _: &mut Out) -> Res<Self::Session> {
        unsupported()
    }
    /// Pure: which attachment one inbound channel message belongs to.
    fn demux(&self, _: Ctx, _: &str, _: &[u8], _: &mut Out) -> Res {
        unsupported()
    }
    /// Pure resource facts (`mode`: INVENTORY or SELECT).
    fn select_resources(&self, _: Ctx, _: u32, _: &Req, _: &[u8], _: &mut Out) -> Res {
        unsupported()
    }
    /// Pure preparation of one admitted command registration.
    fn channel(&self, _: Ctx, _: &mut Self::Session, _: &Target, _: &mut Out) -> Res {
        unsupported()
    }
}
