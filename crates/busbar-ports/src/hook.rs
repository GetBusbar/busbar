// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side hook port.

use busbar_plugin_sdk::host_side::caller::BoxFut;

use crate::{CallCx, FactRef, PortError};

pub type HookView<'a> = busbar_plugin_sdk::host_side::codec::hook::HookView<'a, FactRef<'a>>;

pub use busbar_plugin_sdk::host_side::codec::hook::{BudgetIn, CandidateIn, CostTermIn};

#[derive(Clone, Debug, PartialEq)]
pub struct HookAnswer {
    pub verb: u32,
    pub reject_status: Option<u16>,
    pub order: Vec<u32>,
    pub restrict: Vec<Box<str>>,
    pub message: Option<Box<str>>,
    pub rewrite: Option<Vec<u8>>,
}

pub enum HookCall<'a> {
    Done(Result<HookAnswer, PortError>),
    Io(BoxFut<'a, Result<HookAnswer, PortError>>),
}

pub trait HookPort: Send + Sync + 'static {
    fn points(&self) -> u32;
    fn facts(&self) -> u64;
    fn on<'a>(&'a self, cx: CallCx, point: u32, view: &'a HookView<'a>) -> HookCall<'a>;
}
