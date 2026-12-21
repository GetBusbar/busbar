// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-kind plugin conformance suites and migration suite backed by [`harness`].

pub mod harness;

mod auth;
mod export;
mod hook;
mod migrate;
mod plane;
mod secret;
pub(crate) mod store;
mod transport;

pub use busbar_plugin_sdk::plugin::Plugin;
pub use busbar_plugin_sdk::types::Pair;
pub use busbar_ports::auth::AuthIn;
pub use busbar_ports::plane::PlaneIn;

use crate::fake_needs::FakeNeeds;

/// Plugin image admitted by a suite: either a static [`Plugin`] header or an already-admitted cdylib.
#[derive(Clone)]
pub enum Source {
    Header(&'static Plugin),
    Admitted(Box<busbar_plugin_loader::admit::Admitted>),
}

impl Source {
    /// Admits this image into a fresh [`harness::Harness`] with `needs`.
    pub fn admit(
        &self,
        needs: FakeNeeds,
    ) -> Result<harness::Harness, busbar_plugin_loader::refusal::Refusal> {
        match self {
            Source::Header(plugin) => harness::Harness::admit(plugin, needs),
            Source::Admitted(image) => harness::Harness::admit_admitted((**image).clone(), needs),
        }
    }

    /// Admits a store image into a fresh [`crate::store::StoreHarness`] with `needs`.
    #[cfg(feature = "test-seal")]
    pub fn store_harness(
        &self,
        needs: FakeNeeds,
    ) -> Result<crate::store::StoreHarness, busbar_plugin_loader::refusal::Refusal> {
        match self {
            Source::Header(plugin) => crate::store::StoreHarness::admit(plugin, needs),
            Source::Admitted(image) => {
                crate::store::StoreHarness::admit_admitted((**image).clone(), needs)
            }
        }
    }
}

/// Kind conformance suites accepting any [`Source`] (static header or admitted library).
pub mod on {
    use super::{AuthCase, MigrateCase, MigrateExpect, PlaneCase, Source, TransportConnCase};
    use crate::fake_needs::FakeNeeds;

    pub fn store(source: &Source, config: &[u8], needs: FakeNeeds) {
        super::store::run(source, config, needs);
    }

    pub fn secret(
        source: &Source,
        config: &[u8],
        needs: FakeNeeds,
        known: &[(&[u8], &[u8])],
        absent: &[&[u8]],
    ) {
        super::secret::run(source, config, needs, known, absent);
    }

    pub fn auth(source: &Source, config: &[u8], needs: FakeNeeds, cases: &[AuthCase<'_>]) {
        super::auth::run(source, config, needs, cases);
    }

    pub fn auth_migrated(
        source: &Source,
        case: MigrateCase<'_>,
        legacy: &[&str],
        needs: FakeNeeds,
        expect: MigrateExpect<'_>,
        cases: &[AuthCase<'_>],
    ) {
        super::auth::migrated(source, &case, legacy, needs, expect, cases);
    }

    pub fn hook(source: &Source, config: &[u8], needs: FakeNeeds) {
        super::hook::run(source, config, needs);
    }

    /// `lines`: the batch the suite delivers (a content-only sink takes content lines only); empty: its own line.
    pub fn export(source: &Source, config: &[u8], needs: FakeNeeds, lines: &[&[u8]]) {
        super::export::run(source, config, needs, lines);
    }

    pub fn plane(source: &Source, config: &[u8], needs: FakeNeeds, cases: &[PlaneCase<'_>]) {
        super::plane::run(source, config, needs, cases);
    }

    pub fn transport(source: &Source, config: &[u8], cases: &[TransportConnCase<'_>]) {
        super::transport::run(source, config, cases);
    }

    pub fn migrate(
        source: &Source,
        case: MigrateCase<'_>,
        legacy: &[&str],
        needs: FakeNeeds,
        expect: MigrateExpect<'_>,
    ) {
        super::migrate::run(source, case, legacy, needs, expect);
    }
}

/// An explicit initial migration input. Purpose is host intent, never inferred from the bag or expectation.
/// Later fixed-point and newer probes use Canonical with these same limits.
pub struct MigrateCase<'a> {
    pub bag: &'a [u8],
    pub purpose: harness::OpenPurpose,
    pub limits: harness::InstanceLimits,
}

/// Expected settled result or refusal code for a migration test case.
pub enum MigrateExpect<'a> {
    Settled {
        config: Option<&'a [u8]>,
        core_cfg: &'a [(u32, &'a str, &'a [u8])],
    },
    Refused(u32),
}

pub struct AuthCase<'a> {
    pub req: AuthIn<'a>,
    pub expect: Expect<'a>,
}

/// Scripted plane test case (`upstream[n]` = response pieces for exchange `n`).
pub struct PlaneCase<'a> {
    pub req: PlaneIn<'a>,
    pub body: &'a [u8],
    pub upstream: &'a [&'a [&'a [u8]]],
    pub lookups: &'a [(&'a [u8], &'a [u8])],
    pub expect_status: u16,
}

/// Scripted transport test case (`ROLE_CLIENT` emits a default dial head on stream 0 before `input`).
#[derive(Clone, Copy)]
pub struct TransportCase<'a> {
    pub role: u32,
    pub alpn: &'a str,
    pub input: &'a [&'a [u8]],
    pub expect_streams: u32,
}

/// Extends [`TransportCase`] with optional upgrade flags, adopted head, leftover bytes, or dial head.
#[derive(Clone, Copy)]
pub struct TransportConnCase<'a> {
    pub case: TransportCase<'a>,
    pub flags: u32,
    pub head: &'a [u8],
    pub leftover: &'a [u8],
    pub dial_head: &'a [u8],
}

impl<'a> TransportConnCase<'a> {
    pub const fn new(case: TransportCase<'a>) -> Self {
        TransportConnCase {
            case,
            flags: 0,
            head: &[],
            leftover: &[],
            dial_head: &[],
        }
    }
    pub const fn flags(mut self, flags: u32) -> Self {
        self.flags = flags;
        self
    }
    pub const fn head(mut self, head: &'a [u8]) -> Self {
        self.head = head;
        self
    }
    pub const fn leftover(mut self, leftover: &'a [u8]) -> Self {
        self.leftover = leftover;
        self
    }
    pub const fn dial_head(mut self, dial_head: &'a [u8]) -> Self {
        self.dial_head = dial_head;
        self
    }
}

impl<'a> From<TransportCase<'a>> for TransportConnCase<'a> {
    fn from(case: TransportCase<'a>) -> Self {
        Self::new(case)
    }
}

/// Expected outcome of an auth `verify` case (`IssuedWanted`/`KeysStale` check the raw first call).
pub enum Expect<'a> {
    IssuedWanted(&'a str),
    KeysStale,
    Subject(&'a str),
    /// Matches subject and exact `REPLAY` `(key, clamped ttl_s)`.
    SubjectReplay {
        subject: &'a str,
        key: &'a [u8],
        ttl_s: u64,
    },
    NotMine,
    Rejected(u32),
    /// Responder (`D_RESPONDER`) `OK` answer with exact response fields and optional status.
    Responded {
        status: Option<u16>,
        fields: &'a [(&'a str, &'a [u8])],
    },
}

pub fn store(plugin: &'static Plugin, config: &[u8], needs: FakeNeeds) {
    store::run(&Source::Header(plugin), config, needs);
}

/// Runs the secret suite over `known` `(reference, value)` pairs and at least one `absent` reference.
pub fn secret(
    plugin: &'static Plugin,
    config: &[u8],
    needs: FakeNeeds,
    known: &[(&[u8], &[u8])],
    absent: &[&[u8]],
) {
    secret::run(&Source::Header(plugin), config, needs, known, absent);
}

pub fn auth(plugin: &'static Plugin, config: &[u8], needs: FakeNeeds, cases: &[AuthCase<'_>]) {
    auth::run(&Source::Header(plugin), config, needs, cases);
}

/// Migrates `case.bag`, lifts `CORE_CFG(LIFT)` literals into custody, and runs [`auth`] on the result.
pub fn auth_migrated(
    plugin: &'static Plugin,
    case: MigrateCase<'_>,
    legacy: &[&str],
    needs: FakeNeeds,
    expect: MigrateExpect<'_>,
    cases: &[AuthCase<'_>],
) {
    auth::migrated(&Source::Header(plugin), &case, legacy, needs, expect, cases);
}

pub fn hook(plugin: &'static Plugin, config: &[u8], needs: FakeNeeds) {
    hook::run(&Source::Header(plugin), config, needs);
}

pub fn export(plugin: &'static Plugin, config: &[u8], needs: FakeNeeds) {
    export::run(&Source::Header(plugin), config, needs, &[]);
}

pub fn plane(plugin: &'static Plugin, config: &[u8], needs: FakeNeeds, cases: &[PlaneCase<'_>]) {
    plane::run(&Source::Header(plugin), config, needs, cases);
}

pub fn transport(plugin: &'static Plugin, config: &[u8], cases: &[TransportCase<'_>]) {
    let cases: Vec<TransportConnCase<'_>> =
        cases.iter().copied().map(TransportConnCase::new).collect();
    transport::run(&Source::Header(plugin), config, &cases);
}

/// Runs the migration suite (convert unstamped bag, verify canonical fixed point, reject newer version).
pub fn migrate(plugin: &'static Plugin, bag: &[u8], needs: FakeNeeds, expect: MigrateExpect<'_>) {
    migrate_case(
        plugin,
        MigrateCase {
            bag,
            purpose: harness::OpenPurpose::ConvertUnstamped,
            limits: harness::InstanceLimits::default(),
        },
        needs,
        expect,
    );
}

/// Runs the migration suite with explicit [`MigrateCase`] purpose and instance limits.
pub fn migrate_case(
    plugin: &'static Plugin,
    case: MigrateCase<'_>,
    needs: FakeNeeds,
    expect: MigrateExpect<'_>,
) {
    migrate::run(&Source::Header(plugin), case, &[], needs, expect);
}

/// Like [`migrate_case`], attaching `"$migrated": {"legacy": [...]}` markers for legacy `D_SECRET_PATH` pointers.
pub fn migrate_legacy(
    plugin: &'static Plugin,
    case: MigrateCase<'_>,
    legacy: &[&str],
    needs: FakeNeeds,
    expect: MigrateExpect<'_>,
) {
    migrate::run(&Source::Header(plugin), case, legacy, needs, expect);
}
