// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-DEPLOYMENT-ID (ABI-MIN3-INTERFACE §14 rounds 28, 29). Arm (e), never torn, is W1-H0's (merged). (a) and (d)
//! need the kernel's boot identity (K9 owns boot.rs in wave 1); (c) is a C-PANIC-HOST injection arm (W1-H1); (f),
//! the 2a/2b re-check, is the registry's (W1-L2). (b), the C fixture's `bb_host.deployment`, runs in
//! busbar-secret-c's CI.
//!
//! WBS rule 10: each ignored arm waits for the task that lands the last piece it needs; that task writes the
//! arm's body and un-ignores it in its own MR (red first, then green). Arms of tasks merged before W1-T1 run now.

use std::sync::{Arc, Barrier};

use busbar_plugin_sdk::host_side::host_vt::{set_deployment, vt};

const ID: [u8; 16] = *b"deployment-id-16";

#[test]
fn every_read_is_all_zero_or_exactly_the_id() {
    let start = Arc::new(Barrier::new(9));
    let readers: Vec<_> = (0..8)
        .map(|_| {
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..125_000 {
                    let read = vt::deployment().0;
                    assert!(read == [0; 16] || read == ID, "torn: {read:?}");
                }
            })
        })
        .collect();
    start.wait();
    set_deployment(ID);
    for reader in readers {
        reader.join().expect("reader");
    }
    assert_eq!(vt::deployment().0, ID);
}

// (a) runs over the boot's own bootstrap stage, which this crate cannot reach:
// busbar root::min3_boot::tests::step_2b_reads_none_and_2c_reads_the_stored_id.

/// (c), C-PANIC-HOST's injection arm: with the id published, inside a real entry (`entry::guard`), busbar-plugin-sdk's
/// `conformance` injection makes the next HOST body panic: the raw `deployment` answers all zero (the safe layer
/// reads None), the panic is caught once per armed call and nothing unwinds into the caller; the next read is the id
/// again. The id is process-wide and keep-once, so the arm runs in its own process.
#[test]
fn the_conformance_injection_answers_all_zero_without_unwinding() {
    own_process(
        "c_deployment_id::the_conformance_injection_answers_all_zero_without_unwinding",
        injection_arm,
    );
}

fn injection_arm() {
    use busbar_plugin_loader::host_fns::HOST;
    use busbar_plugin_sdk::host::HostExt;
    use busbar_plugin_sdk::host_side::entry;
    use busbar_plugin_sdk::host_side::host_vt::conformance;
    use busbar_plugin_sdk::host_side::out_bufs::BufQueues;

    set_deployment(ID);
    let deployment = HOST.fns().deployment.expect("HOST carries deployment");
    let mut out = BufQueues::global().acquire(4096);
    let (published, injected, safe, again, caught) = entry::guard(0x00C0_FFEE, 1, &mut out, |_| {
        let before = conformance::caught();
        let published = HOST.scoped(|ctx| deployment(ctx).0);
        conformance::arm_panic();
        let injected = HOST.scoped(|ctx| deployment(ctx).0);
        conformance::arm_panic();
        let safe = HOST.deployment_id();
        let again = HOST.deployment_id().map(|id| id.0);
        (
            published,
            injected,
            safe,
            again,
            conformance::caught() - before,
        )
    })
    .expect("the entry ran");
    assert_eq!(published, ID, "the published id inside the entry");
    assert_eq!(injected, [0; 16], "a panicking body answers all zero");
    assert_eq!(
        safe, None,
        "the safe layer reads the all-zero answer as None"
    );
    assert_eq!(again, Some(ID), "the next read is the id again");
    assert_eq!(
        caught, 2,
        "each armed call was caught once, inside the host"
    );
}

// The id-never-a-keyset-run arm runs over the boot's keyset binding and boot identity:
// busbar root::keyset::tests::the_id_never_equals_a_run_of_the_keyset_seed.

#[path = "../../busbar/src/root/boot/walk.rs"]
mod root_boot_walk;

// The registry adapter belongs to this fixture; production supplies its own BootSteps.
mod registry_boot {
    use super::root_boot_walk::{BootSteps, DeploymentRead};
    use busbar_plugin_abi::host_side::{caller::BoxFut, needs::Needs};
    use busbar_plugin_abi::types::KindCode;
    use busbar_plugin_loader::instance::{InstanceSpec, OpenError, OpenedPort, Registry};

    /// The fixture registry as the walk's steps: `instances[i]` is configured instance `i` with its kind, exactly the
    /// slice `Registry::boot_plan` was given. The kind picks the registry's typed `open_<kind>`; this table is the
    /// fixture's kind dispatch.
    pub struct RegistryBoot<'r, N: Needs> {
        pub registry: &'r Registry,
        pub needs: &'r std::sync::Arc<N>,
        pub refs: &'r std::sync::Arc<dyn busbar_ports::binder::RefSource>,
        pub store_seal: busbar_plugin_loader::instance::StoreSeal,
        pub instances: &'r [(KindCode, InstanceSpec<'r>)],
        /// Reads or writes the deployment row through the opened store (the root's `BootIdentity` over that store,
        /// then `deployment_bytes`).
        pub deployment: &'r DeploymentRead,
    }

    fn wrap_open<'a, T: 'a>(
        fut: BoxFut<'a, Result<T, OpenError>>,
        wrap: fn(T) -> OpenedPort,
    ) -> BoxFut<'a, Result<OpenedPort, OpenError>> {
        Box::pin(async move { fut.await.map(wrap) })
    }

    impl<N: Needs> RegistryBoot<'_, N> {
        fn spec(&self, index: u32) -> Option<&(KindCode, InstanceSpec<'_>)> {
            usize::try_from(index)
                .ok()
                .and_then(|at| self.instances.get(at))
        }
    }

    /// The refusal of a plan step that names an instance the boot was not given.
    fn unconfigured(index: u32) -> OpenError {
        OpenError::Unknown(format!(
            "the boot plan names instance {index}, which is not configured"
        ))
    }

    impl<N: Needs> BootSteps for RegistryBoot<'_, N> {
        type Opened = OpenedPort;

        fn open(&self, index: u32) -> BoxFut<'_, Result<OpenedPort, OpenError>> {
            let Some((kind, spec)) = self.spec(index) else {
                return Box::pin(core::future::ready(Err(unconfigured(index))));
            };
            let registry = self.registry;
            match kind {
                KindCode::Store => wrap_open(
                    registry.open_store(
                        spec,
                        self.needs,
                        self.refs,
                        std::sync::Arc::clone(&self.store_seal),
                    ),
                    OpenedPort::Store,
                ),
                KindCode::Secret => wrap_open(
                    registry.open_secret(spec, self.needs, self.refs),
                    OpenedPort::Secret,
                ),
                KindCode::Auth => wrap_open(
                    registry.open_auth(spec, self.needs, self.refs),
                    OpenedPort::Auth,
                ),
                KindCode::Hook => wrap_open(
                    registry.open_hook(spec, self.needs, self.refs),
                    OpenedPort::Hook,
                ),
                KindCode::Export => wrap_open(
                    registry.open_export(spec, self.needs, self.refs),
                    OpenedPort::Export,
                ),
                KindCode::Plane => wrap_open(
                    registry.open_plane(spec, self.needs, self.refs),
                    OpenedPort::Plane,
                ),
                KindCode::Transport => wrap_open(
                    registry.open_transport(spec, self.needs, self.refs),
                    OpenedPort::Transport,
                ),
            }
        }

        fn check(&self, index: u32) -> BoxFut<'_, Result<(), OpenError>> {
            match self.spec(index) {
                Some((_, spec)) => self.registry.check(spec),
                None => Box::pin(core::future::ready(Err(unconfigured(index)))),
            }
        }

        fn deployment<'a>(&'a self, store: &'a OpenedPort) -> BoxFut<'a, Result<[u8; 16], String>> {
            match store {
                OpenedPort::Store(handle) => (self.deployment)(handle),
                _ => Box::pin(core::future::ready(Err(
                    "the step-2b instance did not open as a store".to_owned(),
                ))),
            }
        }
    }
}

/// (f), over the root-owned boot walk and the fixture RegistryBoot, the
/// steps the root's boot runs) and a real registry: a 2a secret probe, the 2b inline store and a 2c secret probe,
/// each recording what `Host::deployment_id` answered in `open` and in `check`. The 2a and 2b opens see None;
/// after the walk publishes the id (`set_deployment`), the re-check of 2a then 2b sees Some(id), and only then
/// does the 2c instance open (seeing Some(id)). Then a 2b store whose install binding names another deployment
/// refuses its re-check: the boot is refused naming the store, with the store's text scrubbed by core (the URL
/// userinfo masked), and no 2c instance opens. The id here is the walk's `deployment` read answered with a fixed
/// id: the `busbar.deployment.v1`/`id` row through a store is (a)'s (W1-K9). `set_deployment` is process-wide
/// and keep-once and every open runs its config-only CHECK first (694764d34e), so a 2b open after the id is
/// published would refuse in its own check and never reach the re-check: the two halves run as two tests, and
/// each runs its walk in a fresh process of this test binary (`own_process`), so each walk starts with no id
/// under any runner, even when another case of this binary has already published one.
#[test]
fn the_2a_and_2b_recheck_sees_the_id_before_any_2c_open() {
    own_process(
        "c_deployment_id::the_2a_and_2b_recheck_sees_the_id_before_any_2c_open",
        || recheck_arm(true, false),
    );
}

/// The bootstrap stage alone: its leases keep the 2a and 2b owners and the id, and no 2c instance opens.
#[test]
fn the_bootstrap_hands_over_its_leases_without_opening_a_2c_instance() {
    own_process(
        "c_deployment_id::the_bootstrap_hands_over_its_leases_without_opening_a_2c_instance",
        || recheck_arm(true, true),
    );
}

/// (f), second half: a 2b store whose install binding names another deployment refuses its re-check.
#[test]
fn a_wrong_install_binding_refuses_the_2b_recheck() {
    own_process(
        "c_deployment_id::a_wrong_install_binding_refuses_the_2b_recheck",
        || recheck_arm(false, false),
    );
}

/// Names the one test a child process of this binary runs (the child runs `arm` itself).
const OWN_PROCESS: &str = "BUSBAR_C_DEPLOYMENT_ID_OWN_PROCESS";

/// Runs `arm` in a fresh process of this test binary that runs only the test `name`: the published id is
/// process-wide and keep-once, so a walk that must start with no id cannot share a process with any case that
/// publishes one. The parent passes only when that child ran exactly this one test and it passed.
fn own_process(name: &str, arm: impl FnOnce()) {
    crate::arena_rig::own_process(OWN_PROCESS, name, arm);
}

/// `ids`: the first half (what each instance saw), or with `handover` the bootstrap stage alone (its leases, no
/// 2c open); else the second half (the refused re-check).
fn recheck_arm(ids: bool, handover: bool) {
    use std::sync::Mutex;

    use self::registry_boot::RegistryBoot;
    use self::root_boot_walk::{
        bootstrap, deployment_bytes, walk, BootRefused, BootSteps, DeploymentRead,
    };
    use busbar_plugin_loader::instance::{BootPhase, BootPlan, OpenError, OpenedPort};
    use busbar_plugin_sdk::fail::refused::R_CONFIG;
    use busbar_plugin_sdk::host_side::caller::BoxFut;
    use busbar_plugin_sdk::types::KindCode;
    use busbar_plugin_test::fake_needs::FakeNeeds;
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_ports::store::StoreHandle;

    use crate::{min3_second as probe, min3_store as store};

    /// The registry's boot steps, with every call the walk makes recorded in order.
    struct Watched<'r> {
        inner: RegistryBoot<'r, FakeNeeds>,
        calls: Mutex<Vec<String>>,
    }

    impl Watched<'_> {
        fn call(&self, what: String) {
            self.calls.lock().expect("calls").push(what);
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    impl BootSteps for Watched<'_> {
        type Opened = OpenedPort;

        fn open(&self, index: u32) -> BoxFut<'_, Result<OpenedPort, OpenError>> {
            self.call(format!("open {index}"));
            self.inner.open(index)
        }

        fn check(&self, index: u32) -> BoxFut<'_, Result<(), OpenError>> {
            self.call(format!("check {index}"));
            self.inner.check(index)
        }

        fn deployment<'a>(&'a self, store: &'a OpenedPort) -> BoxFut<'a, Result<[u8; 16], String>> {
            self.call("deployment".to_owned());
            self.inner.deployment(store)
        }

        fn publish(&self, id: [u8; 16]) {
            self.call("publish".to_owned());
            self.inner.publish(id);
        }
    }

    /// What the probe of `tag` recorded as `what` (`open.deployment` or `check.deployment`), in order.
    fn probe_saw(tag: &str, what: &str) -> Vec<Vec<u8>> {
        probe::inputs(tag)
            .into_iter()
            .filter(|(w, _)| *w == what)
            .map(|(_, bytes)| bytes)
            .collect()
    }

    let read: &DeploymentRead =
        &|_store: &StoreHandle| -> BoxFut<'static, Result<[u8; 16], String>> {
            Box::pin(core::future::ready(Ok(ID)))
        };
    let plan = BootPlan {
        steps: vec![
            (0, BootPhase::StoreSecrets),
            (1, BootPhase::Store),
            (2, BootPhase::Rest),
        ],
    };
    let h = Harness::admit_all(
        &[
            probe::probe::PLUGIN.plugin(),
            store::inline::PLUGIN.plugin(),
        ],
        FakeNeeds::new(),
    )
    .unwrap_or_else(|r| panic!("{r:?}"));
    let inline = "fixture-store-inline";
    assert_eq!(vt::deployment().0, [0; 16], "no id before the walk");
    if ids {
        let instances = [
            (
                KindCode::Secret,
                h.spec_for(
                    probe::PROBE,
                    "vault-2a",
                    br#"{"tag":"dep-2a","deployment":true}"#,
                ),
            ),
            (
                KindCode::Store,
                h.spec_for(inline, "store-2b", br#"{"id":"dep-2b","deployment":true}"#),
            ),
            (
                KindCode::Secret,
                h.spec_for(
                    probe::PROBE,
                    "late-2c",
                    br#"{"tag":"dep-2c","deployment":true}"#,
                ),
            ),
        ];
        let steps = Watched {
            inner: RegistryBoot {
                registry: h.registry(),
                needs: &h.needs_arc(),
                refs: &h.refs_arc(),
                store_seal: Arc::new(|| Box::new(busbar_contract::plugin::TestKernelSeal)),
                instances: &instances,
                deployment: read,
            },
            calls: Mutex::new(Vec::new()),
        };
        if handover {
            let kept = format!("dep_{}", hex::encode(ID));
            assert_eq!(deployment_bytes(&kept), Ok(ID));
            let leases = h
                .block_on(bootstrap(&plan, &steps))
                .unwrap_or_else(|e| panic!("{e}"))
                .into_leases();
            assert_eq!(leases.deployment, ID);
            assert_eq!(
                leases
                    .opened
                    .iter()
                    .map(|(index, _, _)| *index)
                    .collect::<Vec<_>>(),
                [0, 1],
                "the bootstrap retains the 2a and 2b owners and opens no 2c instance"
            );
            assert_eq!(
                steps.calls(),
                [
                    "open 0",
                    "open 1",
                    "deployment",
                    "publish",
                    "check 0",
                    "check 1"
                ],
                "the handover publishes and re-checks, and opens nothing after the store"
            );
            return;
        }
        let booted = h
            .block_on(walk(&plan, &steps))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(booted.deployment, ID);
        assert_eq!(booted.opened.len(), 3, "every plan step opened");
        assert_eq!(
            steps.calls(),
            [
                "open 0",
                "open 1",
                "deployment",
                "publish",
                "check 0",
                "check 1",
                "open 2"
            ],
            "the id is published and 2a then 2b re-checked before the 2c open"
        );
        // Every open runs its config-only CHECK first (694764d34e): a 2a/2b check sees None there (§5: "sees
        // `deployment_id()` None in its 2a/2b `check`/`open` and Some in this re-check"), and the re-check sees Some.
        let (none, some) = (Vec::<u8>::new(), ID.to_vec());
        assert_eq!(
            probe_saw("dep-2a", "open.deployment"),
            std::slice::from_ref(&none)
        );
        assert_eq!(
            probe_saw("dep-2a", "check.deployment"),
            [none.clone(), some.clone()]
        );
        let store_saw = store::counts("dep-2b");
        assert_eq!(store_saw.opens_saw, std::slice::from_ref(&none));
        assert_eq!(store_saw.checks_saw, [none, some.clone()]);
        assert_eq!(
            probe_saw("dep-2c", "open.deployment"),
            std::slice::from_ref(&some)
        );
        assert_eq!(
            probe_saw("dep-2c", "check.deployment"),
            [some],
            "a 2c instance is checked by its own open only, never re-checked"
        );
        drop(booted);
        return;
    }

    let instances = [
        (
            KindCode::Secret,
            h.spec_for(probe::PROBE, "bind-vault-2a", br#"{"tag":"bind-2a"}"#),
        ),
        (
            KindCode::Store,
            h.spec_for(
                inline,
                "bind-store-2b",
                br#"{"id":"bind-2b","install":"another-deploy16"}"#,
            ),
        ),
        (
            KindCode::Secret,
            h.spec_for(probe::PROBE, "bind-late-2c", br#"{"tag":"bind-2c"}"#),
        ),
    ];
    let steps = Watched {
        inner: RegistryBoot {
            registry: h.registry(),
            needs: &h.needs_arc(),
            refs: &h.refs_arc(),
            store_seal: Arc::new(|| Box::new(busbar_contract::plugin::TestKernelSeal)),
            instances: &instances,
            deployment: read,
        },
        calls: Mutex::new(Vec::new()),
    };
    match h.block_on(walk(&plan, &steps)) {
        Err(BootRefused::Recheck { index: 1, error }) => match *error {
            OpenError::Config { code, text, .. } => {
                assert_eq!(code, R_CONFIG);
                assert!(
                    text.starts_with("the install binding https://***@binding.example"),
                    "the store's text, scrubbed: {text}"
                );
                assert!(!text.contains(store::INSTALL_PASSWORD), "{text}");
            }
            other => panic!("the re-check refused its config: {other:?}"),
        },
        Err(other) => panic!("the 2b re-check refuses the boot: {other}"),
        Ok(_) => panic!("a wrong install binding booted"),
    }
    assert_eq!(
        steps.calls(),
        [
            "open 0",
            "open 1",
            "deployment",
            "publish",
            "check 0",
            "check 1"
        ],
        "no 2c open after the refused re-check"
    );
    assert!(
        probe::inputs("bind-2c").is_empty(),
        "the 2c instance never opened"
    );
}
