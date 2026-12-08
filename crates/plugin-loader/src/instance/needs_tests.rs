// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::*;
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_contract::secure::SecureVec;
use busbar_ports::binder::{BindError, DestDef, TrustAnchor};

struct Binder;
impl ConfigBinder for Binder {
    fn bind(
        &self,
        _: u64,
        config: &[u8],
        _: &[&str],
        _: &[&str],
        _: &[&str],
        _: &[&str],
    ) -> Result<SecureVec, BindError> {
        Ok(SecureVec::from(config))
    }
    fn bind_any(
        &self,
        id: u64,
        config: &[u8],
        secret: &[&str],
        trust: &[&str],
        dest: &[&str],
        refs: &[&str],
    ) -> Result<SecureVec, BindError> {
        self.bind(id, config, secret, trust, dest, refs)
    }
    fn resolve_refs<'a>(
        &'a self,
        _: u64,
        _: u32,
        bound: SecureVec,
        _: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>> {
        Box::pin(async move { Ok(bound) })
    }
    fn unbind(&self, _: u64) {}
    fn unbind_refs(&self, _: u64, bound: &[u8]) -> Result<SecureVec, BindError> {
        Ok(SecureVec::from(bound))
    }
    fn secret(&self, _: u64, _: u32) -> Option<SecretRef> {
        None
    }
    fn trust(&self, _: u64, _: u32) -> Option<Arc<TrustAnchor>> {
        None
    }
    fn dest(&self, _: u64, _: u32) -> Option<Arc<DestDef>> {
        None
    }
}

fn registry(ids: Arc<crate::process::InstanceIds>, slots: Arc<SlotTable>) -> Registry {
    let mut builder = ImagesBuilder::new(&crate::host_fns::HOST, slots, Ceilings::DEFAULT);
    builder
        .admit_described(
            "test-secret",
            &[0; 64],
            &[],
            crate::admit::Signer::Linked,
            Described {
                kind: KindCode::Secret,
                methods: 0,
                facts: 0,
                items: Vec::new(),
                schema: None,
                metrics: Vec::new(),
                endpoint_paths: Box::default(),
            },
        )
        .expect("valid described image");
    Registry::new(builder.finish(), Arc::new(Binder), ids)
}

fn spec(name: &str) -> InstanceSpec<'_> {
    InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity: "test-secret",
        name,
        config_json: b"{}",
        limits: InstanceLimits::default(),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &[],
    }
}

#[test]
fn reserved_identity_survives_candidates_and_dropped_reservations_burn_ids() {
    let ids = Arc::new(crate::process::InstanceIds::default());
    let slots = Arc::new(SlotTable::new());
    let first = registry(Arc::clone(&ids), Arc::clone(&slots));
    let second = registry(ids, Arc::clone(&slots));
    let one = first.reserve(&spec("one")).expect("reserve one");
    let two = second.reserve(&spec("two")).expect("reserve two");
    assert_ne!(one.id(), two.id());
    assert_ne!(one.slot(), two.slot());
    assert_eq!(one.name(), "one");
    assert_eq!(one.identity(), "test-secret");
    assert_eq!(one.kind(), KindCode::Secret);
    let burnt = two.id();
    let released = two.slot();
    drop(two);
    assert!(slots.scrub_of(released).is_none());
    let three = second.reserve(&spec("three")).expect("reserve three");
    assert!(three.id() > burnt);
    assert!(slots.scrub_of(one.slot()).is_some());
}

/// The live scrub inventory lists a set exactly while its slot is leased: a released slot's set is gone though
/// its owner keeps it, and the slot's next lease lists its own set.
#[test]
fn the_scrub_inventory_follows_the_slot_leases() {
    let slots = Arc::new(SlotTable::new());
    let record = |scrub: &Arc<Scrub>| SlotRecord {
        kind: KindCode::Store,
        name: Arc::from("inventory"),
        scrub: Arc::clone(scrub),
        errors: &ErrorBook::None,
        undeclared_warned: AtomicBool::new(false),
    };
    let listed = || {
        let mut sets = Vec::new();
        slots
            .scrubs()
            .visit(|set: &Scrub| sets.push(std::ptr::from_ref(set)));
        sets
    };
    let (first, second) = (Arc::new(Scrub::new()), Arc::new(Scrub::new()));
    let lease = slots.alloc(record(&first), &[7; 64]);
    let slot = lease.slot();
    assert_eq!(listed(), [Arc::as_ptr(&first)]);
    drop(lease);
    assert!(listed().is_empty(), "a released slot's set is not listed");
    assert_eq!(Arc::strong_count(&first), 1, "nor held");
    let lease = slots.alloc(record(&second), &[7; 64]);
    assert_eq!(lease.slot(), slot, "the slot is leased again");
    assert_eq!(listed(), [Arc::as_ptr(&second)]);
}

#[test]
fn secret_dependency_names_never_fall_back_to_an_image_identity() {
    let registry = registry(
        Arc::new(crate::process::InstanceIds::default()),
        Arc::new(SlotTable::new()),
    );
    let instances = [
        (KindCode::Secret, spec("primary")),
        (KindCode::Secret, spec("test-secret")),
    ];
    assert_eq!(
        registry.secret_index("test-secret", &instances, &Sugars::default()),
        Some(1)
    );
    let only_primary = [(KindCode::Secret, spec("primary"))];
    assert_eq!(
        registry.secret_index("test-secret", &only_primary, &Sugars::default()),
        None
    );
}

#[test]
fn a_missing_core_secret_dependency_refuses_before_the_store_walk() {
    let registry = registry(
        Arc::new(crate::process::InstanceIds::default()),
        Arc::new(SlotTable::new()),
    );
    let instances = [(KindCode::Secret, spec("primary"))];
    assert!(registry
        .boot_plan_with_core(&instances, &Sugars::default(), &["missing"])
        .is_err());
}
