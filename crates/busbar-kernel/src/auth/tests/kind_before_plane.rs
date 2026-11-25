// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve before the plane (ONE-PATH step 3; ARCH-DECISIONS 7, KEY ACCESS = DENY BY DEFAULT;
//! DESIGN-REFINE GS-1): on EVERY route whose record names a kind, a key that holds no grant of
//! that kind is refused 403 before its plane is asked anything: whoever minted its credential,
//! whatever audience the route is bound to, and before its body or its upgrade request is
//! judged. Two stub planes stand in for any: root terms `zeds` (kind `zed`) and `yaks` (kind
//! `yak`). Core names neither.

use super::*;
use crate::auth::admission_table::{
    decide, BodyRead, Decision, Facts, Refusal, ScopeJudged, Step, Target, UpgradeAsked,
};
use crate::auth::native_keys::holds_record_scope;
use crate::auth::reference_plane;
use crate::auth::route_record::{RouteClass, Scope};
use crate::config::RoleBindingCfg;
use busbar_contract::records::AdminGrant;

const ZED: &str = "zed";
const YAK: &str = "yak";

/// The stub planes' declarations: from here `allowed_zeds` grants `zed` and `allowed_yaks` `yak`.
fn declare_stub_planes() {
    crate::plane_grants::grant::declare_root_term("zeds", [ZED]);
    crate::plane_grants::grant::declare_root_term("yaks", [YAK]);
}

/// A role binding that grants exactly `grants` (`allowed_<root term>` -> names) and no pools.
fn binding(grants: &[(&str, &[&str])]) -> RoleBindingCfg {
    RoleBindingCfg {
        group: Some("g".into()),
        admin_scope: None,
        verbs: None,
        plane_grants: grants
            .iter()
            .map(|(field, names)| {
                (
                    (*field).to_owned(),
                    names.iter().map(|name| (*name).to_owned()).collect(),
                )
            })
            .collect(),
        allow_caller_credential: Vec::new(),
    }
}

/// A principal data route that opens a unit and walks `kind`, judged by the fixture's verifier
/// (a credential minted elsewhere: an identity provider's, never this engine's), its caller's key
/// earned from `grant`, bound to `audience` or to none. The route selects nothing: the request
/// is admitted through its plane's own `request`, which this fixture never reaches.
fn kinded(grant: RoleBindingCfg, kind: &str, audience: Option<&str>) -> Fixture {
    kinded_record(
        grant,
        RouteRecord::stated(
            RouteClass::Data,
            Who::PRINCIPAL,
            Scope::walk(kind),
            Money::Unit,
        ),
        audience,
    )
}

/// The listing of a plane whose walk kind is `kind` (`ROUTE_CATALOG`: no unit, nothing selected),
/// otherwise as [`kinded`].
fn listing_of(grant: RoleBindingCfg, kind: &str, audience: Option<&str>) -> Fixture {
    kinded_record(
        grant,
        RouteRecord::stated(
            RouteClass::Catalog,
            Who::PRINCIPAL,
            Scope::walk(kind),
            Money::None,
        ),
        audience,
    )
}

/// [`kinded`] for any principal `record`.
fn kinded_record(grant: RoleBindingCfg, record: RouteRecord, audience: Option<&str>) -> Fixture {
    declare_stub_planes();
    let caller = Caller::for_test(Arc::from("plane/test"), KindCode::Plane);
    let core = Arc::new(KernelServices::new());
    let native = core.admit_native_invocation(&caller).unwrap();
    let generation = Arc::new(ServingGeneration::try_new(core, Arc::new(NoChildren)).unwrap());
    let mut app = (*app()).clone();
    app.config_generation.store(7, Ordering::Release);
    app.rebind(BTreeMap::from([(
        "provider-42".into(),
        BTreeMap::from([("reader".into(), grant)]),
    )]));
    app.cost = Arc::new(crate::cost::CostBasis::resolve_parts(
        None,
        1,
        &BTreeMap::from([(
            "g".into(),
            GroupCfg {
                enabled: true,
                ..Default::default()
            },
        )]),
    ));
    let app = Arc::new(app);
    let mounted = Mounted {
        record: record.clone(),
        route: 3,
        methods: METHOD_POST,
        flags: 0,
        auth: busbar_ports::plane::route_who::PRINCIPAL,
        effective: busbar_ports::plane::route_who::PRINCIPAL,
        pattern: "/resource".into(),
        catalog: record.class == RouteClass::Catalog,
        resource_kinds: Vec::<Box<str>>::new().into(),
    };
    let line = Line {
        route: Route {
            methods: METHOD_POST,
            path_form: PATH_EXACT,
            path: "/resource".into(),
            fields: vec![],
            rung: 3,
        },
        claimant: Claimant::Plane("plane/test".into()),
        auth: LineAuth::Chain(
            vec!["provider-42".into()],
            busbar_contract::route::AuthPoints::EMPTY,
        ),
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    };
    let port: Arc<dyn busbar_ports::transport::TransportPort> = Arc::new(Transport);
    let plan = PhysicalPlan::new(
        "listen".into(),
        port.clone(),
        GuestList::seal(vec![line.clone()]).unwrap(),
        vec![
            RouteBinding::plane(line, caller.clone(), mounted, vec!["provider-42".into()]).unwrap(),
        ],
    )
    .unwrap();
    let route_binding = plan.routes()[0].clone();
    let prepared = Arc::new(
        PreparedListener::new(
            &app,
            &crate::plugin_routes::PluginRouteTable::empty(),
            vec![],
            vec![],
            None,
            false,
        )
        .unwrap()
        .with_physical(plan)
        .unwrap(),
    );
    let listener = PhysicalListener::new(
        Arc::new(AppHandle::new(app.clone())),
        "listen".into(),
        port,
        AdmissionClass::Data,
        Arc::new(move |_, slot| (slot == "listen").then(|| prepared.clone())),
    )
    .unwrap();
    let replay = Arc::new(Owners(AtomicUsize::new(0), AtomicBool::new(false)));
    let calls = Arc::new(Port {
        calls: AtomicUsize::new(0),
        not_mine: false,
        native: true,
    });
    let owners = Arc::new(AuthOwners {
        issued: replay.clone(),
        replay: replay.clone(),
        cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
    });
    let chain = Arc::new(NativeChain::data(7, vec![instance(42, calls.clone())], owners).unwrap());
    let admission = crate::auth::admission_table::admission_of(&record);
    let withheld = withheld_carriers(&chain);
    let route = Arc::new(NativeDataRoute {
        ticket: None,
        root_term: None,
        withheld_names: crate::auth::native_chain::HeaderNames::of(
            withheld.iter().map(|carrier| &**carrier),
        ),
        withheld,
        audience: audience.map(Arc::from),
        public_url: None,
        challenge: None,
        record,
        admission,
        binding: route_binding,
        caller,
        cost: app.cost.clone(),
        owners: DataRouteOwners {
            generation,
            inventory: None,
            chain,
            keys: Arc::default(),
            routes: Arc::new(RequestRoutes::new("plane/test", None, None, None).unwrap()),
            listing_kinds: Arc::default(),
        },
    });
    Fixture {
        route,
        connection: listener.connect(accepted()),
        budget: ProcessAdmission::with_limits(8, 1 << 20, 1 << 18),
        replay,
        calls,
        _native: native,
    }
}

/// One verified request on `f`'s route taken to its admission's completion: `Ok` when it is
/// authorized (only then could its plane be driven), else the refusal.
async fn completed(f: &Fixture, stream: u64) -> Result<(), DataRefused> {
    let (request, wire, cx, _owner) = arrival(f, stream);
    let pending = f.route.prepare_test(request, wire, cx).await?;
    pending.complete().await.map(drop)
}

/// The route of a plane bound to an audience (RFC 8707): what a plane such as a tool plane is.
const YAKS_AUDIENCE: &str = "https://gw.example.com/yaks";

/// (a) A key granted `allowed_zeds` only, on a `yaks` route bound to no audience: 403 at Approve,
/// before the plane is asked anything and before any replay claim. Red before: admitted (the
/// pre-plane kind check ran only on an audience-bound plane, for a credential minted here).
#[tokio::test]
async fn a_key_granted_another_kind_is_refused_before_the_plane_on_a_route_bound_to_no_audience() {
    let f = kinded(binding(&[("allowed_zeds", &["z1"])]), YAK, None);
    assert_eq!(completed(&f, 1).await, Err(DataRefused::Scope));
    assert_eq!(
        DataRefused::Scope.refusal(true),
        Some(Refusal::ScopeDenied),
        "refusal row 10: 403"
    );
    assert_eq!(Refusal::ScopeDenied.row(true).status, 403);
    assert_eq!(f.calls.calls.load(Ordering::SeqCst), 1, "verified once");
    assert_eq!(
        f.replay.0.load(Ordering::SeqCst),
        0,
        "refused before its replay claim: nothing of the request went further"
    );
}

/// (b) The same key on an audience-bound `yaks` route, its credential minted elsewhere (the
/// chain's identity provider, not this engine): the same 403. Red before: admitted (only a
/// credential minted here was asked).
#[tokio::test]
async fn a_key_granted_another_kind_is_refused_before_the_plane_whoever_minted_its_credential() {
    let f = kinded(
        binding(&[("allowed_zeds", &["*"])]),
        YAK,
        Some(YAKS_AUDIENCE),
    );
    assert_eq!(completed(&f, 1).await, Err(DataRefused::Scope));
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
}

/// (c) A key with no `allowed_` member at all reaches nothing: refused on both planes. Red
/// before: admitted on both.
#[tokio::test]
async fn a_key_with_no_grant_list_is_refused_on_every_plane() {
    for (stream, kind) in [(1, ZED), (3, YAK)] {
        let f = kinded(binding(&[]), kind, None);
        assert_eq!(
            completed(&f, stream).await,
            Err(DataRefused::Scope),
            "{kind}: deny by default"
        );
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "{kind}");
    }
}

/// (f) `allowed_yaks: ["*"]` reaches every item of `yak`, and so passes Approve's kind half on a
/// `yaks` route (the item is still judged by the walk); a list of names does too. The refusal
/// above is the grant's, never the route's.
#[tokio::test]
async fn a_key_granted_the_routes_kind_passes_the_kind_judgement() {
    for (stream, names) in [(1, &["*"][..]), (3, &["y1"][..])] {
        let f = kinded(binding(&[("allowed_yaks", names)]), YAK, None);
        assert_eq!(completed(&f, stream).await, Ok(()), "{names:?}");
    }
}

/// (h) A listing is judged like every other kinded route: a key that holds no grant of the
/// listing's walk kind (granted only another kind, or no list at all) is refused 403 at Approve,
/// before the plane renders anything and before any replay claim, whatever audience the listing
/// is bound to. Red before (AUTHZ-LAND 2b596c2b95): a listing required no kind, so such a key was
/// served a 200 with an empty list where the audience-bound plane had refused it 403.
#[tokio::test]
async fn a_key_without_the_listings_kind_is_refused_before_the_plane_renders_it() {
    for audience in [None, Some(YAKS_AUDIENCE)] {
        for (stream, grant) in [(1, binding(&[("allowed_zeds", &["*"])])), (3, binding(&[]))] {
            let f = listing_of(grant, YAK, audience);
            assert_eq!(
                f.route.record().class,
                RouteClass::Catalog,
                "the fixture is a listing"
            );
            assert_eq!(
                completed(&f, stream).await,
                Err(DataRefused::Scope),
                "{audience:?} stream {stream}"
            );
            assert_eq!(
                f.replay.0.load(Ordering::SeqCst),
                0,
                "{audience:?} stream {stream}: refused before its replay claim"
            );
        }
    }
}

/// (e) On the production path: a verified caller whose key holds no grant of the route's kind
/// is answered 403 where its upgrade request (or its body) would otherwise be refused first.
/// Red before: 400 `NotAnUpgrade`. A key granted the kind keeps the input's own row.
#[tokio::test]
async fn a_key_without_the_kind_is_refused_403_before_its_upgrade_request_or_body_is_judged() {
    for refusal in [
        Refusal::NotAnUpgrade,
        Refusal::NoUpgradeTransport,
        Refusal::BodyTooLarge,
        Refusal::Trailers,
    ] {
        for (grant, expected) in [
            (binding(&[("allowed_zeds", &["*"])]), DataRefused::Scope),
            (binding(&[]), DataRefused::Scope),
            (
                binding(&[("allowed_yaks", &["*"])]),
                match refusal {
                    Refusal::NotAnUpgrade => DataRefused::NotAnUpgrade,
                    Refusal::NoUpgradeTransport => DataRefused::NoUpgradeTransport,
                    Refusal::BodyTooLarge => DataRefused::TooLarge,
                    _ => DataRefused::Trailers,
                },
            ),
        ] {
            let f = kinded(grant, YAK, None);
            let (mut request, _wire, cx, _owner) = arrival(&f, 1);
            let preparation = request.begin_data_preparation().unwrap();
            let pending = f.route.prepare(preparation, cx).await.unwrap();
            assert_eq!(
                pending.refuse_input(refusal).reason(),
                expected,
                "{refusal:?}"
            );
        }
    }
}

fn key(scopes: Option<&[(&str, &str)]>) -> VirtualKey {
    VirtualKey {
        id: "vk_kind".into(),
        enabled: true,
        allowed_scopes: scopes.map(|scopes| {
            scopes
                .iter()
                .map(|(kind, value)| ScopeRef {
                    kind: (*kind).into(),
                    value: (*value).into(),
                })
                .collect()
        }),
        ..VirtualKey::default()
    }
}

fn walking(kind: &str) -> RouteRecord {
    RouteRecord::stated(
        RouteClass::Data,
        Who::PRINCIPAL,
        Scope::walk(kind),
        Money::Unit,
    )
}

/// The judgement itself, every case of the rule (ARCH-DECISIONS 7): a list, `["*"]`, `[]`,
/// absent, a malformed list, and an admin key. Red before: the key with no list and the admin
/// key were let through, and `*` beside a name was read as a grant.
#[test]
fn the_kind_judgement_is_the_one_grant_rule() {
    let yaks = walking(YAK);
    assert!(holds_record_scope(&yaks, &key(Some(&[(YAK, "y1")]))));
    assert!(holds_record_scope(&yaks, &key(Some(&[(YAK, "*")]))));
    assert!(
        !holds_record_scope(&yaks, &key(Some(&[(ZED, "*")]))),
        "a key granted another kind"
    );
    assert!(
        !holds_record_scope(&yaks, &key(Some(&[]))),
        "an explicit [] is none"
    );
    assert!(
        !holds_record_scope(&yaks, &key(None)),
        "no allowed_ member at all reaches nothing"
    );
    assert!(
        !holds_record_scope(&yaks, &key(Some(&[(YAK, "*"), (YAK, "y1")]))),
        "`*` beside a name grants nothing of that kind"
    );
    // (d) An admin key carries no data-plane grant, whatever its lists say.
    for scopes in [None, Some(&[(YAK, "*")][..])] {
        let admin = VirtualKey {
            admin: Some(AdminGrant {
                scope: "full".to_owned(),
                verbs: Vec::new(),
            }),
            ..key(scopes)
        };
        assert!(!holds_record_scope(&yaks, &admin), "admin {scopes:?}");
    }
}

/// (g) A kind a plane declares after the key was written is reachable by no existing key: not a
/// key granted every item of another kind, not a key that states no list.
#[test]
fn a_kind_declared_after_the_key_was_written_is_held_by_no_existing_key() {
    let later = walking("gnu");
    for scopes in [None, Some(&[(ZED, "*")][..]), Some(&[(YAK, "*")][..])] {
        assert!(!holds_record_scope(&later, &key(scopes)), "{scopes:?}");
    }
}

/// A route that names no kind requires none: the kind judgement refuses no key there.
#[test]
fn a_route_that_names_no_kind_requires_none() {
    let free = RouteRecord::stated(RouteClass::Data, Who::PRINCIPAL, Scope::none(), Money::Unit);
    for scopes in [None, Some(&[][..]), Some(&[(ZED, "*")][..])] {
        assert!(holds_record_scope(&free, &key(scopes)), "{scopes:?}");
    }
}

/// A listing names its walk kind and is judged by the one grant rule like any kinded route: a key
/// granted that kind (a name or `*`) holds it; a key with no list, `[]`, or only another kind
/// holds none. Red before: a listing required no kind.
#[test]
fn a_listing_requires_a_grant_of_its_walk_kind() {
    let listing = RouteRecord::stated(
        RouteClass::Catalog,
        Who::PRINCIPAL,
        Scope::walk(YAK),
        Money::None,
    );
    for scopes in [Some(&[(YAK, "y1")][..]), Some(&[(YAK, "*")][..])] {
        assert!(holds_record_scope(&listing, &key(scopes)), "{scopes:?}");
    }
    for scopes in [None, Some(&[][..]), Some(&[(ZED, "*")][..])] {
        assert!(!holds_record_scope(&listing, &key(scopes)), "{scopes:?}");
    }
}

/// What is known of a verified caller with a valid key: nothing past step 3.
fn verified() -> Facts {
    Facts {
        verified: Some(Verified::Identity { shared: false }),
        policy: Some(Policy::Valid),
        ..Facts::arrived(true, false)
    }
}

/// (e) The truth table: on an upgrade route the grant is asked, and a denial answered, before
/// the upgrade request is judged; on a walk route a denied grant of its kind is answered before
/// its body. Red before: the upgrade step ran first (400 `NotAnUpgrade`), and the walk's scope
/// belonged to FORWARD alone (the body's own refusal won).
#[test]
fn the_table_judges_the_grant_before_the_upgrade_request_and_the_body() {
    let upgrade = reference_plane::route_of(Admission::Upgrade).expect("declared");
    let upgrade = Target::Route(&upgrade.record);
    assert_eq!(decide(upgrade, &verified()), Decision::Run(Step::Scope));
    let mut facts = verified();
    facts.scope = Some(ScopeJudged::Denied);
    facts.upgrade = Some(UpgradeAsked::NotAnUpgrade);
    assert_eq!(
        decide(upgrade, &facts),
        Decision::Refuse {
            refusal: Refusal::ScopeDenied,
            verified: true
        }
    );
    facts.scope = Some(ScopeJudged::Permitted);
    assert_eq!(
        decide(upgrade, &facts),
        Decision::Refuse {
            refusal: Refusal::NotAnUpgrade,
            verified: true
        },
        "a granted key is told its request is no upgrade"
    );

    let walk = reference_plane::route_of(Admission::Walk).expect("declared");
    let walk = Target::Route(&walk.record);
    for body in [None, Some(BodyRead::Trailers), Some(BodyRead::OverCap)] {
        let mut facts = verified();
        facts.body = body;
        facts.scope = Some(ScopeJudged::Denied);
        assert_eq!(
            decide(walk, &facts),
            Decision::Refuse {
                refusal: Refusal::ScopeDenied,
                verified: true
            },
            "{body:?}"
        );
    }
    let mut facts = verified();
    facts.body = Some(BodyRead::Taken);
    assert_eq!(decide(walk, &facts), Decision::Run(Step::Scope));
}

/// The settings schema of the `pools` grammar's plane (as `request_admission_tests` states it).
const POOLS_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// The seat `seat`'s routes over a provider catalog of two member sets: `p`, whose member is a
/// Caller source (BYOK-MODEL: its carrier fixed at assembly), and `q`, an Operator-source set. The
/// seat's own kind is `pool`.
fn caller_source_routes() -> Arc<RequestRoutes> {
    use crate::config::{self, providers};
    use crate::plane_driver::provider_catalog::ProviderPlane;
    let grammar = crate::tests::pools_grammar("seat");
    let definitions = providers::catalog_from_str(
        "provider:\n  protocol: wire\n  base_url: https://upstream.example\n",
        &grammar,
    )
    .unwrap();
    let deployment = config::deploy_from_yaml_str("providers:\n  provider: {api_key: none}\npools:\n  models:\n    m:\n      provider: provider\n      upstream_model: wire-m\n  p: {members: [m]}\n  q: {members: [m]}\n", &grammar).unwrap();
    let mut resolved = config::resolve_with_provider_planes(
        &deployment,
        &definitions,
        &[ProviderPlane {
            instance: "seat".into(),
            image: "image".into(),
            protocols: ["wire".into()].into(),
            schema: r#"{"type":"object","additionalProperties":false}"#.into(),
            member_paths: vec!["/models/*".into()],
            group_paths: vec!["/*".into()],
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            want_keys: vec!["context_max".into()],
            settings_schema: Some(POOLS_SETTINGS_SCHEMA.into()),
            caller_carriers: Vec::new(),
        }],
    )
    .unwrap();
    let mut plan = resolved.catalogs.remove("seat").unwrap();
    let walk = plan.select("p").expect("the set `p` is held").to_owned();
    let carrier = crate::auth_bindings::caller_source::choose_carrier(
        &[busbar_ports::auth::DeclaredCarrier {
            place: busbar_ports::auth::CarrierPlace::Header,
            field: "x-upstream-key".into(),
            scheme: None,
            proof: false,
        }],
        &[],
    )
    .expect("a header carrier no chain position reads");
    for ((at, _), target) in plan.targets.iter_mut() {
        if *at == walk {
            target.credential_mode = busbar_contract::config::UpstreamCreds::Passthrough;
            target.caller_carrier = Some(carrier.clone());
        }
    }
    Arc::new(
        RequestRoutes::new("seat", Some(Arc::from("pool")), Some(Arc::new(plan)), None).unwrap(),
    )
}

/// A binding that grants only `allow_caller_credential` (no `allowed_<root term>` list).
fn caller_grant(sets: &[&str]) -> RoleBindingCfg {
    RoleBindingCfg {
        allow_caller_credential: sets.iter().map(|set| (*set).to_owned()).collect(),
        ..binding(&[])
    }
}

/// [`kinded`] on a walk route of kind `pool` whose seat walks [`caller_source_routes`].
fn caller_walked(grant: RoleBindingCfg) -> Fixture {
    let mut f = kinded(grant, "pool", None);
    let route = Arc::get_mut(&mut f.route).expect("the fixture's route is held once");
    route.owners.routes = caller_source_routes();
    f
}

/// BYOK K1 (designer 2A-sec 15:44): a verified caller whose grant is `allow_caller_credential`
/// naming a Caller-source set of the route's seat holds the grant that set is reached under, so it
/// passes Approve's kind half (the walk then admits it to that set alone, as itself). A grant naming
/// no Caller-source set of the seat, and no grant, are refused 403 at Approve, before any replay
/// claim. Red before: the kind half asked only for the route's own kind (`pool`), so the grant that
/// is the ONLY way to reach a Caller-source set could never get past it.
#[tokio::test]
async fn with_the_grant_it_is_served_as_itself() {
    let f = caller_walked(caller_grant(&["p"]));
    assert_eq!(
        completed(&f, 1).await,
        Ok(()),
        "the caller-credential grant of `p` passes Approve on the seat that walks `p`"
    );
    for (stream, grant) in [(3, caller_grant(&["elsewhere"])), (5, binding(&[]))] {
        let f = caller_walked(grant);
        assert_eq!(completed(&f, stream).await, Err(DataRefused::Scope));
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "stream {stream}");
    }
}
