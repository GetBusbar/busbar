// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HostNeeds HARNESS (OUTSTANDING row 2): `HostNeeds` driven the way a chain's Needs reach it, over
//! the kernel's real `Binder` (CHECK endpoints frozen per instance), a counting resolver, a counting
//! custody double and a scripted `NeedIo` that counts dials, records each dial's budget and drops a
//! conn visibly. The IF §14 arms busbar-plugin-test names for W1-C1A run here, beside the code they
//! pin (that crate has no `HostNeeds` and builds no `NeedOut`): C-CONN-SCOPE, C-EGRESS-CLASS,
//! C-EGRESS-OWNPORT, C-NEED-DECODE (the class half), C-POOL-STATE, C-POOL-WARM, C-SCHEME,
//! C-UNIX-DEST, C-LIMITS (the connect cap) and C-TRANSPORT's connector halves.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::secret_ref::SecretRef;
use busbar_kernel::config::Destinations;
use busbar_kernel::custody::{CustodyDenied, HeldView, Leased, RoundValues};
use busbar_kernel::plugin_config::Binder;
use busbar_plugin_sdk::host_side::caller::{Accept, CallStack, InstanceLimits};
use busbar_plugin_sdk::need::egress::{
    DEFAULT, LOOPBACK_ALLOWED, OPEN_WEB, OPERATOR_INFRASTRUCTURE as OPERATOR, PROVIDER,
};
use busbar_plugin_sdk::need::op::{FETCH, OPEN};
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::CallCx;

use super::*;
use crate::guard::{Guard, Resolved};
use crate::native_need_authority_tests::{DeniedDirectory, DeniedRecords};

/// The answer a name gets unless a test states another: a public address.
const PUBLIC: &str = "93.184.216.34";

/// What the doubles saw.
#[derive(Default)]
struct Effects {
    /// Name lookups the judge asked for.
    dns: AtomicUsize,
    /// Dials the transport made.
    dials: AtomicUsize,
    /// Conns dropped (closed).
    closed: AtomicUsize,
    /// Custody resolves (each one a certificate read).
    resolves: AtomicUsize,
    /// STARTTLS upgrades the transport made.
    upgrades: AtomicUsize,
    /// Each dial's connect budget.
    budgets: Mutex<Vec<Duration>>,
    /// Each dial's unix path and admitted addresses.
    routes: Mutex<Vec<(Option<String>, Vec<SocketAddr>)>>,
    /// A dial that never connects (a black-holed destination).
    blackhole: AtomicBool,
    /// Names the resolver answers other than [`PUBLIC`].
    answers: Mutex<HashMap<String, IpAddr>>,
    /// The client certificate custody holds, and its custody generation.
    cert: Mutex<Vec<u8>>,
    cert_generation: AtomicU64,
}

fn count(a: &AtomicUsize) -> usize {
    a.load(Ordering::SeqCst)
}

impl Effects {
    fn snapshot(&self) -> [usize; 3] {
        [count(&self.dns), count(&self.dials), count(&self.resolves)]
    }
}

struct Resolver(Arc<Effects>);
impl Resolve for Resolver {
    fn resolve(&self, host: &str, done: Resolved) {
        self.0.dns.fetch_add(1, Ordering::SeqCst);
        let ip = self
            .0
            .answers
            .lock()
            .unwrap()
            .get(host)
            .copied()
            .unwrap_or_else(|| PUBLIC.parse().unwrap());
        done(Ok(vec![ip]));
    }
}

/// A conn of the scripted transport: dropping it is a close.
struct Conn(Arc<Effects>);
impl Drop for Conn {
    fn drop(&mut self) {
        self.0.closed.fetch_add(1, Ordering::SeqCst);
    }
}

struct Io(Arc<Effects>);
impl NeedIo for Io {
    type Conn = Conn;
    async fn timeout<F: Future + Send>(
        &self,
        duration: Duration,
        future: F,
    ) -> Result<F::Output, NeedErr> {
        tokio::time::timeout(duration, future)
            .await
            .map_err(|_| NeedErr::Timeout)
    }
    async fn dial(&self, d: Dial<'_>) -> Result<Dialled<Conn>, NeedErr> {
        self.0.dials.fetch_add(1, Ordering::SeqCst);
        self.0.budgets.lock().unwrap().push(d.timeout);
        self.0
            .routes
            .lock()
            .unwrap()
            .push((d.unix.map(str::to_owned), d.route.addrs.clone()));
        if self.0.blackhole.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(Dialled {
            conn: Conn(Arc::clone(&self.0)),
            alpn: "".into(),
            resumed: false,
            channel_binding: crate::tls::client::EndPointBinding::default(),
        })
    }
    async fn upgrade(
        &self,
        conn: Conn,
        _: TlsPlan<'_>,
        _: Duration,
    ) -> Result<Dialled<Conn>, NeedErr> {
        self.0.upgrades.fetch_add(1, Ordering::SeqCst);
        Ok(Dialled {
            conn,
            alpn: "".into(),
            resumed: false,
            channel_binding: crate::tls::client::EndPointBinding::default(),
        })
    }
    async fn write(&self, _: &mut Conn, bytes: &[u8], _: Duration) -> Result<usize, NeedErr> {
        Ok(bytes.len())
    }
    async fn read(&self, _: &mut Conn, _: &mut [u8], _: Duration) -> Result<usize, NeedErr> {
        Ok(0)
    }
    fn healthy(&self, _: &Conn) -> bool {
        true
    }
    async fn fetch(
        &self,
        _: FetchReq<'_>,
        _: &dyn Admission,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        panic!("the harness drives a FETCH through fetch_plan and its admission")
    }
}

struct Custody(Arc<Effects>);
impl SecretCustody for Custody {
    async fn resolve(&self, _: &Caller<'_>, _: u32) -> Result<Arc<SecureVec>, CustodyDenied> {
        self.0.resolves.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(SecureVec::from(
            self.0.cert.lock().unwrap().clone(),
        )))
    }
    fn generation(&self, _: &Caller<'_>, _: u32) -> u64 {
        self.0.cert_generation.load(Ordering::SeqCst)
    }
    fn resolve_ref<'a>(
        &'a self,
        _: CallCx,
        _: &'a SecretRef,
    ) -> BoxFut<'a, Result<Leased, CustodyDenied>> {
        panic!("a Need never resolves a core secret reference")
    }
    fn seed(&self, _: u64, _: RoundValues) {}
    fn unseed(&self, _: u64) {}
    fn held(&self, _: u64, _: u32) -> Option<HeldView> {
        None
    }
}

type Host<I> = HostNeeds<Custody, DeniedRecords, DeniedDirectory, I, Resolver>;

struct Harness<I: NeedIo = Io> {
    needs: Host<I>,
    effects: Arc<Effects>,
    binder: Arc<Binder>,
}

/// The harness over the scripted transport and the strict guard.
fn harness() -> Harness {
    harness_over(Guard::default(), Io)
}

/// The harness over `io` (built over the shared effects) and `guard` (its own ports already published).
fn harness_over<I: NeedIo>(guard: Guard, io: impl FnOnce(Arc<Effects>) -> I) -> Harness<I> {
    let effects = Arc::new(Effects::default());
    effects.cert_generation.store(1, Ordering::SeqCst);
    *effects.cert.lock().unwrap() = b"client certificate chain and key".to_vec();
    let binder = Arc::new(Binder::new(Arc::default(), Vec::new()));
    let needs = HostNeeds::new(
        io(Arc::clone(&effects)),
        Judge::new(guard, Resolver(Arc::clone(&effects))),
        Custody(Arc::clone(&effects)),
        DeniedRecords,
        DeniedDirectory,
        Arc::clone(&binder) as Arc<dyn ConfigBinder>,
        NeedLimits::default(),
    );
    Harness {
        needs,
        effects,
        binder,
    }
}

impl<I: NeedIo> Harness<I> {
    /// Bind `instance` with the CHECK endpoints it declared: `(op, tls, class, dest)`.
    fn instance(&self, instance: u64, declared: &[(u32, u32, u32, &str)]) {
        self.binder
            .bind(instance, b"{}", &[], &[], &[], &[])
            .expect("the instance binds");
        let endpoints: Vec<NetworkEndpoint> = declared
            .iter()
            .map(|&(op, tls, class, dest)| {
                NetworkEndpoint::new(op, tls | (class << 16), dest).expect("a CHECK endpoint")
            })
            .collect();
        self.binder
            .freeze_network(instance, &endpoints)
            .expect("the CHECK endpoints freeze");
    }

    /// `host` answers `ip`.
    fn answer(&self, host: &str, ip: &str) {
        self.effects
            .answers
            .lock()
            .unwrap()
            .insert(host.to_owned(), ip.parse().unwrap());
    }

    async fn open(
        &self,
        cx: &Caller<'_>,
        dest: &str,
        tls: TlsMode<'_>,
        egress: u32,
    ) -> Result<Opened, NeedErr> {
        self.needs
            .open_conn(cx, OpenNeed { dest, tls, egress })
            .await
    }

    /// A FETCH up to the transport: decided, then its one connection judged as the transport's
    /// client asks.
    async fn fetch(&self, cx: &Caller<'_>, url: &str, egress: u32) -> Result<(), NeedErr> {
        let need = FetchNeed {
            method: "GET",
            url,
            headers: Records::new(&[]),
            body: &[],
            max_body: 0,
            trust: 0,
            cert: None,
            egress,
            status_only: false,
        };
        let (req, checked) = self.needs.fetch_plan(cx, need).await?;
        let (host, port) = judge::split_url(req.need.url)?;
        let secured = busbar_contract::net::scheme_is(url, "https");
        let dialer = Dialer {
            judge: &self.needs.judge,
            checked: &checked,
            lifted: checked
                .lifted
                .then(|| self.needs.lifted.slot(cx.instance, cx.name)),
        };
        dialer.dial(&host, port, secured).await.map(drop)
    }
}

fn caller(instance: u64, chain: u64, accept: u8) -> Caller<'static> {
    Caller {
        plugin: "fixture",
        kind: KindCode::Store,
        name: "fixture",
        instance,
        slot: 0,
        chain,
        deadline: Instant::now() + Duration::from_secs(60),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits {
            accept: Accept(accept),
            ..InstanceLimits::default()
        },
    }
}

fn required() -> TlsMode<'static> {
    TlsMode::Required {
        sni: "",
        alpn: "",
        trust: 0,
    }
}

fn mutual() -> TlsMode<'static> {
    TlsMode::Mutual {
        sni: "",
        alpn: "",
        trust: 0,
        cert: 1,
    }
}

fn inband() -> TlsMode<'static> {
    TlsMode::Inband {
        sni: "",
        alpn: "",
        trust: 0,
        cert: None,
    }
}

/// A config commit that changes the guard's lists (each call names a new extra refusal).
fn publish(guard: &Guard) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    guard.publish(&Destinations {
        block_private_addresses: true,
        blocked: vec![format!("refused-{n}.example")],
        listens: Vec::new(),
    });
}

const DB: &str = "db.internal:5432";

/// The operator's `private_reach` entry naming [`DB`] (an OPEN, in any TLS mode): a private database is reached
/// only under it, whatever class the need states.
const DB_REACH: &str = "tcp://db.internal:5432";

// C-CONN-SCOPE (rounds 15, 16): a conn is reachable only under its own `(instance, chain)`; release
// closes exactly that chain's conns; 10,000 chains on 16 threads each see only their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
async fn conns_are_scoped_to_their_chain() {
    let h = harness();
    h.instance(1, &[(OPEN, TLS_REQUIRED, OPERATOR, DB)]);
    h.instance(2, &[(OPEN, TLS_REQUIRED, OPERATOR, DB)]);
    lift(&h, 1, &[DB_REACH]);
    h.answer("db.internal", "10.0.0.5");
    let a = caller(1, 11, 0);
    let b = caller(1, 12, 0);
    let mine = h
        .open(&a, DB, required(), OPERATOR)
        .await
        .expect("chain a opens");
    let theirs = h
        .open(&b, DB, required(), OPERATOR)
        .await
        .expect("chain b opens");

    // Another chain of the same instance, and the same chain value under another instance, are
    // INVALID for every conn operation, and the conn stays its owner's.
    for other in [&b, &caller(2, 11, 0)] {
        assert_eq!(
            h.needs.write_conn(other, mine.id, b"x").await,
            Err(NeedErr::Invalid)
        );
        let mut buf = [0u8; 4];
        assert_eq!(
            h.needs.read_conn(other, mine.id, &mut buf).await,
            Err(NeedErr::Invalid)
        );
        assert_eq!(
            h.needs
                .starttls_conn(other, mine.id, required())
                .await
                .err(),
            Some(NeedErr::Invalid)
        );
        h.needs.close(other, mine.id, true).await;
    }
    assert_eq!(h.needs.write_conn(&a, mine.id, b"x").await, Ok(1));
    // A sync call (chain 0) never reaches a Need.
    assert_eq!(
        h.open(&caller(1, 0, 0), DB, required(), OPERATOR)
            .await
            .err(),
        Some(NeedErr::Invalid)
    );

    // Release closes exactly chain a's conns.
    let closed = count(&h.effects.closed);
    h.needs.release(&a);
    assert_eq!(count(&h.effects.closed), closed + 1);
    assert_eq!(
        h.needs.write_conn(&a, mine.id, b"x").await,
        Err(NeedErr::Invalid)
    );
    assert_eq!(h.needs.write_conn(&b, theirs.id, b"x").await, Ok(1));
    h.needs.release(&b);
    assert_eq!(h.needs.table.chains(), 0);

    let h = Arc::new(h);
    let tasks: Vec<_> = (0..16u64)
        .map(|thread| {
            let h = Arc::clone(&h);
            tokio::spawn(async move {
                for i in 0..625u64 {
                    let chain = 1_000 + thread * 625 + i;
                    let cx = caller(1, chain, 0);
                    let mine = h.open(&cx, DB, required(), OPERATOR).await.expect("opens");
                    let foreign = caller(1, chain + 1_000_000, 0);
                    assert_eq!(
                        h.needs.write_conn(&foreign, mine.id, b"x").await,
                        Err(NeedErr::Invalid)
                    );
                    assert_eq!(h.needs.write_conn(&cx, mine.id, b"x").await, Ok(1));
                    h.needs.release(&cx);
                }
            })
        })
        .collect();
    for task in tasks {
        task.await.expect("a chain task");
    }
    assert_eq!(h.needs.table.chains(), 0);
    assert_eq!(count(&h.effects.closed), count(&h.effects.dials));
}

// C-CONN-SCOPE (round 16): a conn the chain drops unclosed is closed at the chain's end, whatever the
// chain's status, and never pooled; a chain that made no Need costs nothing at release.
#[tokio::test]
async fn an_unclosed_conn_is_released_and_a_never_need_chain_makes_no_call() {
    let h = harness();
    h.instance(1, &[(OPEN, TLS_REQUIRED, OPERATOR, DB)]);
    lift(&h, 1, &[DB_REACH]);
    h.answer("db.internal", "10.0.0.5");
    // Three chains (the driver releases at OK, REFUSED and FAILED alike) each leave a conn open.
    for chain in [21, 22, 23] {
        let cx = caller(1, chain, 0);
        h.open(&cx, DB, required(), OPERATOR).await.expect("opens");
        let closed = count(&h.effects.closed);
        h.needs.release(&cx);
        assert_eq!(count(&h.effects.closed), closed + 1, "chain {chain}");
    }
    assert_eq!(
        h.needs.reuse_set.idle(),
        0,
        "a released conn is never pooled"
    );
    assert_eq!(h.needs.table.chains(), 0);

    let before = (h.effects.snapshot(), count(&h.effects.closed));
    h.needs.release(&caller(1, 24, 0));
    assert_eq!((h.effects.snapshot(), count(&h.effects.closed)), before);
    assert_eq!(h.needs.table.chains(), 0);
}

// C-EGRESS-CLASS: the stated class is the one judged; two classes on one instance get two ReuseKeys;
// a class above 4 reaches nothing.
#[tokio::test]
async fn stated_classes_are_judged() {
    let h = harness();
    let api = "api.example.test:443";
    let private = "private.example.test:443";
    h.instance(
        1,
        &[
            (OPEN, TLS_REQUIRED, OPERATOR, api),
            (OPEN, TLS_REQUIRED, OPERATOR, private),
        ],
    );
    // One CHECK row per operation and destination: the loopback-allowed registration is another instance's.
    h.instance(2, &[(OPEN, TLS_REQUIRED, LOOPBACK_ALLOWED, private)]);
    h.answer("private.example.test", "10.0.0.7");
    let cx = caller(1, 31, 0);
    let loopback = caller(2, 32, 0);

    // Two classes, one destination: two keys. Each class dials once and is lent its own conn back.
    let default = h
        .open(&cx, api, required(), DEFAULT)
        .await
        .expect("DEFAULT");
    h.needs.close(&cx, default.id, true).await;
    let provider = h
        .open(&cx, api, required(), PROVIDER)
        .await
        .expect("PROVIDER");
    assert_eq!(
        provider.flags & open_flag::REUSED,
        0,
        "another class's conn is never lent"
    );
    h.needs.close(&cx, provider.id, true).await;
    assert_eq!(count(&h.effects.dials), 2);
    for class in [DEFAULT, PROVIDER] {
        let again = h.open(&cx, api, required(), class).await.expect("reused");
        assert_ne!(again.flags & open_flag::REUSED, 0, "class {class}");
        h.needs.close(&cx, again.id, true).await;
    }
    assert_eq!(count(&h.effects.dials), 2);

    // A private answer is judged under the class the Need states.
    for class in [DEFAULT, PROVIDER, OPEN_WEB, LOOPBACK_ALLOWED] {
        let who = if class == LOOPBACK_ALLOWED {
            &loopback
        } else {
            &cx
        };
        let before = h.effects.snapshot();
        assert_eq!(
            h.open(who, private, required(), class).await.err(),
            Some(NeedErr::Denied),
            "class {class}"
        );
        // Judged on the answer: looked up once, never dialled.
        let after = h.effects.snapshot();
        assert_eq!(
            (after[0], after[1]),
            (before[0] + 1, before[1]),
            "class {class}"
        );
    }
    // The operator-infrastructure class alone reaches no private answer: the operator's reach does.
    assert_eq!(
        h.open(&cx, private, required(), OPERATOR).await.err(),
        Some(NeedErr::Denied),
        "OPERATOR without the operator's reach"
    );
    h.instance(3, &[(OPEN, TLS_REQUIRED, OPERATOR, private)]);
    lift(&h, 3, &["tcp://private.example.test:443"]);
    let reaching = caller(3, 33, 0);
    let admitted = h
        .open(&reaching, private, required(), OPERATOR)
        .await
        .expect("OPERATOR under the operator's reach");
    h.needs.close(&reaching, admitted.id, false).await;
    h.needs.release(&reaching);
    // The same class for a FETCH.
    for class in [DEFAULT, PROVIDER, OPEN_WEB] {
        assert_eq!(
            h.fetch(&cx, "https://private.example.test/x", class).await,
            Err(NeedErr::Denied),
            "FETCH class {class}"
        );
    }
    assert_eq!(
        h.fetch(&cx, "https://api.example.test/x", OPEN_WEB).await,
        Ok(())
    );

    // A class above 4 reaches no lookup and no dial.
    let before = h.effects.snapshot();
    for class in 5..=15 {
        assert!(
            h.open(&cx, api, required(), class).await.is_err(),
            "class {class}"
        );
        assert!(h
            .fetch(&cx, "https://api.example.test/x", class)
            .await
            .is_err());
    }
    assert_eq!(h.effects.snapshot(), before);
    h.needs.release(&cx);
}

// C-EGRESS-OWNPORT (IF 12.1): OPEN and FETCH to the node's own listen and admin ports are DENIED in every
// class, by a literal, by a name answered after resolution and by a bound address.
#[tokio::test]
async fn the_nodes_own_ports_are_denied_for_every_class() {
    let guard = Guard::default();
    guard.publish_own(&[8443, 9443], &["10.1.2.3".parse().unwrap()]);
    let h = harness_over(guard, Io);
    let own = [
        "127.0.0.1:8443",
        "loop.example.test:9443",
        "node.example.test:8443",
        "[::1]:9443",
    ];
    let other = "loop.example.test:9444";
    let fetched: Vec<String> = own.iter().map(|d| format!("https://{d}/")).collect();
    // One CHECK row per operation and destination: instance 1 registers the operator class, instance 2
    // the loopback-allowed one; the other classes need no registration.
    for (instance, class) in [(1, OPERATOR), (2, LOOPBACK_ALLOWED)] {
        let mut declared: Vec<(u32, u32, u32, &str)> = own
            .iter()
            .chain([&other])
            .map(|dest| (OPEN, TLS_REQUIRED, class, *dest))
            .collect();
        declared.extend(
            fetched
                .iter()
                .map(|url| (FETCH, TLS_REQUIRED, class, url.as_str())),
        );
        h.instance(instance, &declared);
    }
    h.answer("loop.example.test", "127.0.0.1");
    h.answer("node.example.test", "10.1.2.3");
    let operator = caller(1, 41, 0);
    let loopback = caller(2, 42, 0);
    let who = |class| {
        if class == LOOPBACK_ALLOWED {
            &loopback
        } else {
            &operator
        }
    };

    for class in [DEFAULT, PROVIDER, OPERATOR, OPEN_WEB, LOOPBACK_ALLOWED] {
        let cx = who(class);
        for (dest, url) in own.iter().zip(&fetched) {
            assert_eq!(
                h.open(cx, dest, required(), class).await.err(),
                Some(NeedErr::Denied),
                "OPEN {dest} class {class}"
            );
            assert_eq!(
                h.fetch(cx, url, class).await,
                Err(NeedErr::Denied),
                "FETCH {url} class {class}"
            );
        }
    }
    assert_eq!(count(&h.effects.dials), 0);
    // The same loopback name on a port that is not the node's is admitted under the operator's reach alone.
    for class in [OPERATOR, LOOPBACK_ALLOWED] {
        assert_eq!(
            h.open(who(class), other, required(), class).await.err(),
            Some(NeedErr::Denied),
            "class {class} without the operator's reach"
        );
    }
    lift(&h, 1, &["tcp://loop.example.test:9444"]);
    lift(&h, 2, &["tcp://loop.example.test:9444"]);
    for class in [OPERATOR, LOOPBACK_ALLOWED] {
        let cx = who(class);
        let o = h
            .open(cx, other, required(), class)
            .await
            .expect("not the node's port");
        h.needs.close(cx, o.id, false).await;
    }
    assert_eq!(count(&h.effects.dials), 2);
    h.needs.release(&operator);
    h.needs.release(&loopback);
}

// C-NEED-DECODE, the HostNeeds half: the decoded class is the class judged, exactly. A Need never
// borrows another class's registration (no lift from DEFAULT to an operator registration: CHECK
// authority is exact), and a dial is never judged under a class it did not state.
#[tokio::test]
async fn hostneeds_judges_the_stated_class() {
    let h = harness();
    h.instance(1, &[(OPEN, TLS_REQUIRED, OPERATOR, DB)]);
    h.answer("db.internal", "10.0.0.5");
    let cx = caller(1, 51, 0);
    for class in [DEFAULT, PROVIDER, OPEN_WEB, LOOPBACK_ALLOWED] {
        let before = count(&h.effects.dials);
        assert_eq!(
            h.open(&cx, DB, required(), class).await.err(),
            Some(NeedErr::Denied),
            "class {class} is judged as stated, not as the registration's"
        );
        assert_eq!(count(&h.effects.dials), before);
    }
    // The registration alone reaches no private address: the operator's reach names it.
    assert_eq!(
        h.open(&cx, DB, required(), OPERATOR).await.err(),
        Some(NeedErr::Denied),
        "as registered, without the operator's reach"
    );
    lift(&h, 1, &[DB_REACH]);
    let o = h
        .open(&cx, DB, required(), OPERATOR)
        .await
        .expect("as registered, under the operator's reach");
    h.needs.close(&cx, o.id, true).await;
    // The registration binds its transport mode too: a mutual OPEN is another authority.
    assert_eq!(
        h.open(&cx, DB, mutual(), OPERATOR).await.err(),
        Some(NeedErr::Denied)
    );
    // An unregistered instance holds no operator reach at all.
    h.instance(2, &[]);
    assert_eq!(
        h.open(&caller(2, 52, 0), DB, required(), OPERATOR)
            .await
            .err(),
        Some(NeedErr::Denied)
    );
    h.needs.release(&cx);
}

// C-POOL-STATE (round 19): pooled-conn ids through the connector: minted per instance on every dial,
// the same id on every reuse (STARTTLS included), never repeated; a guard publication retires the
// pool, so the next OPEN dials and mints afresh.
#[tokio::test]
async fn pooled_ids_through_the_connector() {
    let guard = Guard::default();
    let h = harness_over(guard.clone(), Io);
    for instance in [1, 2] {
        h.instance(instance, &[(OPEN, TLS_REQUIRED, OPERATOR, DB)]);
    }
    // One CHECK row per operation and destination: the TLS_INBAND client is instance 3.
    h.instance(3, &[(OPEN, TLS_INBAND, OPERATOR, DB)]);
    for instance in [1, 2, 3] {
        lift(&h, instance, &[DB_REACH]);
    }
    h.answer("db.internal", "10.0.0.5");
    let cx = caller(1, 61, 0);

    let first = h.open(&cx, DB, required(), OPERATOR).await.expect("dials");
    assert_eq!(first.flags & open_flag::REUSED, 0);
    let second = h.open(&cx, DB, required(), OPERATOR).await.expect("dials");
    assert_ne!(first.pooled, second.pooled, "every dial mints");
    assert!(first.pooled != 0 && second.pooled != 0);
    h.needs.close(&cx, first.id, true).await;
    let reused = h.open(&cx, DB, required(), OPERATOR).await.expect("reused");
    assert_ne!(reused.flags & open_flag::REUSED, 0);
    assert_eq!(
        reused.pooled, first.pooled,
        "a reuse answers the conn's own id"
    );
    h.needs.close(&cx, reused.id, true).await;
    h.needs.close(&cx, second.id, false).await;

    // Another instance mints its own ids.
    let other = h
        .open(&caller(2, 62, 0), DB, required(), OPERATOR)
        .await
        .expect("instance 2");
    assert_eq!(other.pooled, 1);
    h.needs.release(&caller(2, 62, 0));

    // TLS_INBAND keeps its id through STARTTLS, and a reuse answers it, already upgraded.
    let inb = caller(3, 63, 0);
    let plain = h
        .open(&inb, DB, inband(), OPERATOR)
        .await
        .expect("TLS_INBAND dials");
    assert_eq!(plain.flags & open_flag::REUSED, 0);
    h.needs
        .starttls_conn(&inb, plain.id, required())
        .await
        .map(drop)
        .expect("upgrades");
    h.needs.close(&inb, plain.id, true).await;
    let upgraded = h.open(&inb, DB, inband(), OPERATOR).await.expect("reused");
    assert_eq!(
        upgraded.flags & (open_flag::REUSED | open_flag::TLS_DONE),
        open_flag::REUSED | open_flag::TLS_DONE
    );
    assert_eq!(upgraded.pooled, plain.pooled);
    h.needs.close(&inb, upgraded.id, true).await;
    assert_eq!(count(&h.effects.upgrades), 1);
    h.needs.release(&inb);

    // A guard publication: the pooled conns judged before it are never lent again.
    publish(&guard);
    let after = h
        .open(&cx, DB, required(), OPERATOR)
        .await
        .expect("dials again");
    assert_eq!(
        after.flags & open_flag::REUSED,
        0,
        "a published guard flushes the reuse set"
    );
    let seen = [first.pooled, second.pooled];
    assert!(!seen.contains(&after.pooled), "an id is never repeated");
    h.needs.release(&cx);
}

// C-POOL-WARM: 1,000 sequential OPEN -> CLOSE(REUSABLE) on one dest: one lookup, one judged dial, one
// certificate resolve. A certificate rotation and a guard publication each cost exactly one fresh dial.
#[tokio::test]
async fn reusable_opens_resolve_and_judge_once() {
    let guard = Guard::default();
    let h = harness_over(guard.clone(), Io);
    h.instance(1, &[(OPEN, TLS_MUTUAL, OPERATOR, DB)]);
    lift(&h, 1, &[DB_REACH]);
    h.answer("db.internal", "10.0.0.5");
    let cx = caller(1, 71, 0);
    for i in 0..1_000 {
        let o = h.open(&cx, DB, mutual(), OPERATOR).await.expect("opens");
        assert_eq!(o.flags & open_flag::REUSED != 0, i > 0, "open {i}");
        h.needs.close(&cx, o.id, true).await;
    }
    assert_eq!(
        h.effects.snapshot(),
        [1, 1, 1],
        "one lookup, one dial, one certificate resolve"
    );

    // The certificate rotates: a new custody generation and value, so a new key and one dial.
    *h.effects.cert.lock().unwrap() = b"rotated certificate chain and key".to_vec();
    h.effects.cert_generation.store(2, Ordering::SeqCst);
    for _ in 0..10 {
        let o = h.open(&cx, DB, mutual(), OPERATOR).await.expect("opens");
        h.needs.close(&cx, o.id, true).await;
    }
    assert_eq!(h.effects.snapshot(), [2, 2, 2], "a rotation re-dials once");

    // The guard publishes new lists: the warm conn is not lent; one dial, then warm again.
    publish(&guard);
    for _ in 0..10 {
        let o = h.open(&cx, DB, mutual(), OPERATOR).await.expect("opens");
        h.needs.close(&cx, o.id, true).await;
    }
    assert_eq!(
        &h.effects.snapshot()[..2],
        &[3, 3],
        "a publication re-dials once"
    );
    h.needs.release(&cx);
}

// C-SCHEME: a plaintext `http://` FETCH is refused in the open-web class even where the instance accepts
// plaintext (TRANSPORT-SECURITY-POLICY §1: the class's scheme rule and the acceptance must both
// admit), and admitted in the other classes under the acceptance.
#[tokio::test]
async fn plaintext_fetch_by_class() {
    let h = harness();
    let url = "http://api.example.test/x";
    h.instance(
        1,
        &[
            (FETCH, TLS_NONE, OPERATOR, url),
            (
                FETCH,
                TLS_NONE,
                LOOPBACK_ALLOWED,
                "http://localhost:4318/v1",
            ),
        ],
    );
    h.instance(2, &[]);
    h.answer("localhost", "127.0.0.1");
    let plaintext = caller(1, 81, Accept::PLAINTEXT);

    let before = h.effects.snapshot();
    assert_eq!(
        h.fetch(&plaintext, url, OPEN_WEB).await,
        Err(NeedErr::Denied)
    );
    assert_eq!(h.effects.snapshot(), before, "refused before any lookup");
    for class in [DEFAULT, PROVIDER, OPERATOR] {
        assert_eq!(
            h.fetch(&plaintext, url, class).await,
            Ok(()),
            "class {class}"
        );
    }
    // The loopback collector is the operator's to reach: refused until its origin is named.
    assert_eq!(
        h.fetch(&plaintext, "http://localhost:4318/v1", LOOPBACK_ALLOWED)
            .await,
        Err(NeedErr::Denied),
        "loopback without the operator's reach"
    );
    lift(&h, 1, &["http://localhost:4318"]);
    assert_eq!(
        h.fetch(&plaintext, "http://localhost:4318/v1", LOOPBACK_ALLOWED)
            .await,
        Ok(())
    );
    // Without the acceptance, plaintext is refused in every class; https is the open web's.
    let strict = caller(2, 82, 0);
    for class in [DEFAULT, PROVIDER, OPEN_WEB] {
        assert_eq!(h.fetch(&strict, url, class).await, Err(NeedErr::Denied));
    }
    assert_eq!(
        h.fetch(&strict, "https://api.example.test/x", OPEN_WEB)
            .await,
        Ok(())
    );
    // The same rule for an OPEN: TLS_NONE in the open-web class is refused under the acceptance.
    assert_eq!(
        h.open(&plaintext, "api.example.test:80", TlsMode::None, OPEN_WEB)
            .await
            .err(),
        Some(NeedErr::Denied)
    );
}

// C-UNIX-DEST (IF 12.1, round 24): rules (1) and (2) are INVALID, rule (3) DENIED, (5) a path the instance
// did not declare DENIED; `accept: plaintext` admits it at all; no lookup ever; the dial names the path.
#[tokio::test]
async fn unix_destinations() {
    let h = harness();
    let sock = "unix:/run/busbar/db.sock";
    h.instance(1, &[(OPEN, TLS_NONE, OPERATOR, sock)]);
    let cx = caller(1, 91, Accept::PLAINTEXT);
    let long = format!("unix:/{}", "a".repeat(107));
    for dest in [
        "unix:relative.sock",
        "unix:",
        long.as_str(),
        "unix:/run/a\0b",
    ] {
        assert_eq!(
            h.open(&cx, dest, TlsMode::None, OPERATOR).await.err(),
            Some(NeedErr::Invalid),
            "rule (1): {dest:?}"
        );
    }
    for tls in [required(), mutual(), inband()] {
        assert_eq!(
            h.open(&cx, sock, tls, OPERATOR).await.err(),
            Some(NeedErr::Invalid),
            "rule (2)"
        );
    }
    for class in [DEFAULT, PROVIDER, OPEN_WEB, LOOPBACK_ALLOWED] {
        assert_eq!(
            h.open(&cx, sock, TlsMode::None, class).await.err(),
            Some(NeedErr::Denied),
            "rule (3): class {class}"
        );
    }
    assert_eq!(
        h.open(&cx, "unix:/var/run/docker.sock", TlsMode::None, OPERATOR)
            .await
            .err(),
        Some(NeedErr::Denied),
        "rule (5): an undeclared path"
    );
    assert_eq!(
        h.open(&caller(1, 92, 0), sock, TlsMode::None, OPERATOR)
            .await
            .err(),
        Some(NeedErr::Denied),
        "a unix dest needs accept: plaintext"
    );
    assert_eq!(h.effects.snapshot(), [0, 0, 0]);

    let o = h
        .open(&cx, sock, TlsMode::None, OPERATOR)
        .await
        .expect("admitted");
    assert_eq!(count(&h.effects.dns), 0, "a unix dest is never looked up");
    let routes = h.effects.routes.lock().unwrap().clone();
    assert_eq!(
        routes,
        vec![(Some("/run/busbar/db.sock".to_owned()), Vec::new())]
    );
    h.needs.close(&cx, o.id, true).await;
    let again = h
        .open(&cx, sock, TlsMode::None, OPERATOR)
        .await
        .expect("pooled");
    assert_ne!(again.flags & open_flag::REUSED, 0);
    h.needs.release(&cx);
}

// C-LIMITS (§12.22): `connect_timeout_ms` caps the dial: the dial's budget is the least of the class
// default, the instance's cap and the chain's deadline, and a black-holed dial ends TIMEOUT at the cap.
#[tokio::test]
async fn connect_timeout_ms_at_the_dial() {
    let h = harness();
    h.instance(1, &[(OPEN, TLS_REQUIRED, OPERATOR, DB)]);
    lift(&h, 1, &[DB_REACH]);
    h.answer("db.internal", "10.0.0.5");
    let mut capped = caller(1, 101, 0);
    capped.limits.connect_timeout_ms = 150;
    h.effects.blackhole.store(true, Ordering::SeqCst);
    let started = Instant::now();
    assert_eq!(
        h.open(&capped, DB, required(), OPERATOR).await.err(),
        Some(NeedErr::Timeout)
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(140) && took < Duration::from_secs(5),
        "{took:?}"
    );
    h.effects.blackhole.store(false, Ordering::SeqCst);

    let uncapped = caller(1, 102, 0);
    let o = h
        .open(&uncapped, DB, required(), OPERATOR)
        .await
        .expect("dials");
    h.needs.close(&uncapped, o.id, false).await;
    let mut short = caller(1, 103, 0);
    short.limits.connect_timeout_ms = 5_000;
    short.deadline = Instant::now() + Duration::from_secs(1);
    let o = h
        .open(&short, DB, required(), OPERATOR)
        .await
        .expect("dials");
    h.needs.close(&short, o.id, false).await;
    let budgets = h.effects.budgets.lock().unwrap().clone();
    assert_eq!(budgets.len(), 3);
    assert!(budgets[0] <= Duration::from_millis(150), "{budgets:?}");
    assert!(
        budgets[1] <= Duration::from_secs(10) && budgets[1] > Duration::from_secs(9),
        "the class default: {budgets:?}"
    );
    assert!(
        budgets[2] <= Duration::from_secs(1),
        "the deadline: {budgets:?}"
    );
}

// C-TRANSPORT §8 test 4, the Need half: an instance that accepted nothing is refused a TLS_NONE OPEN and
// an `http://` FETCH at the Need, before the pool and any lookup, and the refusal is audited (the
// once-per-endpoint memory holds it).
#[tokio::test]
async fn transport_in_process_needs_nothing() {
    let h = harness();
    h.instance(
        1,
        &[
            (OPEN, TLS_NONE, OPERATOR, DB),
            (FETCH, TLS_NONE, OPERATOR, "http://db.internal:8080/"),
        ],
    );
    let cx = caller(1, 111, 0);
    assert_eq!(
        h.open(&cx, DB, TlsMode::None, OPERATOR).await.err(),
        Some(NeedErr::Denied)
    );
    assert_eq!(
        h.fetch(&cx, "http://db.internal:8080/x", OPERATOR).await,
        Err(NeedErr::Denied)
    );
    assert_eq!(h.effects.snapshot(), [0, 0, 0]);
    assert!(
        !h.needs.reported.first(1, DB),
        "the OPEN refusal was audited and logged"
    );
    assert!(
        !h.needs.reported.first(1, "http://db.internal:8080/x"),
        "the FETCH refusal was audited and logged"
    );
}

// C-TRANSPORT §8 test 8 (a), the Need half: the transport mode a Need states is authoritative at Need time.
// An instance that declared TLS_INBAND and accepts nothing asks for TLS_NONE: DENIED before the pool, any
// lookup or connect, and audited as the insecure-transport refusal it is (the gate answers before the
// CHECK authority, so the attempt is never a silent mismatch).
#[tokio::test]
async fn transport_need_time_refusal_is_the_gates() {
    let h = harness();
    h.instance(1, &[(OPEN, TLS_INBAND, OPERATOR, DB)]);
    lift(&h, 1, &[DB_REACH]);
    h.answer("db.internal", "10.0.0.5");
    let cx = caller(1, 141, 0);
    assert_eq!(
        h.open(&cx, DB, TlsMode::None, OPERATOR).await.err(),
        Some(NeedErr::Denied)
    );
    assert_eq!(h.effects.snapshot(), [0, 0, 0]);
    assert!(
        !h.needs.reported.first(1, DB),
        "the TLS_NONE OPEN was refused by the transport gate, audited and logged"
    );
    // The declared mode itself is admitted and dials.
    let o = h
        .open(&cx, DB, inband(), OPERATOR)
        .await
        .expect("TLS_INBAND");
    h.needs.close(&cx, o.id, false).await;
    assert_eq!(count(&h.effects.dials), 1);
}

/// A self-signed TLS endpoint on loopback for `localhost`: it answers each accepted conn's handshake (at
/// once, or after the client's plaintext phase: a STARTTLS client sends its ClientHello next).
async fn self_signed() -> u16 {
    use busbar_contract::crypto::testing::rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let key = PrivateKeyDer::from_pem_slice(signing_key.serialize_pem().as_bytes()).unwrap();
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert.der().to_vec())], key)
    })
    .unwrap();
    // No session tickets: the client never reads, so a ticket would sit unread and mark a pooled conn unhealthy.
    let mut config = Arc::unwrap_or_clone(config);
    config.send_tls13_tickets = 0;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = acceptor.accept(s).await {
                    let mut b = [0u8; 1];
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut b).await;
                }
            });
        }
    });
    port
}

/// The harness over the connector's own sockets and TLS (public roots only).
fn connector_harness() -> Harness<ConnectorIo> {
    harness_over(Guard::default(), |_| {
        let trust = Arc::new(
            crate::tls::store::TrustStore::build(
                &Default::default(),
                std::time::SystemTime::now(),
                &|_| None,
            )
            .expect("public roots"),
        );
        network::BootstrapConnector::new(network::NetworkInputs {
            runtime: tokio::runtime::Handle::current(),
            guard: Guard::default().freeze(),
            resolver: Arc::new(crate::guard::SystemResolver),
            trust,
            proxy: None,
            resolution: busbar_kernel::config::tls::ProxyResolution::Local,
            observations: Arc::default(),
        })
        .io()
    })
}

// C-TRANSPORT §8 test 5, the connector half: `accept: unverified_tls` admits the self-signed far end with
// verification waived; the same OPEN from an instance without it is a TLS failure (the waived conn,
// keyed by its `verify` bit and instance, is never lent to it); unverified_tls never admits TLS_NONE.
#[tokio::test]
async fn transport_accept_unverified_tls() {
    let port = self_signed().await;
    let dest = format!("localhost:{port}");
    let h = connector_harness();
    h.answer("localhost", "127.0.0.1");
    for instance in [1, 2] {
        h.instance(instance, &[(OPEN, TLS_REQUIRED, OPERATOR, dest.as_str())]);
        lift(&h, instance, &[format!("tcp://{dest}").as_str()]);
    }
    // One CHECK row per operation and destination: the plaintext declaration is instance 3's.
    h.instance(3, &[(OPEN, TLS_NONE, OPERATOR, dest.as_str())]);
    let waived = caller(1, 121, Accept::UNVERIFIED_TLS);
    let o = h
        .open(&waived, &dest, required(), OPERATOR)
        .await
        .expect("the waiver admits the self-signed end");
    h.needs.close(&waived, o.id, true).await;
    assert_eq!(
        h.open(
            &caller(3, 123, Accept::UNVERIFIED_TLS),
            &dest,
            TlsMode::None,
            OPERATOR
        )
        .await
        .err(),
        Some(NeedErr::Denied),
        "unverified_tls does not admit TLS_NONE"
    );
    let verified = caller(2, 122, 0);
    assert_eq!(
        h.open(&verified, &dest, required(), OPERATOR).await.err(),
        Some(NeedErr::Tls),
        "verified TLS refuses the self-signed end"
    );
    let reused = h
        .open(&waived, &dest, required(), OPERATOR)
        .await
        .expect("its own waived conn");
    assert_ne!(reused.flags & open_flag::REUSED, 0);
    h.needs.release(&waived);
    h.needs.release(&verified);
}

// C-TRANSPORT §8 test 13, the connector half: an acceptance the instance holds but did not declare an
// ENDPOINT for is kept and applied at the Need: a TLS_NONE OPEN under `accept: plaintext`, and a TLS_INBAND
// upgrade to the self-signed end under `accept: unverified_tls` (verified, the same upgrade fails).
#[tokio::test]
async fn transport_undeclared_acceptance_kept() {
    let h = harness();
    h.instance(1, &[(OPEN, TLS_NONE, OPERATOR, DB)]);
    lift(&h, 1, &[DB_REACH]);
    h.answer("db.internal", "10.0.0.5");
    let plaintext = caller(1, 131, Accept::PLAINTEXT);
    let _admitted = h
        .open(&plaintext, DB, TlsMode::None, OPERATOR)
        .await
        .expect("the acceptance admits TLS_NONE");
    h.needs.release(&plaintext);

    let port = self_signed().await;
    let dest = format!("localhost:{port}");
    let h = connector_harness();
    h.answer("localhost", "127.0.0.1");
    for instance in [1, 2] {
        h.instance(instance, &[(OPEN, TLS_INBAND, OPERATOR, dest.as_str())]);
        lift(&h, instance, &[format!("tcp://{dest}").as_str()]);
    }
    let waived = caller(1, 132, Accept::UNVERIFIED_TLS);
    let plain = h
        .open(&waived, &dest, inband(), OPERATOR)
        .await
        .expect("plaintext phase");
    h.needs
        .starttls_conn(&waived, plain.id, required())
        .await
        .map(drop)
        .expect("the waiver admits the self-signed upgrade");
    let verified = caller(2, 133, 0);
    let plain = h
        .open(&verified, &dest, inband(), OPERATOR)
        .await
        .expect("plaintext phase");
    assert_eq!(
        h.needs
            .starttls_conn(&verified, plain.id, required())
            .await
            .err(),
        Some(NeedErr::Tls)
    );
    h.needs.release(&waived);
    h.needs.release(&verified);
}

// PLUGIN-URL-CREDENTIAL (core side): a FETCH whose URL holds userinfo, or an '@' after its authority would end,
// is refused before any lookup or dial, even when its authority is one the instance declared; the same URL
// without it, or with a percent-encoded `%40` in its path, is admitted.
#[tokio::test]
async fn a_fetch_url_with_userinfo_or_a_later_at_is_refused_before_any_lookup() {
    let h = harness();
    h.instance(
        1,
        &[(FETCH, TLS_REQUIRED, OPERATOR, "https://tok.internal/")],
    );
    let cx = caller(1, 91, 0);
    for url in [
        "https://tok.internal/en@vault.example/v1/",
        "https://tok.internal?x@vault.example",
        "https://tok.internal#a@vault.example",
        "https://u:p@tok.internal/",
    ] {
        let before = h.effects.snapshot();
        assert!(h.fetch(&cx, url, OPERATOR).await.is_err(), "{url}");
        assert_eq!(
            h.effects.snapshot(),
            before,
            "{url}: refused before any lookup or dial"
        );
    }
    for url in [
        "https://tok.internal/v1/",
        "https://tok.internal/en%40vault.example/v1/",
    ] {
        assert_eq!(h.fetch(&cx, url, OPERATOR).await, Ok(()), "{url}");
    }
}

/// H-MCP-AUTHZ N1 (no store vs an outage): a records owner's permanent refusal (`RecordsDenied::Refused`: the
/// deployment names no `store:`, or has no at-rest key, for a REC_SEALED Need) answers the plugin DENIED, and
/// nothing an outage or a bound produces ever answers DENIED, so a plugin can tell "never here" from "not now".
#[test]
fn a_records_refusal_answers_denied_and_no_outage_does() {
    assert_eq!(record_err(RecordsDenied::Refused), NeedErr::Denied);
    for other in [
        RecordsDenied::Unavailable,
        RecordsDenied::Quota,
        RecordsDenied::TooLarge,
        RecordsDenied::Invalid,
    ] {
        assert_ne!(record_err(other.clone()), NeedErr::Denied, "{other:?}");
    }
    assert_eq!(record_err(RecordsDenied::Unavailable), NeedErr::Unavailable);
}

// H-MCP-AUTHZ §3.10 `private_reach`: the lift as a chain's Needs reach it, over the real binder.

/// The instance's `private_reach`, set as the loader sets it after the check is frozen.
fn lift<I: NeedIo>(h: &Harness<I>, instance: u64, entries: &[&str]) {
    let reach: Vec<busbar_ports::binder::ReachOrigin> = entries
        .iter()
        .map(|entry| busbar_ports::binder::ReachOrigin::parse(entry).expect("an origin"))
        .collect();
    h.binder
        .lift_network(instance, &reach)
        .expect("declared origins lift");
}

/// A caller of `instance` configured as `name` (the counter's label).
fn named(instance: u64, chain: u64, accept: u8, name: &'static str) -> Caller<'static> {
    Caller {
        name,
        ..caller(instance, chain, accept)
    }
}

/// `busbar_egress_private_reach_total{instance}` as the recorder renders it now.
fn reach_count(instance: &str) -> f64 {
    busbar_kernel::snapshot::snapshot()
        .expect("the recorder is installed")
        .iter()
        .flat_map(|family| family.samples.iter())
        .filter(|sample| {
            sample.name == busbar_kernel::snapshot::EGRESS_PRIVATE_REACH_TOTAL
                && sample
                    .labels
                    .iter()
                    .any(|(key, value)| key == "instance" && value == instance)
        })
        .map(|sample| sample.value.parse::<f64>().expect("a number"))
        .sum()
}

const AS_URL: &str = "https://as.internal.test";
const MEMBER_URL: &str = "https://member.internal.test:8443";

/// Instance `id` declaring the authorization server (PROVIDER, the token POST) and the member (OPEN_WEB,
/// the discovery GETs), as an auth instance does at check.
fn auth_instance<I: NeedIo>(h: &Harness<I>, id: u64) {
    h.instance(
        id,
        &[
            (FETCH, TLS_REQUIRED, PROVIDER, AS_URL),
            (FETCH, TLS_REQUIRED, OPEN_WEB, MEMBER_URL),
        ],
    );
}

/// RED (declared authority resolving to the metadata address refused): a lifted origin reaches a private
/// address, in both auth classes, and is still refused the moment its name answers a cloud-metadata or
/// link-local address (DNS rebinding is judged at the next dial).
#[tokio::test]
async fn a_lifted_origin_reaches_private_addresses_but_never_metadata() {
    let h = harness();
    auth_instance(&h, 41);
    lift(&h, 41, &[AS_URL, MEMBER_URL]);
    let cx = caller(41, 141, 0);
    h.answer("as.internal.test", "10.0.0.7");
    h.answer("member.internal.test", "10.0.0.8");
    assert_eq!(
        h.fetch(&cx, "https://as.internal.test/token", PROVIDER)
            .await,
        Ok(())
    );
    assert_eq!(
        h.fetch(
            &cx,
            "https://member.internal.test:8443/.well-known/oauth-protected-resource",
            OPEN_WEB
        )
        .await,
        Ok(())
    );
    for rebound in ["169.254.169.254", "fd00:ec2::254", "fe80::1", "0.0.0.0"] {
        h.answer("as.internal.test", rebound);
        assert_eq!(
            h.fetch(&cx, "https://as.internal.test/token", PROVIDER)
                .await,
            Err(NeedErr::Denied),
            "{rebound}"
        );
    }
    h.needs.release(&cx);
}

/// RED (undeclared authority not lifted): another port, another host, the plaintext scheme of the same
/// host and the same origin on an instance without the key keep the public-only rule.
#[tokio::test]
async fn an_undeclared_or_unlifted_authority_keeps_the_public_only_rule() {
    let h = harness();
    auth_instance(&h, 42);
    lift(&h, 42, &[AS_URL]);
    auth_instance(&h, 43);
    let cx = caller(42, 142, Accept::PLAINTEXT);
    let unlifted = caller(43, 143, 0);
    for host in [
        "as.internal.test",
        "other.internal.test",
        "member.internal.test",
    ] {
        h.answer(host, "10.0.0.7");
    }
    assert_eq!(
        h.fetch(&cx, "https://as.internal.test/token", PROVIDER)
            .await,
        Ok(())
    );
    for url in [
        "https://as.internal.test:444/token",
        "https://other.internal.test/token",
        "http://as.internal.test/token",
        "https://member.internal.test:8443/x",
    ] {
        assert_eq!(
            h.fetch(&cx, url, PROVIDER).await,
            Err(NeedErr::Denied),
            "{url}"
        );
    }
    assert_eq!(
        h.fetch(&unlifted, "https://as.internal.test/token", PROVIDER)
            .await,
        Err(NeedErr::Denied),
        "no key, no lift"
    );
    h.needs.release(&cx);
    h.needs.release(&unlifted);
}

/// RED (a lifted dial increments the counter): each dial admitted under the lift is counted, a refused one
/// is not, and an unlifted dial never is.
#[tokio::test]
async fn a_lifted_dial_is_counted() {
    busbar_kernel::snapshot::init_with(Duration::from_secs(3600));
    let h = harness();
    auth_instance(&h, 44);
    lift(&h, 44, &[AS_URL]);
    let name = "privreach-counted";
    let cx = named(44, 144, 0, name);
    let before = reach_count(name);
    h.answer("as.internal.test", "10.0.0.7");
    for _ in 0..2 {
        assert_eq!(
            h.fetch(&cx, "https://as.internal.test/token", PROVIDER)
                .await,
            Ok(())
        );
    }
    h.answer("as.internal.test", "169.254.169.254");
    assert_eq!(
        h.fetch(&cx, "https://as.internal.test/token", PROVIDER)
            .await,
        Err(NeedErr::Denied)
    );
    assert_eq!(reach_count(name) - before, 2.0);
    h.needs.release(&cx);
}

/// RED (plaintext only to loopback): an `http` lift, and the loopback any-port form, are judged
/// loopback-allowed: the loopback answer is reached, a private one is refused.
#[tokio::test]
async fn a_plaintext_lift_reaches_loopback_only() {
    let h = harness();
    h.instance(45, &[(FETCH, TLS_NONE, PROVIDER, "http://localhost:8080")]);
    lift(&h, 45, &["http://localhost:8080"]);
    h.instance(46, &[(FETCH, TLS_NONE, PROVIDER, "http://localhost:5555")]);
    lift(&h, 46, &["http://localhost:*"]);
    h.instance(47, &[(FETCH, TLS_NONE, PROVIDER, "http://localhost:8080")]);
    let exact = caller(45, 145, Accept::PLAINTEXT);
    let any = caller(46, 146, Accept::PLAINTEXT);
    let unlifted = caller(47, 147, Accept::PLAINTEXT);
    h.answer("localhost", "127.0.0.1");
    assert_eq!(
        h.fetch(&exact, "http://localhost:8080/cb", PROVIDER).await,
        Ok(())
    );
    assert_eq!(
        h.fetch(&any, "http://localhost:6001/cb", PROVIDER).await,
        Ok(())
    );
    assert_eq!(
        h.fetch(&unlifted, "http://localhost:8080/cb", PROVIDER)
            .await,
        Err(NeedErr::Denied),
        "no key, no loopback"
    );
    h.answer("localhost", "10.0.0.5");
    assert_eq!(
        h.fetch(&exact, "http://localhost:8080/cb", PROVIDER).await,
        Err(NeedErr::Denied)
    );
    assert_eq!(
        h.fetch(&any, "http://localhost:6001/cb", PROVIDER).await,
        Err(NeedErr::Denied)
    );
    for cx in [&exact, &any, &unlifted] {
        h.needs.release(cx);
    }
}

/// The published commit bound is 64 operations: a COMMIT of exactly 64 deletes decodes whole into the
/// 64 stack slots; one of 65 is refused `Invalid`.
#[test]
fn max_ops_admits_64_and_refuses_65() {
    use busbar_plugin_sdk::records::{tag, RecDelRec, Reply, Writer as _};
    assert_eq!(commit::MAX_OPS, 64);
    let commit_of = |n: usize| {
        let mut recs = Reply::new();
        for _ in 0..n {
            recs.put_pod_tail(tag::REC_DEL, &RecDelRec { flags: 0, _r: 0 }, b"k")
                .expect("the op");
        }
        recs.as_bytes().to_vec()
    };
    let at_bound = commit_of(64);
    let mut ops = [commit::EMPTY; commit::MAX_OPS];
    assert_eq!(commit::decode(Records::new(&at_bound), &mut ops), Ok(64));
    assert!(ops.iter().all(|op| matches!(op, busbar_kernel::plugin_records::CommitOp::Del { key, .. } if *key == b"k".as_slice())));
    let past = commit_of(65);
    let mut ops = [commit::EMPTY; commit::MAX_OPS];
    assert_eq!(
        commit::decode(Records::new(&past), &mut ops),
        Err(NeedErr::Invalid)
    );
}
