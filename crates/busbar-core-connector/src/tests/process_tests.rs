// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE DIAL JUDGE: the deployment's one guard behind `DialJudge` and the kernel's `DestJudge`,

use std::time::Duration;

use super::*;

use busbar_contract::conn::codes::{
    EGRESS_DEFAULT, EGRESS_OPERATOR_INFRASTRUCTURE, EGRESS_PROVIDER,
};
use busbar_contract::services::codes::DEST_METADATA;

use crate::guard::Resolved;

/// The node's own data port, as `own_ports` would read it off `listen`.
const OWN: u16 = 18_080;

const CLASSES: [u32; 5] = [
    EGRESS_DEFAULT,
    EGRESS_PROVIDER,
    EGRESS_OPERATOR_INFRASTRUCTURE,
    EGRESS_OPEN_WEB,
    EGRESS_LOOPBACK_ALLOWED,
];

/// A resolver answering from a fixed table, off the caller's thread.
struct Table(Vec<(&'static str, IpAddr)>);

impl Resolve for Table {
    fn resolve(&self, host: &str, done: Resolved) {
        let answer: Vec<IpAddr> = self
            .0
            .iter()
            .filter(|(n, _)| *n == host)
            .map(|(_, a)| *a)
            .collect();
        std::thread::spawn(move || {
            done(if answer.is_empty() {
                Err("NXDOMAIN".into())
            } else {
                Ok(answer)
            });
        });
    }
}

/// The deployment's default private-address policy, resolving `names`.
fn guard_judge(names: Vec<(&'static str, IpAddr)>) -> Arc<GuardJudge> {
    let d = Destinations {
        block_private_addresses: true,
        ..Destinations::default()
    };
    Arc::new(GuardJudge::new(
        Guard::from_config(&d).expect("valid"),
        Arc::new(Table(names)),
    ))
}

fn process_judge(names: Vec<(&'static str, IpAddr)>) -> Arc<dyn DialJudge> {
    judge(guard_judge(names), &[OWN])
}

/// Judge `dest` under `class`, answering at once (a literal, or a refusal the name decides).
fn now(j: &Arc<dyn DialJudge>, dest: &str, class: u32) -> Result<SocketAddr, Verdict> {
    now_with(j, dest, class, false)
}

/// [`now`] for a dial carrying the operator's private reach (`allow_private`, `private_reach`).
fn reaching(j: &Arc<dyn DialJudge>, dest: &str, class: u32) -> Result<SocketAddr, Verdict> {
    now_with(j, dest, class, true)
}

fn now_with(
    j: &Arc<dyn DialJudge>,
    dest: &str,
    class: u32,
    reach: bool,
) -> Result<SocketAddr, Verdict> {
    j.judge_target_all(
        Destination {
            authority: dest,
            secure: true,
            egress_class: class,
        },
        reach,
        Box::new(|_, _| panic!("a literal never pends")),
    )
    .expect("answered at once")
}

/// Judge a name that must resolve: `None` at once, the pin or the refusal later.
fn pended(j: &Arc<dyn DialJudge>, dest: &str, class: u32) -> Result<SocketAddr, Verdict> {
    pended_with(j, dest, class, false)
}

/// [`pended`] for a dial carrying the operator's private reach.
fn pended_with(
    j: &Arc<dyn DialJudge>,
    dest: &str,
    class: u32,
    reach: bool,
) -> Result<SocketAddr, Verdict> {
    let (tx, rx) = std::sync::mpsc::channel();
    let at_once = if dest.contains("://") {
        let done: Judged = Box::new(move |v| {
            let _ = tx.send(v);
        });
        if reach {
            j.judge_dial_reaching(dest, class, done)
        } else {
            j.judge_dial(dest, class, done)
        }
    } else {
        j.judge_target_all(
            Destination {
                authority: dest,
                secure: true,
                egress_class: class,
            },
            reach,
            Box::new(move |v, _| {
                let _ = tx.send(v);
            }),
        )
    };
    assert_eq!(at_once, None, "a name resolves off the caller's thread");
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the judgement answered")
}

/// Every egress class a need may declare is judged by the one guard: a public address is judged
#[test]
fn every_egress_class_is_judged_by_the_one_guard() {
    let j = process_judge(vec![]);
    for class in CLASSES {
        assert_eq!(
            now(&j, "93.184.216.34:443", class),
            Ok("93.184.216.34:443".parse().unwrap()),
            "class {class} judges a public address"
        );
    }
}

/// RED: under the default, the provider class and a request-data class (the default class,
#[test]
fn a_private_address_is_refused_for_providers_and_request_data_without_route_authority() {
    let strict = process_judge(vec![]);
    for class in crate::guard::PRIVATE_REFUSED_IN.iter().copied() {
        assert_eq!(
            now(&strict, "\x310.0.0.5:5432", class),
            Err(DEST_INTERNAL),
            "{class}"
        );
        assert_eq!(
            now(&strict, "127.0.0.1:6379", class),
            Err(DEST_INTERNAL),
            "{class}"
        );
        assert_eq!(
            now(&strict, "localhost:443", class),
            Err(DEST_INTERNAL),
            "{class}"
        );
    }
    let class = EGRESS_OPERATOR_INFRASTRUCTURE;
    assert_eq!(
        now(&strict, "\x310.0.0.5:5432", class),
        Err(DEST_INTERNAL),
        "{class}: without the operator's reach"
    );
    assert_eq!(
        now(&strict, "127.0.0.1:6379", class),
        Err(DEST_INTERNAL),
        "{class}: without the operator's reach"
    );
    assert!(
        reaching(&strict, "\x310.0.0.5:5432", class).is_ok(),
        "{class}"
    );
    assert!(
        reaching(&strict, "127.0.0.1:6379", class).is_ok(),
        "{class}"
    );
    for class in CLASSES {
        assert_eq!(
            now(&strict, "169.254.169.254:80", class),
            Err(DEST_METADATA),
            "{class}"
        );
    }
}

/// RED: a name resolving to loopback is refused after its one resolution, before any socket; the
#[test]
fn a_name_resolving_to_loopback_is_refused_without_route_authority() {
    let names = || vec![("db.internal", IpAddr::from([127, 0, 0, 1]))];
    let strict = process_judge(names());
    assert_eq!(
        pended(&strict, "db.internal:5432", EGRESS_DEFAULT),
        Err(DEST_INTERNAL)
    );
    assert_eq!(
        pended(&strict, "nowhere.test:1", EGRESS_PROVIDER),
        Err(DEST_UNRESOLVABLE)
    );
}

/// Loopback-allowed dials loopback, but never the node's own ports,
#[test]
fn loopback_allowed_refuses_the_nodes_own_ports() {
    let names = vec![("localhost", IpAddr::from([127, 0, 0, 1]))];
    let j = process_judge(names);
    let c = EGRESS_LOOPBACK_ALLOWED;
    assert_eq!(
        now(&j, "127.0.0.1:4318", c),
        Err(DEST_INTERNAL),
        "loopback needs the operator's reach"
    );
    assert!(reaching(&j, "127.0.0.1:4318", c).is_ok());
    assert_eq!(
        reaching(&j, &format!("127.0.0.1:{OWN}"), c),
        Err(DEST_INTERNAL)
    );
    assert_eq!(reaching(&j, &format!("[::1]:{OWN}"), c), Err(DEST_INTERNAL));

    assert!(reaching(
        &j,
        &format!("127.0.0.1:{OWN}"),
        EGRESS_OPERATOR_INFRASTRUCTURE
    )
    .is_ok());
    assert_eq!(
        pended_with(&j, &format!("localhost:{OWN}"), c, true),
        Err(DEST_INTERNAL)
    );
}

/// `dest.judge`'s arms through the same judge: a URL's scheme by class (open-web secure only,
#[test]
fn the_kernel_asks_the_same_judge() {
    let j = guard_judge(vec![]);
    assert_eq!(
        j.judge_name("http://93.184.216.34/x", EGRESS_OPEN_WEB, false),
        Err(DEST_PLAINTEXT)
    );
    assert_eq!(
        j.judge_name("http://93.184.216.34/x", EGRESS_DEFAULT, false),
        Ok(())
    );
    // Plaintext in the loopback class reaches loopback only. The address is public: no global
    // allowlist admits a private one any more (UPSTREAMS-DECLARED r3 §2.4), and a private
    // address is refused before its scheme is read (asserted below as DEST_INTERNAL).
    assert_eq!(
        j.judge_name("http://93.184.216.34/x", EGRESS_LOOPBACK_ALLOWED, false),
        Err(DEST_PLAINTEXT)
    );
    assert_eq!(
        j.judge_name("http://\x310.1.2.3/x", EGRESS_LOOPBACK_ALLOWED, false),
        Err(DEST_INTERNAL)
    );
    assert_eq!(
        j.judge_name("http://127.0.0.1:9/x", EGRESS_LOOPBACK_ALLOWED, false),
        Err(DEST_INTERNAL),
        "loopback without the operator's reach"
    );
    assert_eq!(
        j.named("http://127.0.0.1:9/x", EGRESS_LOOPBACK_ALLOWED, false, true)
            .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        j.judge_name("ftp://93.184.216.34/", 0, false),
        Err(DEST_SCHEME)
    );
    assert_eq!(
        j.judge_name("https://u:p@93.184.216.34/", 0, false),
        Err(DEST_NO_HOST)
    );
    assert_eq!(
        j.judge_name("https://\x310.0.0.5/", 0, false),
        Err(DEST_INTERNAL)
    );
    let r = j
        .judge_answer(
            "api.test",
            &["\x310.9.9.9".parse().unwrap()],
            EGRESS_DEFAULT,
        )
        .unwrap_err();
    assert_eq!(r.verdict, DEST_INTERNAL);
    assert!(r.reason.contains("allow_private"), "{r}");
}

#[test]
fn the_nodes_own_ports_are_read_off_its_listen_addresses() {
    assert_eq!(
        own_ports(&["0.0.0.0:8080", "127.0.0.1:8081", "[::1]:9", "nowhere"]),
        vec![8080, 8081, 9]
    );
}

#[test]
fn recovered_listener_ports_replace_the_base_ports_for_immediate_judgements() {
    let j = process_judge(vec![]);
    let class = EGRESS_LOOPBACK_ALLOWED;
    j.own_ports_applied(&own_ports(&["0.0.0.0:19080", "[::1]:19081"]));
    assert_eq!(
        now(&j, &format!("127.0.0.1:{OWN}"), class),
        Err(DEST_INTERNAL),
        "loopback without the operator's reach"
    );
    assert!(reaching(&j, &format!("127.0.0.1:{OWN}"), class).is_ok());
    for destination in ["127.0.0.1:19080", "[::1]:19081"] {
        assert_eq!(reaching(&j, destination, class), Err(DEST_INTERNAL));
    }
}

#[derive(Default)]
struct HeldResolution(std::sync::Mutex<Option<crate::guard::Resolved>>);

impl Resolve for HeldResolution {
    fn resolve(&self, _: &str, done: crate::guard::Resolved) {
        assert!(self.0.lock().unwrap().replace(done).is_none());
    }
}

#[test]
fn a_resolution_already_pending_uses_recovered_ports_and_calls_back_without_the_lock() {
    for (port, refused) in [(OWN, false), (19080, true), (19081, true)] {
        let resolver = Arc::new(HeldResolution::default());
        let destinations = Destinations {
            ..Destinations::default()
        };
        let j = judge(
            Arc::new(GuardJudge::new(
                Guard::from_config(&destinations).unwrap(),
                resolver.clone(),
            )),
            &[OWN],
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let reentrant = Arc::clone(&j);
        assert_eq!(
            j.judge_dial_all(
                &format!("localhost:{port}"),
                EGRESS_LOOPBACK_ALLOWED,
                false,
                Box::new(move |answer, also| {
                    reentrant.own_ports_applied(&[19080, 19081]);
                    tx.send((answer, also)).unwrap();
                }),
            ),
            None
        );
        j.own_ports_applied(&[19080, 19081]);
        let done = resolver.0.lock().unwrap().take().unwrap();
        done(Ok(vec![
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
        ]));
        let (answer, also) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        if refused {
            assert_eq!(answer, Err(DEST_INTERNAL));
            assert!(also.is_empty(), "alternate loopback pins are protected too");
        } else {
            assert_eq!(answer, Ok(SocketAddr::from(([127, 0, 0, 1], OWN))));
            // The other address, on the pinned port {OWN}.
            assert_eq!(also, vec!["::1".parse::<IpAddr>().unwrap()]);
        }
    }
}

/// A resolver recording every name it is asked, answering from a fixed table off the caller's
/// thread.
#[derive(Default)]
struct Asked {
    names: std::sync::Mutex<Vec<String>>,
    table: Vec<(&'static str, IpAddr)>,
}

impl Resolve for Asked {
    fn resolve(&self, host: &str, done: Resolved) {
        self.names.lock().unwrap().push(host.to_owned());
        Table(self.table.clone()).resolve(host, done);
    }
}

/// An IDN name 1.5.5 dialled: a bare non-ASCII name the guard admitted is resolved as its
#[test]
fn an_idn_name_is_resolved_as_its_punycode_name() {
    let public: IpAddr = "93.184.216.34".parse().unwrap();
    let asked = Arc::new(Asked {
        table: vec![
            ("xn--bcher-kva.example", public),
            ("Api.Example.COM", public),
        ],
        ..Asked::default()
    });
    let judge = judge(
        Arc::new(GuardJudge::new(
            Guard::default(),
            Arc::clone(&asked) as Arc<dyn Resolve>,
        )),
        &[OWN],
    );
    for (dest, name) in [
        ("b\u{fc}cher.example:443", "xn--bcher-kva.example"),
        ("B\u{dc}CHER.example:443", "xn--bcher-kva.example"),
        ("https://b\u{fc}cher.example/", "xn--bcher-kva.example"),
        ("Api.Example.COM:443", "Api.Example.COM"),
    ] {
        asked.names.lock().unwrap().clear();
        assert_eq!(
            pended(&judge, dest, EGRESS_PROVIDER),
            Ok(SocketAddr::new(public, 443)),
            "{dest}"
        );
        assert_eq!(
            *asked.names.lock().unwrap(),
            vec![name.to_owned()],
            "{dest}"
        );
    }
}

#[test]
fn bare_user_authority_never_supplies_a_security_fact() {
    let guard = guard_judge(vec![]);
    assert_eq!(
        guard.judge_name("93.184.216.34:443", EGRESS_OPEN_WEB, false),
        Err(DEST_PLAINTEXT)
    );
    let target = Destination {
        authority: "93.184.216.34:443",
        secure: false,
        egress_class: EGRESS_OPEN_WEB,
    };
    assert_eq!(guard.judge_target_name(target, false), Err(DEST_PLAINTEXT));
    assert_eq!(
        guard.judge_target_name(
            Destination {
                secure: true,
                ..target
            },
            false
        ),
        Ok(())
    );
    let dial = judge(guard, &[]);
    assert_eq!(
        dial.judge_dial(target.authority, target.egress_class, Box::new(|_| {})),
        Some(Err(DEST_PLAINTEXT))
    );
    assert_eq!(
        dial.judge_target_all(
            Destination {
                secure: true,
                ..target
            },
            false,
            Box::new(|_, _| {})
        ),
        Some(Ok("93.184.216.34:443".parse().unwrap()))
    );
}
