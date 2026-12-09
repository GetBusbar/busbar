// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DIAL, THROUGH THE KERNEL, OVER THE ONE GUARD: the kernel's host services

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::services::codes::service as svc;
use busbar_kernel::config::Destinations;
use busbar_kernel::host_services::{Admitted, DestJudge, KernelServices};

use crate::guard::{Guard, Resolve, Resolved};
use crate::process::GuardJudge;

/// The provider class, the one class the 1.5.5 carve-outs speak for.
const P: u32 = busbar_contract::conn::codes::EGRESS_PROVIDER;

/// A resolver that holds every resolution for the test to answer.
#[derive(Default)]
struct HandResolver {
    asked: AtomicUsize,
    held: Mutex<Vec<Resolved>>,
}

impl Resolve for HandResolver {
    fn resolve(&self, _host: &str, done: Resolved) {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.held.lock().unwrap().push(done);
    }
}

/// The kernel's services judging by the guard `d` states, over `resolver`.
fn services(resolver: Arc<HandResolver>, d: Destinations) -> KernelServices {
    let d = Destinations {
        block_private_addresses: true,
        ..d
    };
    let guard = Guard::from_config(&d).expect("a valid guard");
    KernelServices::new().with_dest_judge(Arc::new(GuardJudge::new(guard, resolver)))
}

/// THE JUDGE A DIAL READS: the address it answers is exactly the one the judgement pinned. A name
#[test]
fn judge_dial_answers_the_pinned_address_the_verdict_judged() {
    let r = Arc::new(HandResolver::default());
    let s = services(Arc::clone(&r), Destinations::default());
    let pinned = Arc::new(Mutex::new(None));
    let got = Arc::clone(&pinned);
    let now = s.judge_dial(
        "api.example.com:8443",
        0,
        Box::new(move |v| *got.lock().unwrap() = Some(v)),
    );
    assert_eq!(now, None, "a name pends");
    let done = r.held.lock().unwrap().pop().unwrap();
    done(Ok(vec![
        "93.184.216.34".parse().unwrap(),
        "93.184.216.35".parse().unwrap(),
    ]));
    assert_eq!(
        *pinned.lock().unwrap(),
        Some(Ok("93.184.216.34:8443".parse().unwrap())),
        "the first admissible address, at the named port"
    );

    let got = s.judge_dial("93.184.216.34:443", 0, Box::new(|_| panic!("no pend")));
    assert_eq!(got, Some(Ok("93.184.216.34:443".parse().unwrap())));
    let got = s.judge_dial(
        "metadata.google.internal:80",
        0,
        Box::new(|_| panic!("no pend")),
    );
    assert_eq!(got, Some(Err(svc::DEST_METADATA)));
    assert_eq!(
        r.asked.load(Ordering::SeqCst),
        1,
        "only the name asked the resolver"
    );

    let refused = Arc::new(Mutex::new(None));
    let got = Arc::clone(&refused);
    assert_eq!(
        s.judge_dial(
            "rebind.example:80",
            0,
            Box::new(move |v| *got.lock().unwrap() = Some(v))
        ),
        None
    );
    let done = r.held.lock().unwrap().pop().unwrap();
    done(Ok(vec!["169.254.169.254".parse().unwrap()]));
    assert_eq!(*refused.lock().unwrap(), Some(Err(svc::DEST_METADATA)));
    assert_eq!(
        s.judge_dial("a.example:1", 7, Box::new(|_| {})),
        Some(Err(svc::DEST_NO_HOST)),
        "an unmapped class dials nothing"
    );
}

/// Metadata is refused on the dial, by literal and by answer (no override exists: BUSBAR-3136).
#[test]
fn without_an_override_metadata_stays_refused_on_the_dial() {
    let r = Arc::new(HandResolver::default());
    let s = services(Arc::clone(&r), Destinations::default());
    assert_eq!(
        s.judge_dial("169.254.169.254:80", 0, Box::new(|_| {})),
        Some(Err(svc::DEST_METADATA))
    );
    let pinned = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&pinned);
    assert!(s
        .judge_dial(
            "rebind.example:80",
            0,
            Box::new(move |v| *slot.lock().unwrap() = Some(v))
        )
        .is_none());
    let done = r.held.lock().unwrap().pop().expect("resolved");
    done(Ok(vec!["169.254.169.254".parse().unwrap()]));
    assert_eq!(*pinned.lock().unwrap(), Some(Err(svc::DEST_METADATA)));
}

/// ON THE DIAL: every resolved address is judged by the same lists the configuration check
#[test]
fn an_operator_blocked_answer_is_refused_on_the_dial() {
    let r = Arc::new(HandResolver::default());
    let s = services(
        Arc::clone(&r),
        Destinations {
            blocked: vec!["93.184.216.34".to_string()],
            ..Destinations::default()
        },
    );
    assert_eq!(
        s.judge_dial("93.184.216.34:443", 0, Box::new(|_| {})),
        Some(Err(svc::DEST_METADATA))
    );
    let pinned = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&pinned);
    assert!(s
        .judge_dial(
            "blocked.example:443",
            0,
            Box::new(move |v| *slot.lock().unwrap() = Some(v))
        )
        .is_none());
    let done = r.held.lock().unwrap().pop().expect("resolved");
    done(Ok(vec!["93.184.216.34".parse().unwrap()]));
    assert_eq!(*pinned.lock().unwrap(), Some(Err(svc::DEST_METADATA)));
}

/// RED: the deployment's one judge, asked for a dial a need holds a PRIVATE REACH to
#[test]
fn a_private_reach_admits_a_private_address_in_its_class_and_never_metadata() {
    use busbar_kernel::host_services::DestJudge;
    let resolver = Arc::new(HandResolver::default());
    let judge = GuardJudge::new(
        Guard::from_config(&Destinations {
            block_private_addresses: true,
            ..Destinations::default()
        })
        .expect("a valid guard"),
        resolver.clone(),
    );
    let never = || -> Box<dyn FnOnce(busbar_kernel::host_services::Admitted) + Send> {
        Box::new(|_| panic!("a literal answers at once"))
    };
    let private = "http://\x310.1.2.3:8080";
    assert!(matches!(
        judge.judge(private, P, false, never()),
        Some(Err(_))
    ));
    let admitted = judge.judge_reaching(private, P, never());
    assert_eq!(
        admitted.expect("at once").expect("admitted").0,
        "\x310.1.2.3:8080".parse::<SocketAddr>().unwrap()
    );
    let metadata = "http://169.254.169.254";
    assert!(matches!(
        judge.judge_reaching(metadata, P, never()),
        Some(Err(r)) if r.verdict == svc::DEST_METADATA
    ));

    let got = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&got);
    assert!(judge
        .judge_reaching(
            "https://agent.internal",
            P,
            Box::new(move |v| *slot.lock().unwrap() = Some(v.map(|(at, _)| at))),
        )
        .is_none());
    let done = resolver.held.lock().unwrap().pop().expect("asked once");
    done(Ok(vec!["\x3192.168.7.9".parse().unwrap()]));
    assert_eq!(
        got.lock().unwrap().take().expect("answered").ok(),
        Some("\x3192.168.7.9:443".parse().unwrap())
    );
}

// ---- THE LIVE GUARD PATH: what the retired `KernelServices::dest_judge` tests proved, held on
// `GuardJudge::judge_name` / `judge` (the judge the plane JUDGE and every dial are judged by).

/// The live judge over the guard `d` states (private addresses refused), resolving through `r`.
fn live(r: &Arc<HandResolver>, d: Destinations) -> GuardJudge {
    let d = Destinations {
        block_private_addresses: true,
        ..d
    };
    GuardJudge::new(
        Guard::from_config(&d).expect("a valid guard"),
        Arc::clone(r) as Arc<dyn Resolve>,
    )
}

/// The `DEST_*` verdict the name arm alone gives.
fn named(j: &GuardJudge, dest: &str, class: u32, strict: bool) -> u64 {
    match j.judge_name(dest, class, strict) {
        Ok(()) => svc::DEST_ALLOWED,
        Err(v) => v,
    }
}

/// `judge`'s answer when it is given at once (a literal, or a refusal the name decides).
fn at_once(j: &GuardJudge, dest: &str, class: u32, strict: bool) -> Admitted {
    j.judge(dest, class, strict, Box::new(|_| panic!("pended")))
        .expect("answered at once")
}

/// `judge` over a resolver that answers inline: the answer, at once or through `done`.
fn inline(j: &GuardJudge, dest: &str, class: u32, strict: bool) -> Admitted {
    let slot = Arc::new(Mutex::new(None));
    let mine = Arc::clone(&slot);
    match j.judge(
        dest,
        class,
        strict,
        Box::new(move |a| *mine.lock().unwrap() = Some(a)),
    ) {
        Some(a) => a,
        None => slot.lock().unwrap().take().expect("answered"),
    }
}

fn verdict_of(a: &Admitted) -> u64 {
    match a {
        Ok(_) => svc::DEST_ALLOWED,
        Err(r) => r.verdict,
    }
}

/// A resolver answering from a table, inline.
struct Names;

impl Resolve for Names {
    fn resolve(&self, host: &str, done: Resolved) {
        done(match host {
            "vendor.example" => Ok(vec![
                "93.184.215.14".parse().unwrap(),
                "1.1.1.1".parse().unwrap(),
            ]),
            "inner.example" => Ok(vec!["\x310.1.2.3".parse().unwrap()]),
            "empty.example" => Ok(vec![]),
            _ => Err("NXDOMAIN".into()),
        });
    }
}

/// A destination the name decides is answered at once by `judge_name` and by `judge`, before any
/// resolution.
#[test]
fn judge_refuses_what_the_name_decides_at_once() {
    let r = Arc::new(HandResolver::default());
    let j = live(&r, Destinations::default());
    for (dest, want) in [
        (
            "https://169.254.169.254/latest/meta-data/",
            svc::DEST_METADATA,
        ),
        ("https://metadata.google.internal/", svc::DEST_METADATA),
        ("https://[fd00:ec2::254]/", svc::DEST_METADATA),
        ("https://0x7f000001/", svc::DEST_OBFUSCATED),
        ("ftp://files.example/", svc::DEST_SCHEME),
        ("https://\x310.0.0.7/", svc::DEST_INTERNAL),
        ("https://93.184.216.34/", svc::DEST_ALLOWED),
    ] {
        assert_eq!(named(&j, dest, 0, false), want, "{dest}");
        assert_eq!(verdict_of(&at_once(&j, dest, 0, false)), want, "{dest}");
    }
    assert_eq!(r.asked.load(Ordering::SeqCst), 0);
}

/// Every loopback and private SPELLING is refused without resolving.
#[test]
fn judge_refuses_every_loopback_spelling_without_resolving() {
    let r = Arc::new(HandResolver::default());
    let j = live(&r, Destinations::default());
    for dest in [
        "https://127.0.0.1?x",
        "https://localhost#a",
        "https://127.0.0.1./",
        "https://%6c%6fcalhost/",
        "https://\x310.0.0.5\\x/",
    ] {
        assert_eq!(named(&j, dest, 0, false), svc::DEST_INTERNAL, "{dest}");
        assert_eq!(
            verdict_of(&at_once(&j, dest, 0, false)),
            svc::DEST_INTERNAL,
            "{dest}"
        );
    }
    assert_eq!(r.asked.load(Ordering::SeqCst), 0);
}

/// A name passes `judge_name`, pends in `judge`, and the address judgement decides the answer;
/// `judge_name` alone never asks the resolver.
#[test]
fn judge_resolves_only_when_asked_and_judges_what_answered() {
    let r = Arc::new(HandResolver::default());
    let j = live(&r, Destinations::default());
    let dest = "https://api.example.com/v1";
    for (answer, want) in [
        (Ok(vec!["\x310.1.2.3".parse().unwrap()]), svc::DEST_INTERNAL),
        (Err("NXDOMAIN".to_string()), svc::DEST_UNRESOLVABLE),
    ] {
        let slot = Arc::new(Mutex::new(None));
        let mine = Arc::clone(&slot);
        assert!(j
            .judge(
                dest,
                0,
                false,
                Box::new(move |a| *mine.lock().unwrap() = Some(a))
            )
            .is_none());
        let done = r.held.lock().unwrap().pop().unwrap();
        done(answer);
        let got = slot.lock().unwrap().take().unwrap();
        assert_eq!(verdict_of(&got), want);
    }
    assert_eq!(named(&j, dest, 0, false), svc::DEST_ALLOWED);
    assert_eq!(
        r.asked.load(Ordering::SeqCst),
        2,
        "judge_name asked nothing"
    );
}

/// An admitted judgement names the addresses it judged, one resolution; a refusal admits none.
#[test]
fn judge_writes_the_addresses_it_judged() {
    let r = Arc::new(HandResolver::default());
    let j = live(&r, Destinations::default());
    let pend = |dest: &str| {
        let slot = Arc::new(Mutex::new(None));
        let mine = Arc::clone(&slot);
        assert!(j
            .judge(
                dest,
                0,
                false,
                Box::new(move |a| *mine.lock().unwrap() = Some(a))
            )
            .is_none());
        slot
    };
    let slot = pend("https://push.example.com/hook");
    let done = r.held.lock().unwrap().pop().unwrap();
    done(Ok(vec![
        "93.184.216.34".parse().unwrap(),
        "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
    ]));
    let (at, addrs) = slot.lock().unwrap().take().unwrap().expect("admitted");
    assert_eq!(at, "93.184.216.34:443".parse().unwrap());
    assert_eq!(
        addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
    );
    assert_eq!(r.asked.load(Ordering::SeqCst), 1, "one resolution");

    let (_, addrs) = at_once(&j, "https://93.184.216.34/x", 0, false).expect("admitted");
    assert_eq!(
        addrs,
        vec!["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
    );

    let slot = pend("https://mixed.example.com/");
    let done = r.held.lock().unwrap().pop().unwrap();
    done(Ok(vec![
        "93.184.216.34".parse().unwrap(),
        "\x310.0.0.7".parse().unwrap(),
    ]));
    let got = slot.lock().unwrap().take().unwrap();
    assert_eq!(
        got.expect_err("a refusal admits no address").verdict,
        svc::DEST_INTERNAL
    );
}

/// An egress class the guard does not know fails closed: refused as `DEST_NO_HOST` before the guard
/// is asked, no resolution, no address (the plane JUDGE refuses these earlier still, BUSBAR-6014).
#[test]
fn an_egress_class_the_guard_does_not_know_is_refused_by_the_judge() {
    let r = Arc::new(HandResolver::default());
    let j = live(&r, Destinations::default());
    for class in [5, 6, u32::MAX] {
        for strict in [false, true] {
            assert_eq!(
                named(&j, "https://a.example/", class, strict),
                svc::DEST_NO_HOST,
                "class {class}"
            );
            let got = at_once(&j, "https://db.internal/", class, strict);
            assert_eq!(
                got.expect_err("refused").verdict,
                svc::DEST_NO_HOST,
                "class {class}"
            );
        }
    }
    assert_eq!(r.asked.load(Ordering::SeqCst), 0);
}

/// Asked to refuse private reach (`strict`): a private literal, a loopback name and a private
/// answer are refused naming what decided it; metadata stays metadata; a resolver failure keeps its
/// reason.
#[test]
fn judge_refuses_private_reach_when_asked_and_names_what_decided_it() {
    let r = Arc::new(HandResolver::default());
    let open = Destinations {
        block_private_addresses: false,
        ..Destinations::default()
    };
    let j = GuardJudge::new(
        Guard::from_config(&open).expect("a valid guard"),
        Arc::clone(&r) as Arc<dyn Resolve>,
    );
    let open_web = busbar_contract::conn::codes::EGRESS_OPEN_WEB;

    for (strict, want) in [(false, svc::DEST_ALLOWED), (true, svc::DEST_INTERNAL)] {
        assert_eq!(
            named(&j, "https://\x310.0.0.7/", open_web, strict),
            want,
            "strict {strict}"
        );
    }
    assert_eq!(
        named(&j, "https://localhost/", open_web, true),
        svc::DEST_INTERNAL,
        "a loopback name"
    );
    assert_eq!(
        at_once(&j, "https://localhost/", open_web, true)
            .expect_err("refused")
            .detail,
        None,
        "the name alone decided it: nothing named"
    );

    let answered = |answer: Result<Vec<std::net::IpAddr>, String>, strict: bool| {
        let slot = Arc::new(Mutex::new(None));
        let mine = Arc::clone(&slot);
        assert!(j
            .judge(
                "https://card.example/",
                open_web,
                strict,
                Box::new(move |a| *mine.lock().unwrap() = Some(a)),
            )
            .is_none());
        let done = r.held.lock().unwrap().pop().expect("a resolution asked");
        done(answer);
        let refused = slot
            .lock()
            .unwrap()
            .take()
            .expect("answered")
            .expect_err("refused");
        (refused.verdict, refused.detail)
    };
    let private = vec![
        "93.184.216.34".parse().unwrap(),
        "\x310.1.2.3".parse().unwrap(),
    ];
    let (verdict, detail) = answered(Ok(private), true);
    assert_eq!(verdict, svc::DEST_INTERNAL);
    assert!(detail.expect("names the address").contains("\x310.1.2.3"));
    let (verdict, detail) = answered(Ok(vec!["169.254.169.254".parse().unwrap()]), true);
    assert_eq!(verdict, svc::DEST_METADATA);
    assert!(detail
        .expect("names the address")
        .contains("169.254.169.254"));
    assert_eq!(
        answered(Err("no such host".to_string()), true),
        (svc::DEST_UNRESOLVABLE, Some("no such host".to_string()))
    );
}

/// The guard answers an odd spelling as the ASCII host it maps to (the SSRF bypass through a
/// plugin's argument guard).
#[test]
fn judge_name_answers_an_odd_spelling_as_the_ascii_host_it_maps_to() {
    let r = Arc::new(HandResolver::default());
    let j = live(&r, Destinations::default());
    let judge = |dest: &str, strict: bool| named(&j, dest, 0, strict);
    let rows = [
        (
            "\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}",
            "localhost",
            svc::DEST_INTERNAL,
        ),
        (
            "\u{2460}\u{2461}\u{2466}.0.0.1",
            "127.0.0.1",
            svc::DEST_INTERNAL,
        ),
        (
            "\u{2460}\u{2465}\u{2468}.\u{2461}\u{2464}\u{2463}.\u{2460}\u{2465}\u{2468}.\u{2461}\u{2464}\u{2463}",
            "169.254.169.254",
            svc::DEST_METADATA,
        ),
        ("LOCALHOST\u{3002}", "localhost", svc::DEST_INTERNAL),
        (
            "\u{ff10}\u{ff58}\u{ff17}\u{ff46}\u{ff0e}\u{ff11}",
            "0x7f.1",
            svc::DEST_OBFUSCATED,
        ),
        (
            "\u{ff10}\u{ff11}\u{ff17}\u{ff17}\u{ff10}\u{ff10}\u{ff10}\u{ff10}\u{ff10}\u{ff10}\u{ff10}\u{ff11}",
            "017700000001",
            svc::DEST_OBFUSCATED,
        ),
    ];
    for (odd, plain, refused) in rows {
        assert_eq!(judge(plain, true), refused, "{plain}");
        for strict in [true, false] {
            assert_eq!(
                judge(odd, strict),
                judge(plain, strict),
                "`{odd}` beside `{plain}`"
            );
        }
        let url = |h: &str| format!("https://{h}/latest/meta-data/");
        assert_eq!(
            judge(&url(odd), true),
            judge(&url(plain), true),
            "`{odd}` as a URL"
        );
    }
    for host in ["0x", "1.0x", "https://0x/"] {
        assert_eq!(judge(host, false), svc::DEST_NO_HOST, "{host}");
    }
    for host in ["b\u{fc}cher.example", "xn--bcher-kva.example"] {
        assert_eq!(judge(host, true), svc::DEST_ALLOWED, "{host}");
    }
    assert_eq!(r.asked.load(Ordering::SeqCst), 0, "nothing resolved");
}

/// A bare host holding a percent escape the guard does not decode is refused as no host; the same
/// escapes in a URL's host decode.
#[test]
fn judge_name_refuses_a_bare_host_holding_a_percent_escape() {
    let r = Arc::new(HandResolver::default());
    let j = live(&r, Destinations::default());
    for dest in [
        "%6c%6fcalhost",
        "%6c%6fcalhost:8080",
        "%31%32%37.0.0.1:443",
        "%31%36%39.254.169.254",
        "api%2eexample.com",
    ] {
        for strict in [false, true] {
            assert_eq!(
                named(&j, dest, 0, strict),
                svc::DEST_NO_HOST,
                "{dest} strict {strict}"
            );
        }
    }
    assert_eq!(
        named(&j, "https://%6c%6fcalhost/", 0, false),
        svc::DEST_INTERNAL,
        "the URL's host decodes"
    );
    assert_eq!(r.asked.load(Ordering::SeqCst), 0, "nothing resolved");
}

/// The owner-default guard's matrix, answered by name alone (no resolution).
#[test]
fn judge_name_answers_the_owner_default_guard_without_resolving() {
    use busbar_contract::conn::codes::{EGRESS_LOOPBACK_ALLOWED, EGRESS_OPEN_WEB};
    let j = GuardJudge::new(Guard::default(), Arc::new(Names));
    let metadata = format!("https://{}/", busbar_contract::net::METADATA_HOSTS[0]);
    let open = EGRESS_OPEN_WEB;
    let loopback = EGRESS_LOOPBACK_ALLOWED;
    for (dest, class, strict, verdict) in [
        (
            "https://vendor.example/agent",
            open,
            true,
            svc::DEST_ALLOWED,
        ),
        ("HTTPS://vendor.example/", open, false, svc::DEST_ALLOWED),
        // A bare authority carries no TLS intent, regardless of its port.
        ("vendor.example:8443", open, false, svc::DEST_PLAINTEXT),
        (
            "https://vendor.example:8443",
            open,
            false,
            svc::DEST_ALLOWED,
        ),
        ("http://vendor.example/", open, false, svc::DEST_PLAINTEXT),
        ("ftp://vendor.example/", open, false, svc::DEST_SCHEME),
        (
            "https://user@vendor.example/",
            open,
            false,
            svc::DEST_NO_HOST,
        ),
        ("", open, false, svc::DEST_NO_HOST),
        (metadata.as_str(), open, false, svc::DEST_METADATA),
        (
            "https://169.254.169.254/latest",
            open,
            false,
            svc::DEST_METADATA,
        ),
        ("https://\x310.0.0.7/", open, false, svc::DEST_INTERNAL),
        // Loopback in the loopback class is the operator's reach to grant (below), never the class's.
        ("https://127.0.0.1/", loopback, false, svc::DEST_INTERNAL),
        ("http://127.0.0.1/", loopback, false, svc::DEST_INTERNAL),
        ("http://1.1.1.1/", loopback, false, svc::DEST_PLAINTEXT),
        ("https://\x310.0.0.7/", loopback, false, svc::DEST_INTERNAL),
        ("https://localhost/", open, false, svc::DEST_INTERNAL),
        ("https://0x7f000001/", open, false, svc::DEST_OBFUSCATED),
    ] {
        assert_eq!(
            named(&j, dest, class, strict),
            verdict,
            "`{dest}` under class {class}, strict {strict}"
        );
    }
    for dest in ["https://127.0.0.1/", "http://127.0.0.1/"] {
        assert!(
            j.named(dest, loopback, false, true).is_ok(),
            "`{dest}` under the operator's reach"
        );
    }
    // A class outside the defined set is refused before the guard is asked, whatever the host.
    for strict in [false, true] {
        assert_eq!(
            named(&j, "https://vendor.example/", loopback + 1, strict),
            svc::DEST_NO_HOST
        );
    }
}

/// The name resolves through stated answers, and the judgement names the addresses it judged.
#[test]
fn judge_resolves_through_the_stated_answers_and_names_what_it_judged() {
    use busbar_contract::conn::codes::EGRESS_OPEN_WEB;
    let j = GuardJudge::new(Guard::default(), Arc::new(Names));

    let (_, addrs) = inline(&j, "https://1.1.1.1/", EGRESS_OPEN_WEB, false).expect("admitted");
    assert_eq!(addrs, vec!["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]);

    assert_eq!(
        verdict_of(&at_once(&j, "https://localhost/", EGRESS_OPEN_WEB, false)),
        svc::DEST_INTERNAL
    );
    for (dest, verdict, written) in [
        (
            "https://vendor.example/",
            svc::DEST_ALLOWED,
            vec!["93.184.215.14", "1.1.1.1"],
        ),
        ("https://inner.example/", svc::DEST_INTERNAL, vec![]),
        ("https://empty.example/", svc::DEST_NO_ADDRESSES, vec![]),
        ("https://unknown.example/", svc::DEST_UNRESOLVABLE, vec![]),
    ] {
        let got = inline(&j, dest, EGRESS_OPEN_WEB, false);
        assert_eq!(verdict_of(&got), verdict, "`{dest}`");
        let names: Vec<String> = got
            .map(|(_, a)| a.iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        assert_eq!(names, written, "`{dest}`");
    }
}
