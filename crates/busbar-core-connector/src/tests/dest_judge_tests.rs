// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DIAL, THROUGH THE KERNEL, OVER THE ONE GUARD: the kernel's host services

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::services::codes::service as svc;
use busbar_kernel::config::Destinations;
use busbar_kernel::host_services::KernelServices;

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
