// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for describe-only plugin inspection caching, slot exclusivity, caps, and deadlines.

use super::*;

// Serialize tests that share the process-wide inspect cache, slot, and cap.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

fn image(lib: &str, name: &str, alias: &str) -> (Vec<u8>, SignedManifest) {
    let bytes = crate::test_host::cdylib_bytes(lib);
    let manifest = crate::pack_native::complete(
        &bytes,
        crate::sign::Manifest {
            name: name.into(),
            alias: alias.into(),
            kind: "store".into(),
            publisher: crate::test_host::TEST_PUBLISHER.into(),
            ..crate::sign::Manifest::default()
        },
        None,
    )
    .expect("the fixture packs");
    let signed = crate::test_host::test_sign(manifest, &bytes);
    (bytes, signed)
}

fn unpackable_image(lib: &str, former_names: &[&str]) -> (Vec<u8>, SignedManifest) {
    let bytes = crate::test_host::cdylib_bytes(lib);
    let manifest =
        crate::test_native::test_manifest(&bytes, former_names).expect("the stamp reads");
    assert!(
        crate::pack_native::complete(
            &bytes,
            crate::sign::Manifest {
                name: manifest.name.clone(),
                alias: manifest.alias.clone(),
                kind: manifest.kind.clone(),
                publisher: manifest.publisher.clone(),
                ..crate::sign::Manifest::default()
            },
            None,
        )
        .is_err(),
        "pack refuses {lib}'s describe"
    );
    (bytes, manifest)
}

fn inspect(
    bytes: &[u8],
    manifest: &SignedManifest,
    trust: &TrustConfig,
) -> (Result<Described, Unanswered>, InspectOutcome) {
    let process = crate::test_host::shared_process().expect("process resources");
    describe(
        bytes,
        manifest,
        trust,
        &crate::host_fns::HOST,
        process.slots(),
        Box::new(|_| {}),
    )
}

#[test]
fn an_image_is_opened_once_unloaded_and_then_answered_from_the_cache() {
    let _serial = serial();
    let (bytes, manifest) = unpackable_image("native_schema_bomb", &["schema-bomb"]);
    assert_eq!(
        (manifest.name.as_str(), manifest.alias.as_str()),
        ("native-schema-bomb", "schema-bomb")
    );
    let sha256 = busbar_contract::crypto::sha256(&bytes);
    let trust = crate::test_host::test_trust("native-schema-bomb");

    let (answer, outcome) = inspect(&bytes, &manifest, &crate::test_host::test_trust("other"));
    assert!(matches!(
        answer.as_ref().err(),
        Some(Unanswered::Refused(_))
    ));
    assert_eq!((outcome.outcome, outcome.opened), (Outcome::Refused, false));
    assert_eq!(opens(&sha256), 0, "an untrusted image is never opened");

    let held = Slot::try_take([0; 32]).expect("the slot starts free");
    let (answer, outcome) = inspect(&bytes, &manifest, &trust);
    drop(held);
    assert!(
        matches!(answer.as_ref().err(), Some(Unanswered::Unavailable { text, retry_after_s }) if *retry_after_s == RETRY_AFTER_S && text.contains("another plugin inspection")),
        "a miss while the slot is held is a 503 at once: {:?}",
        answer.as_ref().err()
    );
    assert_eq!(outcome.reason.as_deref(), Some("busy"));
    assert_eq!(opens(&sha256), 0);

    let fakes: Vec<[u8; 32]> = (0..CAP_IMAGES)
        .map(|i| {
            let mut key = [0xEE; 32];
            key[0] = u8::try_from(i).expect("cap fits a byte");
            key
        })
        .collect();
    let mut prior = HashMap::new();
    {
        let mut cache = locked();
        for key in &fakes {
            if let Some(was) = cache.opened.insert(
                *key,
                Opened {
                    bytes: 1,
                    opens: 1,
                    pinned: false,
                    header_former: None,
                },
            ) {
                prior.insert(*key, was);
            }
        }
    }
    let (answer, outcome) = inspect(&bytes, &manifest, &trust);
    {
        let mut cache = locked();
        for key in &fakes {
            cache.opened.remove(key);
        }
        cache.opened.extend(prior);
    }
    assert!(
        matches!(answer.as_ref().err(), Some(Unanswered::Unavailable { text, .. }) if text.contains("restart clears it")),
        "a new image past the cap is a 503: {:?}",
        answer.as_ref().err()
    );
    assert_eq!(outcome.reason.as_deref(), Some("inspect-cap"));
    assert_eq!(opens(&sha256), 0);

    let (first, outcome) = inspect(&bytes, &manifest, &trust);
    let refused = match first {
        Err(Unanswered::Refused(refusal)) => refusal,
        other => panic!(
            "the bomb's D_SCHEMA is refused at describe: {:?}",
            other.err()
        ),
    };
    if cfg!(target_os = "linux") {
        assert_eq!(outcome.outcome, Outcome::Unloaded, "{outcome:?}");
        assert!(!pinned(&sha256));
    } else {
        // macOS dyld and the Windows loader may keep a closed Rust image mapped due to TLS.
        assert!(
            matches!(outcome.outcome, Outcome::Unloaded | Outcome::Pinned),
            "{outcome:?}"
        );
        assert_eq!(pinned(&sha256), outcome.outcome == Outcome::Pinned);
    }
    assert!(outcome.opened);
    assert_eq!(opens(&sha256), 1);
    assert!(
        !crate::admit::is_resident(&sha256),
        "an inspected image is not left resident"
    );

    for _ in 0..50 {
        let (again, outcome) = inspect(&bytes, &manifest, &trust);
        assert_eq!(again.err(), Some(Unanswered::Refused(refused.clone())));
        assert_eq!((outcome.outcome, outcome.opened), (Outcome::Cached, false));
    }
    assert_eq!(opens(&sha256), 1, "fifty inspections open the image once");

    let mut reordered = manifest.clone();
    reordered.former_names = vec!["other-name".into(), "schema-bomb".into()];
    let reordered = crate::test_host::test_sign(reordered, &bytes);
    let (answer, outcome) = inspect(&bytes, &reordered, &trust);
    assert!(
        matches!(answer.as_ref().err(), Some(Unanswered::Refused(r)) if r.code == RefusalCode::DoorStampMismatch),
        "another former_names is checked against the header without reopening: {:?}",
        answer.as_ref().err()
    );
    assert!(!outcome.opened);
    assert_eq!(opens(&sha256), 1);

    let held = Slot::try_take([0; 32]).expect("the slot is free again");
    let (hit, outcome) = inspect(&bytes, &manifest, &trust);
    assert_eq!(hit.err(), Some(Unanswered::Refused(refused.clone())));
    assert_eq!(outcome.outcome, Outcome::Cached, "a hit takes no slot");

    locked()
        .answers
        .remove(&(sha256, manifest.former_names.join(",")));
    let admitted = crate::admit::admit_bytes(&bytes, &manifest, &trust).expect("the bomb installs");
    let (resident, outcome) = inspect(&bytes, &manifest, &trust);
    drop(held);
    assert_eq!(resident.err(), Some(Unanswered::Refused(refused)));
    assert_eq!(
        (outcome.outcome, outcome.opened),
        (Outcome::Cached, false),
        "an installed image is described in place, with no slot and no open (F1, B-2)"
    );
    assert_eq!(opens(&sha256), 1);
    drop(admitted);
}

#[test]
fn an_image_that_pins_itself_is_counted_and_never_reopened() {
    let _serial = serial();
    let (bytes, manifest) = image("native_tls_pin", "native-tls-pin", "tls-pin");
    let sha256 = busbar_contract::crypto::sha256(&bytes);
    let trust = crate::test_host::test_trust("native-tls-pin");
    let (first, outcome) = inspect(&bytes, &manifest, &trust);
    let described = first.expect("the pinning fixture describes");
    assert!(described
        .schema
        .as_deref()
        .is_some_and(|s| s.contains("path")));
    if cfg!(target_env = "gnu") {
        assert_eq!(outcome.outcome, Outcome::Pinned, "{outcome:?}");
        assert!(pinned(&sha256));
    }
    for _ in 0..50 {
        let (again, outcome) = inspect(&bytes, &manifest, &trust);
        assert!(again.is_ok());
        assert_eq!(outcome.outcome, Outcome::Cached);
    }
    assert_eq!(opens(&sha256), 1, "a pinned image is never reopened");
    assert!(
        !crate::admit::is_resident(&sha256),
        "a pin is not a resident entry"
    );
}

fn refusal() -> Refusal {
    Refusal::new(RefusalCode::DescribeInvalid, "describe", "late", "on time")
}

fn finished(outcome: Outcome) -> (Result<Described, Unanswered>, InspectOutcome) {
    (
        Err(Unanswered::Refused(refusal())),
        InspectOutcome {
            sha256: [7; 32],
            opened: true,
            outcome,
            reason: None,
        },
    )
}

#[test]
fn an_inspection_finished_after_its_deadline_is_reported_late() {
    let handoff = Handoff::default();
    assert!(handoff.wait(Duration::from_millis(5)).is_none());
    let (tx, rx) = std::sync::mpsc::channel();
    handoff.finish(
        finished(Outcome::Unloaded),
        Box::new(move |outcome| tx.send(outcome).expect("the test listens")),
    );
    let late = rx.try_recv().expect("a late completion is reported");
    assert_eq!(late.outcome, Outcome::Late);
    assert_eq!(late.reason.as_deref(), Some("unloaded"));
    assert_eq!(late.sha256, [7; 32]);
}

#[test]
fn an_inspection_answered_in_time_is_not_late() {
    let handoff = Arc::new(Handoff::default());
    let theirs = Arc::clone(&handoff);
    let (tx, rx) = std::sync::mpsc::channel::<InspectOutcome>();
    let thread = std::thread::spawn(move || {
        theirs.finish(
            finished(Outcome::Pinned),
            Box::new(move |outcome| tx.send(outcome).expect("the test listens")),
        );
    });
    let done = handoff
        .wait(Duration::from_secs(30))
        .expect("the answer arrives in time");
    thread.join().expect("the finisher ends");
    assert_eq!(done.1.outcome, Outcome::Pinned);
    assert!(rx.try_recv().is_err(), "nothing is reported late");
}

#[test]
fn the_cap_is_32_images_or_4_gib_until_a_restart() {
    assert_eq!(CAP_IMAGES, 32);
    assert_eq!(CAP_BYTES, 4 * 1024 * 1024 * 1024);
}

#[test]
fn cap_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(CAP_BYTES, 4 << 30);
    assert_eq!(CAP_BYTES, 4_294_967_296);
    let _serial = serial();
    let (bytes, manifest) = unpackable_image("native_schema_bomb", &["schema-bomb"]);
    let trust = crate::test_host::test_trust("native-schema-bomb");
    let mut v = crate::admit::verify_held(
        &bytes,
        &manifest,
        &trust,
        &crate::admit::CryptoFacts::FACADE,
    )
    .unwrap_or_else(|refusal| panic!("the fixture verifies: {refusal}"));
    v.sha256 = [0xCB; 32];
    v.bytes = vec![0; 1024];
    let len = 1024_u64;
    let prior = std::mem::take(&mut locked().opened);
    let opened_before = |opened: u64| {
        let mut cache = locked();
        cache.opened.clear();
        cache.opened.insert(
            [0xCA; 32],
            Opened {
                bytes: opened,
                opens: 1,
                pinned: false,
                header_former: None,
            },
        );
    };
    opened_before(CAP_BYTES - len);
    let at = at_cap(&v);
    opened_before(CAP_BYTES - len + 1);
    let over = at_cap(&v);
    {
        let mut cache = locked();
        cache.opened.clear();
        cache.opened.extend(prior);
    }
    assert!(
        at.is_none(),
        "an image bringing the total to exactly 4 GiB is opened"
    );
    let Some((answer, outcome)) = over else {
        panic!("an image bringing the total one byte past 4 GiB is refused");
    };
    assert!(
        matches!(answer.as_ref().err(), Some(Unanswered::Unavailable { text, retry_after_s }) if *retry_after_s == RETRY_AFTER_S && text.contains("4 GiB")),
        "the cap's 503: {:?}",
        answer.as_ref().err()
    );
    assert_eq!(
        (outcome.outcome, outcome.opened, outcome.reason.as_deref()),
        (Outcome::Refused, false, Some("inspect-cap"))
    );
}

#[test]
fn deadline_fires_at_its_published_value() {
    assert_eq!(DEADLINE, Duration::from_secs(10));
    let in_time = Arc::new(Handoff::default());
    let theirs = Arc::clone(&in_time);
    let finisher = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(9_500));
        theirs.finish(finished(Outcome::Unloaded), Box::new(|_| {}));
    });
    let never = std::thread::spawn(|| {
        let handoff = Handoff::default();
        let started = Instant::now();
        let answered = handoff.wait(DEADLINE).is_some();
        (answered, started.elapsed())
    });
    let started = Instant::now();
    let taken = in_time.wait(DEADLINE);
    let took = started.elapsed();
    finisher.join().expect("the finisher ends");
    assert!(
        taken.is_some_and(|done| done.1.outcome == Outcome::Unloaded),
        "an answer 9.5 s in is taken"
    );
    assert!(took < DEADLINE, "taken before the deadline: {took:?}");
    let (answered, waited) = never.join().expect("the waiter ends");
    assert!(!answered, "nothing answered");
    assert!(
        waited >= Duration::from_secs(10),
        "the request waited the whole 10 s: {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(11),
        "the request gave up at 10 s: {waited:?}"
    );
}

fn probe_image(marker: &[u8]) -> (Vec<u8>, SignedManifest) {
    let mut bytes = crate::test_host::cdylib_bytes("native_schema_bomb");
    bytes.extend_from_slice(marker);
    let manifest =
        crate::test_native::test_manifest(&bytes, &["schema-bomb"]).expect("the stamp reads");
    (bytes, manifest)
}

#[test]
fn cap_bytes_admits_exactly_four_gib_and_refuses_one_byte_more() {
    let _serial = serial();
    assert_eq!(CAP_BYTES, 4_294_967_296);
    let (bytes, manifest) = probe_image(b"f3-cap-bytes");
    let trust = crate::test_host::test_trust("native-schema-bomb");
    let len = bytes.len() as u64;
    let fake = [0xEF; 32];
    let held = Slot::try_take([0; 32]).expect("the slot starts free");
    let at_total = |total: u64| {
        {
            let mut cache = locked();
            cache.opened.remove(&fake);
            let others: u64 = cache.opened.values().map(|o| o.bytes).sum();
            assert!(
                cache.opened.len() + 1 < CAP_IMAGES,
                "room for one more image by count"
            );
            cache.opened.insert(
                fake,
                Opened {
                    bytes: total - len - others,
                    opens: 1,
                    pinned: false,
                    header_former: None,
                },
            );
        }
        let answered = inspect(&bytes, &manifest, &trust);
        locked().opened.remove(&fake);
        answered
    };
    let (answer, outcome) = at_total(CAP_BYTES);
    assert_eq!(
        outcome.reason.as_deref(),
        Some("busy"),
        "exactly 4 GiB is under the cap: {:?}",
        answer.as_ref().err()
    );
    let (answer, outcome) = at_total(CAP_BYTES + 1);
    drop(held);
    assert_eq!(outcome.reason.as_deref(), Some("inspect-cap"));
    assert!(
        matches!(answer.as_ref().err(), Some(Unanswered::Unavailable { text, retry_after_s }) if *retry_after_s == RETRY_AFTER_S && text.contains("4 GiB")),
        "{:?}",
        answer.as_ref().err()
    );
    assert_eq!(opens(&busbar_contract::crypto::sha256(&bytes)), 0);
}

#[test]
fn fix1_a_refused_open_answers_other_former_names_without_reopening() {
    let _serial = serial();
    let mut bytes = crate::test_host::cdylib_bytes("native_schema_bomb");
    bytes.extend_from_slice(b"fix1-refused-open");
    let sha256 = busbar_contract::crypto::sha256(&bytes);
    let trust = crate::test_host::test_trust("native-schema-bomb");
    for (word, opened) in [("wrong-a", true), ("wrong-b", false)] {
        let manifest = crate::test_native::test_manifest(&bytes, &[word]).expect("the stamp reads");
        let (answer, outcome) = inspect(&bytes, &manifest, &trust);
        let Err(Unanswered::Refused(refusal)) = answer else {
            panic!("`{word}` is not a former name the header states");
        };
        // Another platform's loader may refuse the appended bytes before the header is read.
        if cfg!(target_os = "linux") {
            assert_eq!(refusal.code, RefusalCode::DoorStampMismatch, "{refusal}");
        }
        assert_eq!(outcome.opened, opened, "{word}: {outcome:?}");
        assert_eq!(opens(&sha256), 1, "{word}: the image is opened once");
    }
}

#[test]
fn retry_after_s_holds_at_its_boundary() {
    let _serial = serial();
    assert_eq!(RETRY_AFTER_S, 10);
    let (bytes, manifest) = probe_image(b"f3-retry-after");
    let trust = crate::test_host::test_trust("native-schema-bomb");
    let held = Slot::try_take([0; 32]).expect("the slot starts free");
    let (answer, outcome) = inspect(&bytes, &manifest, &trust);
    drop(held);
    assert_eq!(outcome.reason.as_deref(), Some("busy"));
    assert!(
        matches!(
            answer.as_ref().err(),
            Some(Unanswered::Unavailable {
                retry_after_s: 10,
                ..
            })
        ),
        "{:?}",
        answer.as_ref().err()
    );
    assert!(matches!(
        busy(),
        Unanswered::Unavailable {
            retry_after_s: 10,
            ..
        }
    ));
}
