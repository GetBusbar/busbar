// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer seam with a test owner installed: core asks one question, gets one verdict, and maps
//! it to admission the way every other credential is mapped.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::seam::{
    admission_of, install, judge, Constraint, ConstraintRefusal, ConstraintTexts, Issued,
    IssuerBuild, IssuerHandle, IssuerSeam, IssuerVerdict, LineVerdict, Presentation,
};
use crate::auth::native_data::DataRefused;
use crate::core_routes::CoreRouter;

/// The audience every grant of the test owner names.
pub(crate) const URL: &str = "https://gw.example.com/resource/a";
/// The test owner's own proof field: it proves possession by echoing `<method> <url>`.
const PROOF_FIELD: &str = "x-test-proof";

fn issued(bound: bool) -> Issued {
    Issued {
        subject: Some("user-1".to_owned()),
        client: "client-1".into(),
        scopes: vec!["read".to_owned()],
        audience: URL.to_owned(),
        bound,
        live_until_s: 4_102_444_800,
    }
}

fn owner_judge<'a>(
    _handle: &'a IssuerHandle,
    presented: Presentation<'a>,
) -> Pin<Box<dyn Future<Output = IssuerVerdict> + Send + 'a>> {
    Box::pin(async move {
        let field = |name: &str| {
            presented
                .fields
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v)
        };
        let proven = field(PROOF_FIELD)
            .is_some_and(|p| p == format!("{} {}", presented.method, presented.url));
        // The upgrade route's presentation (`auth::tests::native_upgrade_tests`): one token held live
        // under its proof `proof-for:<url>`, for GET only.
        let possessed = presented.method == "GET"
            && field("dpop") == Some(format!("proof-for:{}", presented.url).as_str());
        // A token shaped as the real owner issues it (a JWS whose payload names its audience,
        // `auth::native_data::tests::issued_by_core`): its last segment says what this owner holds.
        let issued_jws = field("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|token| token.split('.').count() == 3)
            .and_then(|token| token.rsplit('.').next());
        match issued_jws {
            Some("issued-live") => return IssuerVerdict::Live(issued(false)),
            Some("issued-dead") => return IssuerVerdict::Dead,
            Some("issued-unavailable") => return IssuerVerdict::Unavailable,
            _ => {}
        }
        match field("authorization") {
            Some("DPoP good") if possessed => IssuerVerdict::Live(issued(true)),
            Some(other) if other.starts_with("DPoP ") => IssuerVerdict::Dead,
            Some("Bearer issued-live") => IssuerVerdict::Live(issued(false)),
            Some("Bearer issued-bound") if proven => IssuerVerdict::Live(issued(true)),
            Some("Bearer issued-bound" | "Bearer issued-dead") => IssuerVerdict::Dead,
            Some("Bearer issued-unavailable") => IssuerVerdict::Unavailable,
            _ => IssuerVerdict::NotMine,
        }
    })
}

fn owner_build(
    _: IssuerBuild,
) -> Pin<Box<dyn Future<Output = Result<IssuerHandle, String>> + Send>> {
    Box::pin(async { Ok(Arc::new(()) as IssuerHandle) })
}

fn same(router: CoreRouter) -> CoreRouter {
    router
}

/// The test owner's sender-constraint reading, as the real owner reads a head
/// (`busbar-core-oauth2` `sender::seam_constraint`): a key-bound token presented as a bearer on any
/// carrier the route reads is refused; a `DPoP` presentation must be the head's one credential and
/// carry exactly one `dpop` proof; anything else is unbound. Each bearer line's verdict is its key
/// binding from the same decode, marked bound for the one disagreeing token
/// ([`disagrees`]), whose head constraint stays `Unbound`: the two answers DISAGREE.
fn owner_constraint<'h>(
    headers: &mut dyn Iterator<Item = (&'h str, &'h [u8])>,
    reads: &dyn Fn(&str) -> bool,
    verdict: &mut dyn FnMut(LineVerdict),
) -> Constraint<'h> {
    let bound = |token: &str| crate::auth::audience::Bearer::read(token).key_bound();
    let mut scheme: Option<(&'h str, &'h str)> = None;
    let mut scheme_lines = 0usize;
    let mut other_lines = 0usize;
    let mut bound_bearer = false;
    let mut proof: Option<&'h str> = None;
    let mut proof_lines = 0usize;
    for (at, (name, value)) in headers.enumerate() {
        if name.eq_ignore_ascii_case("dpop") {
            proof_lines += 1;
            proof = std::str::from_utf8(value).ok();
            // A route that reads the proof field (a member's proof carrier) gets its verdict too.
            if let Some(text) = proof.filter(|_| reads(name)) {
                let key_bound = bound(text.trim());
                verdict(LineVerdict {
                    at,
                    bound: key_bound || disagrees(text.trim()),
                });
            }
            continue;
        }
        let authorization = name.eq_ignore_ascii_case("authorization");
        if !authorization && !reads(name) {
            continue;
        }
        let Ok(value) = std::str::from_utf8(value) else {
            other_lines += 1;
            continue;
        };
        if !authorization {
            other_lines += 1;
            let key_bound = bound(value.trim());
            verdict(LineVerdict {
                at,
                bound: key_bound || disagrees(value.trim()),
            });
            bound_bearer |= key_bound;
            continue;
        }
        match value.split_once(' ') {
            Some((name, token)) if name.eq_ignore_ascii_case("DPoP") => {
                scheme_lines += 1;
                scheme = Some((value, token.trim()));
            }
            Some((name, token)) if name.eq_ignore_ascii_case("Bearer") => {
                other_lines += 1;
                let key_bound = bound(token.trim());
                verdict(LineVerdict {
                    at,
                    bound: key_bound || disagrees(token.trim()),
                });
                bound_bearer |= key_bound;
            }
            _ => other_lines += 1,
        }
    }
    if scheme_lines == 0 {
        return if bound_bearer {
            Constraint::Refused(ConstraintRefusal::BoundBearer)
        } else {
            Constraint::Unbound
        };
    }
    let (authorization, token) = match scheme {
        Some((line, token)) if scheme_lines == 1 && other_lines == 0 && !token.is_empty() => {
            (line, token)
        }
        _ => return Constraint::Refused(ConstraintRefusal::NotOneCredential),
    };
    match proof {
        Some(proof) if proof_lines == 1 => Constraint::Proof {
            authorization,
            token,
            proof,
        },
        _ => Constraint::Refused(ConstraintRefusal::NotOneProof),
    }
}

/// The test owner's challenge: it names the resource, so a test can see which route it was written
/// for.
pub(crate) fn owner_challenge(audience: &str) -> Option<String> {
    Some(format!("Bearer resource=\"{audience}\""))
}

/// The test owner's words for a refused sender-constrained presentation: the real owner's
/// (`busbar-core-oauth2` `sender::TEXTS`), which the door's refusals are asserted against.
pub(crate) const PROOF_FAILED_DESCRIPTION: &str =
    "A DPoP-bound access token needs its DPoP proof (RFC 9449), and this one did not verify.";
pub(crate) const BOUND_BEARER_DESCRIPTION: &str =
    "This access token is DPoP-bound (cnf.jkt) and cannot be presented as a bearer token \
     (RFC 9449 section 7.2). Present it with the DPoP scheme and a DPoP proof.";
pub(crate) const UNVERIFIABLE_DESCRIPTION: &str =
    "This deployment does not verify DPoP proofs, so a DPoP-bound or DPoP-scheme presentation \
     cannot be accepted (RFC 9449). Present an unbound bearer token.";
const TEXTS: ConstraintTexts = ConstraintTexts {
    proof_failed: PROOF_FAILED_DESCRIPTION,
    bound_bearer: BOUND_BEARER_DESCRIPTION,
    unverifiable: UNVERIFIABLE_DESCRIPTION,
};

static OWNER: std::sync::Once = std::sync::Once::new();

/// The kernel's one test owner, installed once per process (the seam is process-wide), and a
/// handle it judges with. It names its sender constraint as the real owner does (a `cnf.jkt` binds,
/// the `DPoP` scheme, the `dpop` proof field), so the door's judgement reads in kernel tests as it
/// does in a build. Every kernel test that needs an issuer uses this one.
/// The signature segment of a token this owner's line verdict (and its `bound`) call key-bound
/// while its head constraint ([`owner_constraint`]) answers `Unbound`: an owner whose two answers
/// DISAGREE (CRED-ONCE designer ruling, 2026-11-24). Core must still refuse it: the bound-carrier
/// scan consumes the line's verdict and never takes the constraint's `Unbound` as its answer.
pub(crate) const DISAGREEING_SIGNATURE: &str = "owner-bound-disagrees";

/// The test owner's `bound`: what [`owner_constraint`] reads, and also the one disagreeing token.
fn owner_bound(token: &str) -> bool {
    crate::auth::audience::Bearer::read(token).key_bound() || disagrees(token)
}

/// Whether `token` is the one this owner's line verdict (and `bound`) call key-bound while its
/// head constraint does not ([`DISAGREEING_SIGNATURE`]).
fn disagrees(token: &str) -> bool {
    token
        .rsplit_once('.')
        .is_some_and(|(_, signature)| signature == DISAGREEING_SIGNATURE)
}

pub(crate) fn owner() -> IssuerHandle {
    OWNER.call_once(|| {
        install(IssuerSeam {
            input_schema: || busbar_contract::json::json!({"type": "object"}),
            check: |_| Ok(Vec::new()),
            build: owner_build,
            settle: |_, _| Box::pin(async { Ok(()) }),
            mount: same,
            mount_operator: same,
            judge: owner_judge,
            challenge: owner_challenge,
            no_route: |_, _| false,
            protects: |_, _| false,
            constraint: owner_constraint,
            bound: owner_bound,
            proof_scheme: "DPoP",
            proof_field: "dpop",
            constraint_texts: TEXTS,
            // The test owner's every built handle issues: a generation with no handle serves nothing.
            serves: |_| true,
            // The test owner keeps nothing sealed.
            rewrap: |_, _| Box::pin(async { Ok(false) }),
        });
    });
    Arc::new(())
}

async fn verdict_of(fields: &[(&str, &str)]) -> IssuerVerdict {
    let handle = owner();
    judge(
        &handle,
        Presentation {
            method: "POST",
            url: URL,
            fields,
        },
    )
    .await
}

fn status_of(refused: DataRefused) -> u16 {
    refused
        .refusal(true)
        .expect("an issuer refusal is always answered")
        .row(false)
        .status
}

#[cfg(busbar_unit_tests = "d")]
#[tokio::test]
async fn bound_without_proof_is_dead() {
    let bare = verdict_of(&[("authorization", "Bearer issued-bound")]).await;
    assert_eq!(bare, IssuerVerdict::Dead);
    assert_eq!(status_of(admission_of(bare).unwrap_err()), 401);

    let elsewhere = format!("POST {URL}/other");
    let misproven = verdict_of(&[
        ("authorization", "Bearer issued-bound"),
        (PROOF_FIELD, &elsewhere),
    ])
    .await;
    assert_eq!(admission_of(misproven), Err(DataRefused::Credential));

    let proof = format!("POST {URL}");
    let proven = verdict_of(&[
        ("authorization", "Bearer issued-bound"),
        (PROOF_FIELD, &proof),
    ])
    .await;
    assert_eq!(admission_of(proven), Ok(Some(issued(true))));
}

#[cfg(busbar_unit_tests = "d")]
#[tokio::test]
async fn dead_is_401_and_unavailable_is_503() {
    let dead = verdict_of(&[("authorization", "Bearer issued-dead")]).await;
    assert_eq!(admission_of(dead), Err(DataRefused::Credential));
    assert_eq!(status_of(DataRefused::Credential), 401);

    let unavailable = verdict_of(&[("authorization", "Bearer issued-unavailable")]).await;
    assert_eq!(admission_of(unavailable), Err(DataRefused::Unavailable));
    assert_eq!(status_of(DataRefused::Unavailable), 503);

    let live = verdict_of(&[("authorization", "Bearer issued-live")]).await;
    assert_eq!(admission_of(live), Ok(Some(issued(false))));
}

#[cfg(busbar_unit_tests = "d")]
#[tokio::test]
async fn not_mine_goes_on_down_the_chain() {
    for fields in [
        &[("authorization", "Bearer someone-elses")][..],
        &[("authorization", "Basic dXNlcjpwYXNz")][..],
        &[][..],
    ] {
        let verdict = verdict_of(fields).await;
        assert_eq!(verdict, IssuerVerdict::NotMine);
        assert_eq!(
            admission_of(verdict),
            Ok(None),
            "not mine is neither an admission nor a refusal"
        );
    }
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn the_seam_names_no_protocol() {
    // Spelled in pieces so this file does not hold the words it looks for.
    let words = [
        ["oa", "uth"].concat(),
        ["dp", "op"].concat(),
        ["c", "nf"].concat(),
        ["j", "kt"].concat(),
        ["pla", "ne"].concat(),
    ];
    for (file, source) in [
        ("issuer/mod.rs", include_str!("../mod.rs")),
        ("issuer/seam.rs", include_str!("../seam.rs")),
    ] {
        let lower = source.to_ascii_lowercase();
        for word in &words {
            assert!(
                !lower.contains(word.as_str()),
                "{file} names `{word}`: the issuer seam is generic and protocol-free"
            );
        }
    }
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn clock_work_is_held_by_tick() {
    let tick = include_str!("../../tick.rs");
    let code: String = tick
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("seam::"),
        "tick.rs holds its own clock-work list; it calls no seam module"
    );
    assert!(
        code.contains("Weak<dyn ClockWork>"),
        "tick.rs keeps the generic list of clock work"
    );
}
