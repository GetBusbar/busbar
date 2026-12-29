// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D295: the sessionless pre-open `narrate` call. An `open` with `OPEN_DRY_RUN | OPEN_NARRATE` hands
//! `Open::narrate` the request's bag and lanes and answers OK with its BOOT_LINE records, in order; a request
//! that is not CONFIG then lane PAIRs is REFUSED before the plugin runs; the provided default writes nothing.

use super::*;
use crate::host::HostFns;
use crate::plugin::__rt::host::{OpenAnswer, OutLease};
use crate::plugin::__rt::image::Admitted;
use crate::plugin::__rt::kind as marker;
use crate::records::{BOOT_LINE_INFO, BOOT_LINE_STDERR, BootLineRec, FailRec, Records};

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

/// Narrates the bag's text on stderr, then one info line per lane.
struct Fx;
impl crate::Auth for Fx {}
impl Open for Fx {
    async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
        Ok(Fx)
    }
    fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn narrate(
        _: &Host,
        config: &[u8],
        lanes: Lanes<'_>,
        lines: &mut BootLines<'_>,
    ) -> Result<(), Full> {
        lines.stderr(core::str::from_utf8(config).unwrap_or("?"))?;
        for lane in lanes.iter() {
            lines.info(&format!("{} {}", lane.name, lane.base_url))?;
        }
        Ok(())
    }
}
crate::plugin!(@kind [crate::auth] Fx);

fn request(bag: &str, lanes: &[(&str, &str)]) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::CONFIG, bag).unwrap();
    for (name, url) in lanes {
        r.put_pair(tag::PAIR, name, url.as_bytes()).unwrap();
    }
    r.as_bytes().to_vec()
}

fn narrate(request: Vec<u8>, room: usize) -> (Status, Vec<u8>) {
    let image = Admitted::linked(&PLUGIN).unwrap();
    let mut out = OutLease::new(vec![0; room], room).unwrap();
    let OpenAnswer::Done(status, _) =
        image.open::<marker::Auth>(&HOST, request, OPEN_DRY_RUN | OPEN_NARRATE, &mut out)
    else {
        panic!("narrate is synchronous")
    };
    (status, out.with_answer(<[u8]>::to_vec))
}

fn lines(answer: &[u8]) -> Vec<(u32, String)> {
    Records::new(answer)
        .map(|rec| {
            let rec = rec.unwrap();
            assert_eq!(rec.tag, tag::BOOT_LINE);
            let (head, text) = rec.pod_tail::<BootLineRec>().unwrap();
            assert_eq!(head._r, 0);
            (head.kind, String::from_utf8(text.to_vec()).unwrap())
        })
        .collect()
}

#[test]
fn narrate_answers_the_plugins_boot_lines_in_order() {
    let req = request(
        r#"{"pool":"p"}"#,
        &[("fast", "https://a.test/v1"), ("slow", "http://b.test")],
    );
    let (status, answer) = narrate(req, 4096);
    assert_eq!(status, Status::OK);
    assert_eq!(
        lines(&answer),
        [
            (BOOT_LINE_STDERR, r#"{"pool":"p"}"#.to_owned()),
            (BOOT_LINE_INFO, "fast https://a.test/v1".to_owned()),
            (BOOT_LINE_INFO, "slow http://b.test".to_owned()),
        ]
    );
}

#[test]
fn a_narrate_request_that_is_not_config_then_lanes_is_refused() {
    let mut no_config = Reply::new();
    no_config
        .put_pair(tag::PAIR, "fast", b"https://a.test")
        .unwrap();
    let mut stray = Reply::new();
    stray.put_text(tag::CONFIG, "{}").unwrap();
    stray.put_text(tag::TEXT, "not a lane").unwrap();
    for bad in [
        Vec::new(),
        no_config.as_bytes().to_vec(),
        stray.as_bytes().to_vec(),
    ] {
        let (status, answer) = narrate(bad, 4096);
        assert_eq!(status, Status::REFUSED);
        let first = Records::new(&answer).next().unwrap().unwrap();
        assert_eq!(first.tag, tag::FAIL);
        assert_eq!(
            first.pod_tail::<FailRec>().unwrap().0.code,
            refused::R_INVALID
        );
    }
}

#[test]
fn boot_lines_that_do_not_fit_fail_the_whole_answer() {
    let req = request(&"x".repeat(512), &[]);
    let (status, answer) = narrate(req, 256);
    assert_eq!(status, Status::FAILED);
    let first = Records::new(&answer).next().unwrap().unwrap();
    assert_eq!(first.pod_tail::<FailRec>().unwrap().0.code, failed::F_LIMIT);
}
