// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed secret adapter is the legacy wire, byte for byte: each pair below is one source written twice, once
//! on the legacy `Open` + `Secret` traits and records (as the rc.2 plugins are) and once on `typed`, and the
//! golden recorder's transcripts of the two images (describe, check, open, every resolve and NEED step) are equal.

use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_test::golden::{need_res, secret as transcript};

const SCHEMA: &str = r#"{"type":"object","maxProperties":0}"#;
const REF_SCHEMA: &str = r#"{"type":"object","required":["key"]}"#;
const ADDR: &str = "https://vault.example/v1/";

/// A source that answers at once: a value, a value with a lease, a refusal.
fn at_once(
    reference: &[u8],
) -> Result<(&'static [u8], Option<u64>), busbar_plugin_sdk::fail::Fail> {
    match reference {
        br#"{"key":"A"}"# => Ok((b"alpha", None)),
        br#"{"key":"L"}"# => Ok((b"leased", Some(60))),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_NOT_FOUND,
            "no such variable",
        )),
    }
}

/// A D_SUGAR body as the rc.2 SDK's `secret::sugar` built it: the SugarRec, then four TEXT records.
fn sugar_body(role: u32, flags: u32, texts: [&str; 4]) -> Vec<u8> {
    use busbar_plugin_sdk::records::{tag, Reply, Writer};
    let mut tail = Reply::new();
    for text in texts {
        tail.put_text(tag::TEXT, text).expect("a TEXT record");
    }
    [
        &role.to_ne_bytes()[..],
        &flags.to_ne_bytes(),
        tail.as_bytes(),
    ]
    .concat()
}

fn opened(settings: &[u8]) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match settings {
        b"" | b"{}" => Ok(()),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "takes no settings",
        )),
    }
}

mod legacy_at_once {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{record_size, tag, Records, Reply, Writer};
    use busbar_plugin_sdk::secret;

    pub struct Src;
    impl Open for Src {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(Src)
        }
        fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(super::SCHEMA);
            d.item_text(secret::tag::D_REF_SCHEMA, super::REF_SCHEMA);
            d.item(secret::tag::D_RESOLVES_OFFLINE, &[]);
            let body = super::sugar_body(
                secret::SUGAR_ROLE_FILL,
                secret::SUGAR_ALIAS,
                ["env", "key", "VAR", "the variable"],
            );
            d.item(secret::tag::D_SUGAR, &body);
        }
    }
    impl busbar_plugin_sdk::Secret for Src {
        async fn resolve(&self, _h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
            reference.with(|request| {
                let settings = Records::new(request)
                    .next()
                    .and_then(Result::ok)
                    .filter(|rec| rec.tag == tag::CONFIG)
                    .map_or(&b""[..], |rec| rec.body);
                let (value, lease) = super::at_once(settings)?;
                let mut reply = Reply::with_capacity(record_size(value.len()).unwrap() + 24);
                reply.put(secret::tag::VALUE, value)?;
                if let Some(s) = lease {
                    reply.put_fact(secret::F_LEASE_S, s)?;
                }
                Ok(reply)
            })
        }
    }
    busbar_plugin_sdk::plugin!(Secret, Src, name: "twin");
}

mod typed_at_once {
    use busbar_plugin_sdk::typed::secret::{Role, Secret, Sugar, Value};
    use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};

    pub struct Src;
    impl Plugin for Src {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'_>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| Src)
        }
    }
    impl Secret for Src {
        type Pending = ();
        const REF_SCHEMA: &'static str = super::REF_SCHEMA;
        const OFFLINE: bool = true;
        const SUGAR: Option<Sugar> = Some(Sugar {
            word: "env",
            key: "key",
            shown: "VAR",
            names: "the variable",
            role: Role::Fill,
            alias: true,
        });
        fn resolve(
            &self,
            _cx: Ctx<'_>,
            reference: &[u8],
            out: &mut Value<'_>,
        ) -> Result<Option<()>, Fail> {
            let (value, lease) = super::at_once(reference)?;
            out.put(value)?;
            if let Some(s) = lease {
                out.lease_s(s)?;
            }
            Ok(None)
        }
    }
    busbar_plugin_sdk::typed_plugin!(Secret, Src, name: "twin");
}

/// A source that resolves over host I/O (SECRET for its token, then FETCH), converts its settings and states an
/// endpoint, a ceiling and its secret, trust and endpoint paths.
mod legacy_io {
    use busbar_plugin_sdk::fail::{refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::need::{self as step, Fetch};
    use busbar_plugin_sdk::need::{egress, ChainBytes, SecretHandle, TrustHandle};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{
        core_cfg, endpoint_purpose, settled, tag, Full, Out, Records, Reply, Writer,
    };
    use busbar_plugin_sdk::secret;

    pub struct Src;
    impl Open for Src {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Src)
        }
        fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
            settled::config(w, br#"{"addr":"x"}"#)?;
            settled::core_cfg(w, core_cfg::LIMITS, "", br#"{"timeout_ms":1000}"#)
        }
        fn check(_h: &Host, _config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch(super::ADDR, egress::OPERATOR_INFRASTRUCTURE);
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(super::SCHEMA)
                .secret_path("/token")
                .trust_path("/ca")
                .endpoint_path(endpoint_purpose::FETCH, "/addr")
                .max_out(1 << 20)
                .ceiling_us(secret::M_RESOLVE, 5_000_000)
                .item_text(secret::tag::D_REF_SCHEMA, super::REF_SCHEMA);
            d.item(
                secret::tag::D_SUGAR,
                &super::sugar_body(
                    secret::SUGAR_ROLE_PATH,
                    0,
                    ["vault", "path", "", "the path"],
                ),
            );
        }
    }
    impl busbar_plugin_sdk::Secret for Src {
        async fn resolve(&self, _h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
            let bad = reference.with(|request| {
                Records::new(request)
                    .next()
                    .and_then(Result::ok)
                    .is_some_and(|rec| rec.tag == tag::CONFIG && rec.body == b"bad")
            });
            if bad {
                return Err(Fail::refused_because(refused::R_INVALID, "a bad reference"));
            }
            let token = step::secret(SecretHandle(1)).await?;
            let fetched = step::fetch(&Fetch {
                method: "GET",
                url: super::ADDR,
                headers: &[("X-Token", &token[..])],
                body: &[],
                max_body: 1024,
                trust: TrustHandle::NONE,
                cert: None,
                egress: egress::OPERATOR_INFRASTRUCTURE,
            })
            .await?;
            let mut reply = Reply::with_capacity(fetched.body.len() + 40);
            reply.put(secret::tag::VALUE, &fetched.body)?;
            reply.put_fact(secret::F_LEASE_S, 30)?;
            Ok(reply)
        }
    }
    busbar_plugin_sdk::plugin!(Secret, Src, name: "twin");
}

mod typed_io {
    use busbar_plugin_sdk::typed::secret::{Role, Secret, Sugar, Value};
    use busbar_plugin_sdk::typed::{
        egress, endpoint_purpose, refused, CoreSection, Ctx, Describe, Endpoints, Fail, Fetch,
        Full, Plugin, SecretHandle, Settled, TrustHandle,
    };

    pub struct Src;
    impl Plugin for Src {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'_>, _settings: &[u8]) -> Result<Self, Fail> {
            Ok(Src)
        }
        fn check(_cx: Ctx<'_>, _settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch(super::ADDR, egress::OPERATOR_INFRASTRUCTURE);
            Ok(())
        }
        fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
            out.config(br#"{"addr":"x"}"#)?;
            out.core(CoreSection::Limits, "", br#"{"timeout_ms":1000}"#)
        }
        fn describe(d: &mut Describe<'_>) {
            d.secret_path("/token")
                .trust_path("/ca")
                .endpoint_path(endpoint_purpose::FETCH, "/addr")
                .max_out(1 << 20);
        }
    }
    impl Secret for Src {
        type Pending = ();
        const REF_SCHEMA: &'static str = super::REF_SCHEMA;
        const CEILING_US: u64 = 5_000_000;
        const SUGAR: Option<Sugar> = Some(Sugar {
            word: "vault",
            key: "path",
            shown: "",
            names: "the path",
            role: Role::Path,
            alias: false,
        });
        fn resolve(
            &self,
            _cx: Ctx<'_>,
            reference: &[u8],
            _out: &mut Value<'_>,
        ) -> Result<Option<()>, Fail> {
            if reference == b"bad" {
                return Err(Fail::refused_because(refused::R_INVALID, "a bad reference"));
            }
            Ok(Some(()))
        }
        async fn fetch(&self, cx: Ctx<'static>, (): (), out: &mut Value<'_>) -> Result<(), Fail> {
            let token = cx.need(SecretHandle(1)).await?;
            let fetched = cx
                .need(&Fetch {
                    method: "GET",
                    url: super::ADDR,
                    headers: &[("X-Token", &token[..])],
                    body: &[],
                    max_body: 1024,
                    trust: TrustHandle::NONE,
                    cert: None,
                    egress: egress::OPERATOR_INFRASTRUCTURE,
                })
                .await?;
            out.put(&fetched.body)?;
            out.lease_s(30)
        }
    }
    busbar_plugin_sdk::typed_plugin!(Secret, Src, name: "twin");
}

/// The NEED answers both images get, in order: a token, the fetched value, then a refused token.
fn answers() -> impl FnMut(&[u8]) -> Vec<u8> {
    let mut canned = vec![
        need_res(op::SECRET, need_status::DENIED, 0, b"", &[]),
        need_res(op::FETCH, 0, 200, b"s3cr3t", &[("x-a", b"1")]),
        need_res(op::SECRET, 0, 0, b"tok", &[]),
    ];
    move |_need| canned.pop().unwrap_or_default()
}

#[test]
fn a_typed_source_that_answers_at_once_is_the_legacy_wire_byte_for_byte() {
    let refs: [&[u8]; 3] = [br#"{"key":"A"}"#, br#"{"key":"L"}"#, br#"{"key":"nope"}"#];
    let legacy = transcript(&legacy_at_once::PLUGIN, b"{}", &refs, |_| Vec::new());
    let typed = transcript(&typed_at_once::PLUGIN, b"{}", &refs, |_| Vec::new());
    assert_eq!(
        legacy.lines().count(),
        6,
        "describe, check, open and three resolves:\n{legacy}"
    );
    assert_eq!(typed, legacy);
    let refused = transcript(&typed_at_once::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new());
    assert_eq!(
        refused,
        transcript(&legacy_at_once::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new())
    );
}

#[test]
fn a_typed_source_over_host_io_is_the_legacy_wire_byte_for_byte() {
    let refs: [&[u8]; 3] = [b"{}", b"bad", b"{}"];
    let legacy = transcript(&legacy_io::PLUGIN, b"{}", &refs, answers());
    let typed = transcript(&typed_io::PLUGIN, b"{}", &refs, answers());
    assert!(
        legacy.contains("resolve.0.2 0 "),
        "two NEED steps, then the value:\n{legacy}"
    );
    assert_eq!(typed, legacy);
}
