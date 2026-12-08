// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE CALLER OF A TRUSTED LIVE FETCH (`busbar_plugin_test::live_fetch`): the smallest secret image shaped
//! as busbar-secret-vault's read. Its settings are `addr` (a D_ENDPOINT_PATH `fetch` position), `token` (a
//! D_SECRET_PATH) and an optional `ca` (a D_TRUST_PATH). A resolve of `{"path": text}` resolves the token through
//! the SECRET step, then sends one GET to `<addr><path>` with the token as `X-Fixture-Token`, naming the trust
//! handle core bound for `ca` (none when `ca` is absent), and answers the body. It never reads the token or the
//! anchor itself: core resolves the one and binds the other.

use std::collections::HashMap;

use busbar_contract::json::{self, JsonValueTrait};
use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_INVALID};
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::need::{self as step, Fetch};
use busbar_plugin_sdk::need::{egress, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{endpoint_purpose, tag, Records, Reply, Writer};
use busbar_plugin_sdk::{secret, Secret};

/// The bound settings the reference reads: the server's address and the trust handle core bound for `ca`.
pub struct RefTrustFetch {
    addr: String,
    trust: TrustHandle,
}

/// `addr` and the `ca` trust handle of the bound settings (`{"$trust": n}` at `/ca`, absent = none).
fn read(config: &[u8]) -> Result<(String, TrustHandle), Fail> {
    let bad = || Fail::refused_because(R_CONFIG, "settings are {addr, token, ca?}");
    let doc = json::parse_value(config).map_err(|_| bad())?;
    let addr = doc
        .get("addr")
        .and_then(|addr| addr.as_str())
        .ok_or_else(bad)?
        .to_owned();
    let trust = match doc
        .get("ca")
        .and_then(|ca| ca.get("$trust"))
        .and_then(|n| n.as_u64())
    {
        Some(n) => TrustHandle(u32::try_from(n).map_err(|_| bad())?),
        None => TrustHandle::NONE,
    };
    Ok((addr, trust))
}

/// The reference's settings object: one CONFIG record whose body is the object (the loader's
/// `encode_reference`); bytes that are not a record stream are the object itself.
fn settings(bytes: &[u8]) -> &[u8] {
    Records::new(bytes)
        .next()
        .and_then(Result::ok)
        .filter(|rec| rec.tag == tag::CONFIG)
        .map_or(bytes, |rec| rec.body)
}

impl Open for RefTrustFetch {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (addr, trust) = config.with(read)?;
        Ok(RefTrustFetch { addr, trust })
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let (addr, _) = read(config)?;
        ends.fetch(&addr, egress::OPERATOR_INFRASTRUCTURE);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object","required":["addr","token"]}"#)
            .secret_path("/token")
            .trust_path("/ca")
            .endpoint_path(endpoint_purpose::FETCH, "/addr");
        d.item_text(
            secret::tag::D_REF_SCHEMA,
            r#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}"#,
        );
    }
}

impl Secret for RefTrustFetch {
    async fn resolve(&self, _h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
        let mut object = reference
            .with(|bytes| json::parse::<HashMap<String, String>>(settings(bytes)))
            .map_err(|_| Fail::refused_because(R_INVALID, "reference must be {path}"))?;
        let Some(path) = object.remove("path") else {
            return Err(Fail::refused_because(R_INVALID, "reference must be {path}"));
        };
        let url = format!("{}{path}", self.addr);
        let token = step::secret(SecretHandle(1)).await?;
        let fetched = step::fetch(&Fetch {
            method: "GET",
            url: &url,
            headers: &[("X-Fixture-Token", &token[..])],
            body: &[],
            max_body: 4096,
            trust: self.trust,
            cert: None,
            egress: egress::OPERATOR_INFRASTRUCTURE,
        })
        .await?;
        let mut reply = Reply::with_capacity(fetched.body.len() + 16);
        reply.put(secret::tag::VALUE, &fetched.body)?;
        Ok(reply)
    }
}

busbar_plugin_sdk::plugin!(Secret, RefTrustFetch, name: "reference-trust-fetch");
