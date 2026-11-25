// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE LOGIN IMAGES: the two smallest `kind: auth` images that serve hosted login (M_LOGIN), one per
//! login kind, for the engine's hosted-login end-to-end tests (`crates/busbar/src/tests/oauth2_application/
//! hosted_login_e2e_tests.rs`). Each is its own dropped-in cdylib (`ref_login_redirect_image.rs`,
//! `BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB`; `ref_login_credential_image.rs`,
//! `BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB`; both built by `busbar-ci-checks test-libs`). Never a row of dist/default;
//! never in a release build. They prove core's login custody, never a vendor's protocol.
//!
//! - [`RefLoginRedirect`] (M_LOGIN + FB_LOGIN_REDIRECT). BEGIN answers REDIRECT
//!   `<authorize_url>?state=<L_STATE_KEY>&nonce=<L_NONCE>` (`authorize_url` defaults to `https://idp.test/authorize`;
//!   a configured `answer_url` is answered instead, as a faulty or compromised plugin would) and STATE `fx1:<L_STATE_KEY>`. COMPLETE
//!   is REFUSED SECURITY_CHECK unless L_STATE is `fx1:` + the callback query's `state` and the query's `code` is
//!   `ok.` + L_NONCE; otherwise it answers the configured subject (and group). So a host that forwards a
//!   foreign state, drops or swaps the sealed STATE, or loses the nonce fails the login.
//! - [`RefLoginCredential`] (M_LOGIN + FB_LOGIN_CREDENTIAL). CREDENTIAL with `alice` / `right` answers the
//!   subject `alice` in group `eng`; anything else is REFUSED BAD_CREDENTIAL. An optional `url` names a directory
//!   as busbar-auth-ldap's `url` does, and `check` states it as the one OPEN endpoint the way that image states
//!   it (`ldaps://` TLS_REQUIRED, plain `ldap://` TLS_NONE), so core judges its transport. The image never dials it.
//!
//! Each image appends one line to a file under its `capture_to` directory per call the host makes of the step
//! that judges a login (`complete.calls` for COMPLETE, `credential.calls` for CREDENTIAL), before it judges, so a
//! test reads how many times core called the plugin. Nothing the browser or the user sent is written there.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use busbar_plugin_sdk::auth::{self, tag as auth_tag};
use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_INVALID};
use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::host::{ct_eq, Host};
use busbar_plugin_sdk::need::need_flag::{TLS_NONE, TLS_REQUIRED};
use busbar_plugin_sdk::need::{egress, ChainBytes};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as record, Records, Reply, Writer};
use busbar_plugin_sdk::Auth;

/// Where the redirect image sends the browser at BEGIN unless `authorize_url` says otherwise.
pub const AUTHORIZE_URL: &str = "https://idp.test/authorize";
/// The prefix of the STATE the redirect image answers at BEGIN and expects back at COMPLETE.
pub const STATE_PREFIX: &str = "fx1:";
/// The prefix of the `code` the redirect image accepts: `ok.` followed by the login's nonce.
pub const CODE_PREFIX: &str = "ok.";
/// The one account the credential image accepts, its password and the group it states.
pub const USER: &str = "alice";
pub const PASSWORD: &[u8] = b"right";
pub const GROUP: &str = "eng";
/// The call record of each judging step, under `capture_to`.
pub const COMPLETE_CALLS: &str = "complete.calls";
pub const CREDENTIAL_CALLS: &str = "credential.calls";

const REDIRECT_SCHEMA: &str = r#"{"type":"object","required":["subject","capture_to"],"additionalProperties":false,"properties":{"subject":{"type":"string","minLength":1},"group":{"type":"string","minLength":1},"capture_to":{"type":"string","minLength":1},"authorize_url":{"type":"string","minLength":1},"answer_url":{"type":"string","minLength":1}}}"#;
const CREDENTIAL_SCHEMA: &str = r#"{"type":"object","required":["capture_to"],"additionalProperties":false,"properties":{"capture_to":{"type":"string","minLength":1},"url":{"type":"string","minLength":1}}}"#;

/// The settings as a flat text map; any other shape is refused R_CONFIG with `rule`.
fn bag(config: &[u8], rule: &'static str) -> Result<HashMap<String, String>, Fail> {
    busbar_plugin_sdk::json::parse::<HashMap<String, String>>(config)
        .map_err(|_| Fail::refused_because(R_CONFIG, rule))
}

/// The capture directory, which `open` requires to exist (a test names its own scratch directory).
fn capture_dir(text: String, rule: &'static str) -> Result<PathBuf, Fail> {
    let dir = PathBuf::from(text);
    if dir.is_absolute() {
        Ok(dir)
    } else {
        Err(Fail::refused_because(R_CONFIG, rule))
    }
}

/// One line appended to `<dir>/<file>`: the host called the judging step once more.
fn record_call(dir: &Path, file: &str) -> Result<(), Fail> {
    let unavailable = || {
        Fail::failed_because(
            failed::F_UNAVAILABLE,
            "the login fixture could not record the call under capture_to",
        )
    };
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(file))
        .map_err(|_| unavailable())?;
    out.write_all(b"call\n").map_err(|_| unavailable())
}

/// The login records a step reads, lent from the call's own bytes.
#[derive(Default)]
struct Inputs<'a> {
    state_key: Option<&'a str>,
    nonce: Option<&'a str>,
    callback_query: Option<&'a str>,
    state: Option<&'a [u8]>,
    username: Option<&'a str>,
    password: Option<&'a [u8]>,
    connect: bool,
}

fn read_inputs(bytes: &[u8]) -> Result<Inputs<'_>, Fail> {
    let mut inputs = Inputs::default();
    for rec in Records::new(bytes) {
        let rec = rec?;
        match rec.tag {
            auth_tag::L_STATE_KEY => inputs.state_key = Some(rec.text()?),
            auth_tag::L_NONCE => inputs.nonce = Some(rec.text()?),
            auth_tag::L_CALLBACK_QUERY => inputs.callback_query = Some(rec.text()?),
            auth_tag::L_STATE => inputs.state = Some(rec.body),
            auth_tag::L_USERNAME => inputs.username = Some(rec.text()?),
            auth_tag::L_PASSWORD => inputs.password = Some(rec.body),
            auth_tag::L_CONNECT => inputs.connect = true,
            _ => {}
        }
    }
    Ok(inputs)
}

/// A core-minted value that may stand in a URL as it is: non-empty base64url.
fn url_safe(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The value of `name` in a callback query, or `None` when it is absent or stated more than once.
fn query_param<'q>(query: &'q str, name: &str) -> Option<&'q str> {
    let mut found = None;
    for pair in query.trim_start_matches('?').split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            if found.is_some() {
                return None;
            }
            found = Some(value);
        }
    }
    found
}

/// The redirect login image.
pub struct RefLoginRedirect {
    subject: String,
    group: Option<String>,
    capture_to: PathBuf,
    /// The authorization URL BEGIN answers: `answer_url` when set, else `authorize_url`.
    answer: String,
}

const REDIRECT_RULE: &str = "config must be {\"subject\": text, \"group\"?: text, \"capture_to\": absolute directory, \"authorize_url\"?: text, \"answer_url\"?: text}";

fn read_redirect(config: &[u8]) -> Result<RefLoginRedirect, Fail> {
    let mut bag = bag(config, REDIRECT_RULE)?;
    let (Some(subject), group, Some(capture_to)) = (
        bag.remove("subject"),
        bag.remove("group"),
        bag.remove("capture_to"),
    ) else {
        return Err(Fail::refused_because(R_CONFIG, REDIRECT_RULE));
    };
    let authorize_url = bag
        .remove("authorize_url")
        .unwrap_or_else(|| AUTHORIZE_URL.to_owned());
    let answer = bag.remove("answer_url").unwrap_or(authorize_url);
    if subject.is_empty() || group.as_deref() == Some("") || answer.is_empty() || !bag.is_empty() {
        return Err(Fail::refused_because(R_CONFIG, REDIRECT_RULE));
    }
    Ok(RefLoginRedirect {
        subject,
        group,
        capture_to: capture_dir(capture_to, REDIRECT_RULE)?,
        answer,
    })
}

impl RefLoginRedirect {
    /// BEGIN: the authorize URL carrying core's state key and nonce, and the STATE bound to that state key.
    fn begin(&self, inputs: &Inputs<'_>) -> Result<Reply, Fail> {
        let (Some(state_key), Some(nonce)) = (inputs.state_key, inputs.nonce) else {
            return Err(Fail::refused_because(
                R_INVALID,
                "begin: the state key and nonce are required",
            ));
        };
        if !url_safe(state_key) || !url_safe(nonce) {
            return Err(Fail::refused_because(
                R_INVALID,
                "begin: the state key and nonce must be base64url",
            ));
        }
        let mut reply = Reply::new();
        reply.put_text(
            auth_tag::REDIRECT,
            &format!("{}?state={state_key}&nonce={nonce}", self.answer),
        )?;
        reply.put(
            auth_tag::STATE,
            format!("{STATE_PREFIX}{state_key}").as_bytes(),
        )?;
        Ok(reply)
    }

    /// COMPLETE: the STATE must name the callback's state and the code must carry the login's nonce.
    fn complete(&self, inputs: &Inputs<'_>) -> Result<Reply, Fail> {
        record_call(&self.capture_to, COMPLETE_CALLS)?;
        let security = |why: &'static str| Fail::refused_because(auth::SECURITY_CHECK, why);
        let query = inputs.callback_query.unwrap_or("");
        let Some(state) = inputs.state else {
            return Err(security("complete: no STATE was handed back"));
        };
        let Some(callback_state) = query_param(query, "state") else {
            return Err(security("complete: the callback carries no single state"));
        };
        let expected_state = format!("{STATE_PREFIX}{callback_state}");
        if !ct_eq(state, expected_state.as_bytes()) {
            return Err(security(
                "complete: the STATE is not the one begun for this state",
            ));
        }
        let (Some(nonce), Some(code)) = (inputs.nonce, query_param(query, "code")) else {
            return Err(security("complete: no nonce or no single code"));
        };
        let expected_code = format!("{CODE_PREFIX}{nonce}");
        if nonce.is_empty() || !ct_eq(code.as_bytes(), expected_code.as_bytes()) {
            return Err(security("complete: the code is not bound to this nonce"));
        }
        let mut reply = Reply::new();
        reply.put_text(record::ID_SUBJECT, &self.subject)?;
        if let Some(group) = &self.group {
            reply.put_text(record::ID_GROUP, group)?;
        }
        Ok(reply)
    }
}

impl Open for RefLoginRedirect {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let image = config.with(read_redirect)?;
        if !image.capture_to.is_dir() {
            return Err(Fail::refused_because(
                R_CONFIG,
                "capture_to must name an existing directory",
            ));
        }
        Ok(image)
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read_redirect(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_LOGIN)
            .facts(auth::FB_LOGIN_REDIRECT)
            .schema(REDIRECT_SCHEMA);
    }
}

impl Auth for RefLoginRedirect {
    async fn login(&self, _h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> {
        input.with(|bytes| {
            let inputs = read_inputs(bytes)?;
            if inputs.connect {
                return Err(Fail::unsupported());
            }
            match step {
                auth::LOGIN_BEGIN => self.begin(&inputs),
                auth::LOGIN_COMPLETE => self.complete(&inputs),
                _ => Err(Fail::unsupported()),
            }
        })
    }
}

/// The credential login image.
pub struct RefLoginCredential {
    capture_to: PathBuf,
    /// The directory `url` names, as the OPEN endpoint `check` states it: `host:port` and the TLS mode.
    directory: Option<(String, u32)>,
}

const CREDENTIAL_RULE: &str = "config must be {\"capture_to\": absolute directory, \"url\"?: ldap://host[:port] or ldaps://host[:port]}";

/// A directory URL read as busbar-auth-ldap reads its scheme: `ldaps://` is TLS_REQUIRED (port 636 when none is
/// written), plain `ldap://` is TLS_NONE (port 389). Any other form is refused.
fn directory_of(url: &str) -> Result<(String, u32), Fail> {
    let (rest, tls, port) = if let Some(rest) = url.strip_prefix("ldaps://") {
        (rest, TLS_REQUIRED, "636")
    } else if let Some(rest) = url.strip_prefix("ldap://") {
        (rest, TLS_NONE, "389")
    } else {
        return Err(Fail::refused_because(R_CONFIG, CREDENTIAL_RULE));
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return Err(Fail::refused_because(R_CONFIG, CREDENTIAL_RULE));
    }
    let dest = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:{port}")
    };
    Ok((dest, tls))
}

fn read_credential(config: &[u8]) -> Result<RefLoginCredential, Fail> {
    let mut bag = bag(config, CREDENTIAL_RULE)?;
    let Some(capture_to) = bag.remove("capture_to") else {
        return Err(Fail::refused_because(R_CONFIG, CREDENTIAL_RULE));
    };
    let directory = match bag.remove("url") {
        Some(url) => Some(directory_of(&url)?),
        None => None,
    };
    if !bag.is_empty() {
        return Err(Fail::refused_because(R_CONFIG, CREDENTIAL_RULE));
    }
    Ok(RefLoginCredential {
        capture_to: capture_dir(capture_to, CREDENTIAL_RULE)?,
        directory,
    })
}

impl RefLoginCredential {
    /// CREDENTIAL: `alice` / `right` is the one identity; anything else is declined.
    fn credential(&self, inputs: &Inputs<'_>) -> Result<Reply, Fail> {
        record_call(&self.capture_to, CREDENTIAL_CALLS)?;
        let (Some(username), Some(password)) = (inputs.username, inputs.password) else {
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        };
        let password_ok = ct_eq(password, PASSWORD);
        if username != USER || !password_ok {
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        }
        let mut reply = Reply::new();
        reply.put_text(record::ID_SUBJECT, USER)?;
        reply.put_text(record::ID_GROUP, GROUP)?;
        Ok(reply)
    }
}

impl Open for RefLoginCredential {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let image = config.with(read_credential)?;
        if !image.capture_to.is_dir() {
            return Err(Fail::refused_because(
                R_CONFIG,
                "capture_to must name an existing directory",
            ));
        }
        Ok(image)
    }

    /// States the directory `url` names, as busbar-auth-ldap does; whether it is admitted is core's verdict.
    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let image = read_credential(config)?;
        if let Some((dest, tls)) = &image.directory {
            ends.open(dest, *tls, egress::OPERATOR_INFRASTRUCTURE);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_LOGIN)
            .facts(auth::FB_LOGIN_CREDENTIAL)
            .schema(CREDENTIAL_SCHEMA)
            // INTERFACE-MOVE row 17: `url` is the operator's directory, the one setting whose value names the
            // operator-infrastructure endpoint `check` states (as busbar-auth-ldap declares FETCH /url).
            .endpoint_path(busbar_plugin_sdk::records::endpoint_purpose::FETCH, "/url");
    }
}

impl Auth for RefLoginCredential {
    async fn login(&self, _h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> {
        input.with(|bytes| {
            let inputs = read_inputs(bytes)?;
            if inputs.connect {
                return Err(Fail::unsupported());
            }
            match step {
                auth::LOGIN_CREDENTIAL => self.credential(&inputs),
                _ => Err(Fail::unsupported()),
            }
        })
    }
}
