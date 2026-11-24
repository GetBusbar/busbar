// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The stdio line session's lifecycle: its carrier, chosen once per process; its credential and
//! admission, once when the session opens; its drain deadline, once when it ends; and the session's
//! entry ([`serve_lines`], called once by `main` with `--stdio`), which picks the one line plane
//! ([`one_line_plane`], a start refusal when two declare it) and hands its lines to the request
//! path (`serve::lines::serve_port_lines`).

use std::sync::Arc;

use busbar_kernel::limits::process_admission::ProcessAdmission;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::root::serve::lines::{serve_port_lines, PORT_LINE_CARRIER};
use crate::root::serve::Served;

/// The environment variable a line session's credential is read from. Every character outside
/// `[A-Z0-9_]` of the upper-cased words maps to `_`, so an identity-named instance still spells a
/// name a shell can export (WP1-GAP r3 §1.3, B-N11).
#[must_use]
pub(crate) fn env_credential(plane: &str, carrier: &str) -> String {
    let word = |w: &str| -> String {
        w.chars()
            .map(|c| c.to_ascii_uppercase())
            .map(|c| {
                if c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    format!("BUSBAR_{}_{}_CREDENTIAL", word(plane), word(carrier))
}

/// The audience a line session is admitted under. A presented credential is bound to the stated
/// resource, and with none stated it is refused (`None`): it cannot be shown to have been issued
/// for this deployment. A session presenting no credential binds nothing and needs no audience
/// (`""`): the configured chain alone judges it, so a chain naming `anonymous` admits it as the open
/// relay's principal, under `role_bindings.anonymous`.
pub(crate) fn session_audience(audience: Option<&str>, presented: bool) -> Option<&str> {
    match (audience, presented) {
        (Some(resource), _) => Some(resource),
        (None, false) => Some(""),
        (None, true) => None,
    }
}

/// The session's one admission: judged by the deployment's data chain exactly as a plane's
/// principal route judges a request (`busbar_kernel::auth::admit::admit_session`, BA-F-9). The
/// audience and proof-of-possession checks below only refuse, each with its own explanation; they admit nobody.
/// `request`: the session's admission lease, which the credential's head is charged to.
pub(crate) async fn session(
    app: Arc<busbar_kernel::state::App>,
    request: busbar_kernel::limits::process_admission::RequestLease,
    plane: &str,
    carrier: &str,
    audience: Option<&str>,
    credential: Option<busbar_contract::secure::SecureString>,
) -> Result<busbar_contract::records::PlaneRequestCtx, String> {
    let env = env_credential(plane, carrier);
    let presented = credential.is_some();

    let Some(resource) = session_audience(audience, presented) else {
        let refusal = format!(
            "the credential in {env} cannot be bound to this deployment: its `{plane}:` block states \
             no canonical resource for a {carrier} session to be bound to."
        );
        return Err(refusal);
    };

    if let Some(token) = credential.as_deref() {
        use busbar_kernel::auth::audience::Binding;
        match busbar_kernel::auth::audience::inspect_bearer(token, resource) {
            Binding::Deferred | Binding::Bound => {}
            Binding::Mismatch => {
                let refusal = format!(
                    "the credential in {env} carries an audience that does not identify this \
                     resource. Request a token whose `resource` (RFC 8707) is this deployment's \
                     `{plane}.canonical_uri`."
                );
                return Err(refusal);
            }
            Binding::Opaque => {
                let refusal = format!(
                    "the credential in {env} carries no readable audience, so it cannot be shown \
                     to have been issued for this resource. A busbar-signed key or a JWT access \
                     token bound to `{plane}.canonical_uri` is required."
                );
                return Err(refusal);
            }
        }
        if busbar_kernel::auth::sender::refuse_bound_session(
            token,
            !busbar_kernel::issuer::seam::serves(app.issuer()),
        ) {
            // The proof-of-possession scheme is the issuer owner's word (`issuer::seam`); a
            // credential is only ever bound when an owner is linked, so it is always present here.
            let scheme =
                busbar_kernel::issuer::seam::proof_scheme().unwrap_or("proof-of-possession");
            return Err(format!(
                "the credential in {env} is {scheme}-bound (key-bound), and a {carrier} session \
                 cannot carry a {scheme} proof, so it is refused. Set {env} to an unbound token."
            ));
        }
    }

    if app.native_data.is_none() {
        return Err(format!(
            "this deployment configures no `auth.chain`, so no {carrier} session can be admitted, \
             exactly as no request is. To serve one, configure `auth.chain`; to serve one with no \
             credential, name the open relay (`auth: {{ chain: [anonymous] }}`) and grant it under \
             `role_bindings.anonymous`."
        ));
    }
    let audience = (!resource.is_empty()).then(|| resource.to_string());
    let admitted =
        busbar_kernel::auth::admit::admit_session(app, request, credential, audience).await;
    match admitted {
        Ok((_principal, gov)) => Ok(gov),
        Err(busbar_kernel::auth::IdentityRefusal::Denied) => {
            let refusal = if !presented {
                format!(
                "this deployment's `auth.chain` is configured, so an unauthenticated {carrier} session \
                 is refused exactly as an unauthenticated POST is. Set {env} to a credential the \
                 chain admits (audience-bound to `{plane}.canonical_uri`)."
                )
            } else {
                format!("the credential in {env} was refused by the auth chain.")
            };
            Err(refusal)
        }
        // Owner rule 42: a verified credential that earns no key holds no grant, and over HTTP
        // it is answered 403 `insufficient_scope` (refusal row 10). The anonymous principal
        // presented nothing, so over HTTP it is the one 401.
        Err(busbar_kernel::auth::IdentityRefusal::NoGrant) => {
            let refusal = if presented {
                format!(
                    "the credential in {env} authenticated, but its roles earned no enforcement \
                     key under `role_bindings`, and an ungoverned admission would widen its \
                     access. The same request over HTTP answers `insufficient_scope`."
                )
            } else {
                String::from(
                    "the session presented no credential and the chain admits `anonymous`, but \
                     `role_bindings.anonymous` earns no enforcement key, and an ungoverned \
                     admission would widen its access. The same request over HTTP is refused \
                     as unauthenticated.",
                )
            };
            Err(refusal)
        }
    }
}

/// Open the line session `serve::lines::serve_port_lines` serves, once per session (one per
/// process, on its stdin/stdout): read its credential from [`env_credential`], enter its admission
/// lease, admit it ([`session`]) and spell the line caller every line of it runs as. `Err` is the
/// process exit code, its refusal already printed.
pub(crate) async fn open_port_line_session(
    app: &busbar_kernel::state::AppHandle,
    instance: &str,
    audience: Option<&str>,
    admission: &Arc<ProcessAdmission>,
) -> Result<busbar_kernel::plane_driver::port::LineCaller, i32> {
    // The session's credential, moved at once into its wiping holder and on into the admission,
    // which wipes it when the session is admitted or refused.
    let credential = std::env::var(env_credential(instance, PORT_LINE_CARRIER))
        .ok()
        .filter(|c| !c.is_empty())
        .map(busbar_contract::secure::SecureString::from);
    // The session's admission is a data request of its own: its head is charged to this lease.
    let request = match admission
        .enter(busbar_kernel::limits::process_admission::AdmissionClass::Data)
        .await
    {
        Ok(request) => request,
        Err(_) => {
            eprintln!(
                "busbar: {instance} {PORT_LINE_CARRIER} serve refused to start: the gateway is at \
                 input capacity"
            );
            return Err(1);
        }
    };
    let gov = match session(
        app.load(),
        request,
        instance,
        PORT_LINE_CARRIER,
        audience,
        credential,
    )
    .await
    {
        Ok(gov) => gov,
        Err(sentence) => {
            eprintln!("busbar: {instance} {PORT_LINE_CARRIER} serve refused to start: {sentence}");
            return Err(1);
        }
    };
    tracing::info!(
        governed = gov.is_governed(),
        "{PORT_LINE_CARRIER} serve: session bound; serving on stdin/stdout"
    );
    let principal = session_principal(&gov);
    Ok(busbar_kernel::plane_driver::port::LineCaller {
        principal: Arc::from(principal.as_str()),
        authenticated: gov.key().is_some(),
        admitted: gov.key,
    })
}

/// The principal the session's carrier units run as, spelled once when the session opens.
pub(crate) fn session_principal(gov: &busbar_contract::records::PlaneRequestCtx) -> String {
    gov.key().map_or_else(
        || {
            busbar_contract::auth::AuthPrincipal(None)
                .actor_id()
                .to_string()
        },
        |k| k.id.clone(),
    )
}

/// When the session's remaining units are ended: the clock read once, as the session ends.
pub(crate) fn drain_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + busbar_kernel::detached::DETACHED_DRAIN_GRACE
}

pub(crate) async fn serve_lines(
    served: Served,
    app: Arc<busbar_kernel::state::AppHandle>,
    admission: Arc<ProcessAdmission>,
    stop: impl std::future::Future<Output = ()>,
) -> i32 {
    serve_lines_over(
        served,
        app,
        tokio::io::stdin(),
        tokio::io::stdout(),
        admission,
        stop,
    )
    .await
}

pub(crate) async fn serve_lines_over<R, W, S>(
    served: Served,
    app: Arc<busbar_kernel::state::AppHandle>,
    reader: R,
    writer: W,
    admission: Arc<ProcessAdmission>,
    stop: S,
) -> i32
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    S: std::future::Future<Output = ()>,
{
    let serving: Vec<(&str, bool)> = served
        .ports
        .iter()
        .map(|seat| (seat.instance.as_str(), seat.driver.serves_lines()))
        .collect();
    match one_line_plane(&serving) {
        Ok(Some(at)) => {
            let seat = served.ports[at].clone();
            serve_port_lines(seat, app, reader, writer, admission, stop).await
        }
        // Boot judged `--stdio` before any instance opened (WP1-GAP r3 §1.3); a generation that
        // lost its one line plane since is refused the same way, never served elsewhere.
        Ok(None) => {
            eprintln!(
                "busbar: {}",
                busbar_plugin_loader::instance::plane_sections::StdioRefusal::None
            );
            1
        }
        Err(refusal) => {
            eprintln!("busbar: {PORT_LINE_CARRIER} serve refused to start: {refusal}");
            1
        }
    }
}

/// IF §12.23 rule 1: the one served plane instance declaring ROUTE_LINE (`serving` = each instance's configured
/// name and whether it declares one), by its place. None = no line serving; two or more refuse the start, naming both.
pub(crate) fn one_line_plane(serving: &[(&str, bool)]) -> Result<Option<usize>, String> {
    let mut lines = serving.iter().enumerate().filter(|(_, (_, line))| *line);
    match (lines.next(), lines.next()) {
        (Some((_, (one, _))), Some((_, (other, _)))) => Err(format!(
            "the plane instances `{one}` and `{other}` both open a session on their first line, and the \
             process's own stdin/stdout carries one"
        )),
        (one, _) => Ok(one.map(|(at, _)| at)),
    }
}

#[cfg(test)]
#[path = "../tests/line_session_anonymous.rs"]
mod line_session_anonymous;
