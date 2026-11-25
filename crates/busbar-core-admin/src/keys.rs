// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use axum::body::Bytes;
use axum::extract::Path;
use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::response::{IntoResponse, Response};
use busbar_contract::redacted::Secret;
use busbar_contract::secure::{push_json_string, SecureVec};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(de).map(Some)
}

use crate::admin_state::AppAdmin as _;
use crate::idempotency::durable::{self, Claim, Refused, Settled};
use crate::idempotency::Probe;
use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::AdminError;
use busbar_kernel::audit_ring as audit;
use busbar_kernel::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND;
use busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL;
use busbar_kernel::config::parse::parse_duration_secs;
use busbar_kernel::diagnostics::{
    diag_debug, diag_error, ADMIN_CREATEKEY_MALFORMED_BODY, ADMIN_STORE_OPERATION_FAILED,
    ADMIN_STORE_TASK_JOIN_FAILED, ADMIN_UPDATEKEY_MALFORMED_BODY,
};
use busbar_kernel::governance::{NewKeySpec, VirtualKey};

/// `POST /keys` body (1.5.0 signed-token keys): PURE AUTH + a signed expiring token. A minted
/// key is a busbar-signed `{sub, exp, kid}` token, returned ONCE. No rate/budget cap on a key: all
/// enforcement flows through the bound `group`. `#[serde(deny_unknown_fields)]` so the removed
/// 1.4.x fields (per-key budget, rate caps, budget_period) fail loudly.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct CreateKeyReq {
    name: String,
    /// The `groups:` bucket this key binds to (at most one). A key with NO group is authed +
    /// unlimited (access only). If the named group EXISTS, the key binds to it. If it does NOT
    /// exist, the mint 400s UNLESS `parent` is given, in which case it is AUTO-PROVISIONED as a leaf under
    /// `parent` (self-service; see `parent`).
    #[serde(default)]
    group: Option<String>,
    /// AUTO-PROVISION target: the EXISTING parent group under which to create
    /// `group` as a leaf when `group` does not yet exist: the first-self-mint materialization of a
    /// `user:<sub>` personal budget bucket. The new leaf's limits come from the nearest-ancestor
    /// `child_default` template (inherit-only when none up the chain), created through the same
    /// validate-at-the-door path as `POST /groups`. If `group` ALREADY exists, `parent` must equal
    /// its actual parent (else 409); a mint never re-homes an existing group. Ignored when `group`
    /// is absent (a key with no group has nothing to provision).
    #[serde(default)]
    parent: Option<String>,
    /// Optional mint-time labels echoed onto this key's metric series; never interpreted by
    /// enforcement.
    #[serde(default)]
    labels: std::collections::BTreeMap<String, String>,
    /// Token lifetime as a duration string (`7d`, `24h`, `30m`, `3600s`) - the token's `exp` is
    /// `now + expires_in`. Mutually exclusive with `expires_at`. Absent (and no `expires_at`) => a
    /// sane long default (see `DEFAULT_KEY_TTL_SECS`).
    #[serde(default)]
    expires_in: Option<String>,
    /// Token expiry as an absolute Unix-seconds timestamp. Mutually exclusive with `expires_in`.
    #[serde(default)]
    expires_at: Option<u64>,
    /// Optional exact resource audience for this bearer; omitted preserves ordinary key tokens.
    #[serde(default)]
    audience: Option<String>,
    /// Issued credential kinds to ALSO mint beside the token: each entry names the issued kind an
    /// admitted auth plugin declares (its `D_ISSUED_KIND`), minted to that plugin's declared shape.
    /// A mint issues at most one. Each issued credential is returned ONCE in the answer's `issued`.
    #[serde(default)]
    issue: Vec<String>,
    /// Make this key an ADMIN credential (ADMIN-API r5 section 2.1): a scope ceiling and the verbs
    /// held. Only a `full` principal may mint one, and an admin key carries no other grant.
    #[serde(default)]
    admin: Option<AdminReq>,
}

/// `POST /keys` `admin`: the grant that makes the key an admin credential.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub(crate) struct AdminReq {
    /// `read-only` or `full`: the ceiling of every verb the key holds.
    scope: String,
    /// The verbs held, each from the closed verb table. Absent or empty = every verb within `scope`.
    #[serde(default)]
    verbs: Option<Vec<String>>,
}

/// Deny by default (architecture decision §7): a mint that states no grant field at all (no plane's
/// `allowed_<root term>`, the lifted `plane` is `None`) holds none, so the key reaches nothing until
/// it is granted. It is stored scoped and empty, never unscoped.
fn deny_by_default(plane: &mut Option<Vec<busbar_contract::records::ScopeRef>>) {
    plane.get_or_insert_with(Vec::new);
}

impl CreateKeyReq {
    /// Whether this mint asks for an issued credential beside the token.
    fn issues_credential(&self) -> bool {
        !self.issue.is_empty()
    }

    /// The one issued kind this mint asks for and the shape it mints with, judged against the
    /// kinds the admitted auth plugins declare (`admitted`, their `D_ISSUED_KIND` and
    /// `D_ISSUED_SHAPE`). `Ok(None)`: no issued credential asked. Refused: more than one kind, or
    /// a kind no admitted plugin declares.
    fn issued_kind(
        &self,
        admitted: &busbar_kernel::issued::IssuedShapes,
    ) -> Result<Option<(String, busbar_contract::auth_calls::IssuedShape)>, String> {
        let want = match self.issue.as_slice() {
            [] => return Ok(None),
            [one] => one.as_str(),
            _ => return Err("`issue` names more than one kind; a mint issues at most one".into()),
        };
        match issued_shape(admitted, want) {
            Ok(shape) => Ok(Some((want.to_owned(), shape))),
            Err(_) => Err(format!(
                "`issue` names `{want}`, which no admitted auth plugin declares as its issued kind"
            )),
        }
    }

    fn validate_audience(&self) -> Result<(), &'static str> {
        if self
            .audience
            .as_ref()
            .is_some_and(|audience| audience.trim().is_empty())
        {
            return Err("audience must be a nonempty string");
        }
        if self.audience.is_some() && self.issues_credential() {
            return Err("audience cannot be combined with an issued credential");
        }
        Ok(())
    }

    /// The admin grant this mint asks for (ADMIN-API r5 section 2.1): refused when it is mixed with
    /// any other grant, spells an unknown scope, or names a verb the closed table does not declare.
    pub(crate) fn admin_grant(
        &self,
        has_plane_grants: bool,
    ) -> Result<Option<busbar_contract::records::AdminGrant>, String> {
        let Some(admin) = &self.admin else {
            return Ok(None);
        };
        if busbar_contract::authz::Scope::parse(&admin.scope).is_none() {
            return Err("admin.scope must be `read-only` or `full`".into());
        }
        let mixed = self.group.is_some()
            || self.parent.is_some()
            || self.audience.is_some()
            || self.issues_credential()
            || has_plane_grants;
        if mixed {
            return Err(
                "an `admin` key carries no other grant: no group, audience or plane grant, and no issued credential"
                    .into(),
            );
        }
        let verbs = admin.verbs.clone().unwrap_or_default();
        if let Some(unknown) = verbs
            .iter()
            .find(|verb| crate::admin_codec::verbs::named_rung(verb).is_none())
        {
            return Err(format!(
                "admin.verbs names `{unknown}`, which is not a verb of the closed verb table"
            ));
        }
        Ok(Some(busbar_contract::records::AdminGrant {
            scope: admin.scope.clone(),
            verbs,
        }))
    }
}

use busbar_kernel::governance::mint_policy::{MintRequest, DEFAULT_KEY_TTL_SECS};

#[cfg(test)]
#[path = "tests/parse_duration_secs_tests.rs"]
mod parse_duration_secs_tests;

#[cfg(test)]
#[path = "tests/governance_disabled_responses.rs"]
mod governance_disabled_responses;

const MAX_KEY_NAME_LEN: usize = 256;
const MAX_KEY_ID_LEN: usize = 64;

/// The metric labels core itself attaches to a key's series.
const CORE_METRIC_LABELS: &[&str] = &["key", "bucket", "tier"];

/// Every label name busbar attaches to metric series: core's own ([`CORE_METRIC_LABELS`]), then
/// each admitted plane's declared member-set and member label words (D287, `D_METRIC_LABEL` slots
/// `member_set_label` and `member_label`), each once, in plane order. Core spells no plane's word.
fn reserved_metric_labels() -> Vec<&'static str> {
    use busbar_contract::plane::metric_labels::{MEMBER_LABEL, MEMBER_SET_LABEL};
    let mut names: Vec<&'static str> = CORE_METRIC_LABELS.to_vec();
    for decl in busbar_kernel::plane_driver::registry::plane_decls() {
        for &(slot, word) in decl.metric_labels {
            if (slot == MEMBER_SET_LABEL || slot == MEMBER_LABEL) && !names.contains(&word) {
                names.push(word);
            }
        }
    }
    names
}

const MAX_LABEL_COUNT: usize = 16;
const MAX_LABEL_NAME_LEN: usize = 64;
const MAX_LABEL_VALUE_LEN: usize = 256;

fn validate_mint_labels(labels: &std::collections::BTreeMap<String, String>) -> Result<(), String> {
    if labels.len() > MAX_LABEL_COUNT {
        return Err(format!(
            "too many labels: {} (max {MAX_LABEL_COUNT})",
            labels.len()
        ));
    }
    let reserved = reserved_metric_labels();
    for (name, value) in labels {
        if reserved.contains(&name.as_str()) {
            return Err(format!(
                "label name '{name}' is reserved (busbar attaches it to metric series); \
                 reserved names are {reserved:?}"
            ));
        }
        if name.len() > MAX_LABEL_NAME_LEN {
            return Err(format!(
                "label name is {} chars; must be <= {MAX_LABEL_NAME_LEN}",
                name.len()
            ));
        }
        if !is_valid_label_name(name) {
            return Err(format!(
                "label name '{name}' is not a valid metric label name \
                 (must match ^[a-zA-Z_][a-zA-Z0-9_]*$)"
            ));
        }
        if value.len() > MAX_LABEL_VALUE_LEN {
            return Err(format!(
                "label '{name}' value is {} chars; must be <= {MAX_LABEL_VALUE_LEN}",
                value.len()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/validate_mint_labels_tests.rs"]
mod validate_mint_labels_tests;

fn is_valid_label_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c == '_' || c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(CONTENT_TYPE, busbar_contract::protocol::APPLICATION_JSON)],
        body.to_string(),
    )
        .into_response()
}

/// Project an [`AdminError`] onto the frozen v1 wire, NAMING the taxonomy CONDITION it came from.
/// This is the keys surface's ONLY error door, and it is the SAME `err_json` every other v1 handler
/// funnels through — so keys and non-keys emit the identical envelope, the identical `code` for the
/// same condition, and are seen by the identical drift machinery.
///
/// It replaces a SECOND vocabulary (`error_response(status, ERR_TYPE_*, msg)`), which re-derived the
/// frozen `code` enum from `*_error` tokens in a second place. That split made the keys responses
/// invisible to the OpenAPI projection and let the two banks drift; naming a `Cond`
/// here is what makes each keys emission observable to `contract::taxonomy` (design D route 2).
/// This enum names WHO IS REFUSING, so the ONE error door can also be the ONE audit door.
///
/// `POST /keys` wrote `key.create`/`applied` on success and NOTHING on any refusal
/// — the anti-sprawl cap 409 included — while `key.patch`/`key.delete`/
/// `key.rotate`/`key.revoke` each wrote `rejected` by hand at the arms someone remembered. A refused
/// mint is precisely the event a reviewer needs (someone tried to issue a credential and was
/// stopped), and it was the one event with no row.
///
/// The fix is not "add the missing calls": it is to make the refusal seam UNABLE to emit without a
/// decision. `key_err` now takes this, so every present and future refusal on the keys surface must
/// say whether it is a mutation (→ a `rejected` row, written here, once) or a read (→ nothing, since
/// a refused GET changed nothing). There is no third option and no way to skip the question.
#[derive(Clone, Copy)]
pub(crate) enum KeyAudit<'a> {
    /// A READ refusal. Nothing was mutated, so nothing is recorded.
    Read,
    /// A MUTATION refusal: records `(verb, resource)`/`rejected` for `actor`. `resource` is
    /// `key:<id>` where an id exists and [`KEY_RESOURCE_NONE`] on a mint that never got one.
    Mutation {
        verb: &'static str,
        resource: &'a str,
        actor: &'a str,
    },
}

pub(crate) const KEY_RESOURCE_NONE: &str = "key:-";

fn key_err(who: KeyAudit<'_>, e: &AdminError, cond: Cond) -> Response {
    record_key_refusal(who);
    crate::v1::json::err_json_cond(e, cond)
}

/// A mint's group auto-provision refusal. A `parent` no group of the tree answers is the declared
/// `invalid_tree`; any other refusal keeps its own reason.
fn mint_group_refusal(
    current: &busbar_kernel::state::App,
    parent: Option<&str>,
    error: busbar_kernel::config::transaction::TxnError,
) -> AdminError {
    use busbar_kernel::governance::group_provision::MAX_GROUP_NAME_LEN;
    let error = AdminError::from(error);
    let dangling = parent.is_some_and(|parent| {
        parent.len() <= MAX_GROUP_NAME_LEN && current.cost.group_named(parent).is_none()
    });
    if dangling && matches!(error, AdminError::Validation(_)) {
        error.declared(Cond::InvalidTree)
    } else {
        error
    }
}

fn record_key_refusal(who: KeyAudit<'_>) {
    if let KeyAudit::Mutation {
        verb,
        resource,
        actor,
    } = who
    {
        audit::AUDIT.record_by(verb, resource, audit::OUTCOME_REJECTED, actor);
    }
}

fn internal_error(op: &str, e: &busbar_kernel::governance::RecordStoreError) -> Response {
    diag_error!(ADMIN_STORE_OPERATION_FAILED, operation = op, error = %e, "admin store operation failed");
    crate::v1::json::err_json(&AdminError::Internal)
}

/// A key whose row was read but whose credential index or denylist the Store cannot answer: the
/// read is retryable (503, `unavailable`), never an internal error. Its credentials are not
/// guessed from a partial read.
fn index_unavailable(op: &str, e: &busbar_kernel::governance::RecordStoreError) -> Response {
    diag_error!(ADMIN_STORE_OPERATION_FAILED, operation = op, error = %e, "admin store operation failed");
    crate::v1::json::err_json(&AdminError::Unavailable(
        "the store could not read this key's credential index; retry".into(),
    ))
}

#[cfg(test)]
#[path = "tests/internal_error_tests.rs"]
mod internal_error_tests;

#[cfg(test)]
#[path = "tests/key_view_tests.rs"]
mod key_view_tests;

#[allow(clippy::result_large_err)]
fn parse_key_if_match(
    who: KeyAudit<'_>,
    headers: &axum::http::HeaderMap,
) -> Result<Option<String>, Response> {
    let Some(raw) = headers.get(axum::http::header::IF_MATCH) else {
        return Ok(None);
    };
    let s = raw.to_str().unwrap_or("").trim();
    if s == "*" {
        return Ok(None);
    }
    let bare = s.strip_prefix("W/").unwrap_or(s).trim_matches('"');
    if bare.len() == 16 && bare.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(Some(bare.to_string()))
    } else {
        Err(key_err(
            who,
            &AdminError::Validation(
                "malformed If-Match: expected the key's ETag (16 hex chars, quoted) or *".into(),
            ),
            Cond::MalformedIfMatch,
        ))
    }
}

/// The ETag basis member stating that a key holds no grant list at all (`allowed_scopes` is `None`).
const UNSCOPED: &str = "unscoped";

/// The grants `k` states, each kind under its plane's grant name `allowed_<root term>` (the kinds of
/// one plane share it, each item stated once, in the key's order), every plane alike, a plane's
/// member sets among them. A kind no loaded plane declares has no name to state.
fn stated_grants(k: &VirtualKey) -> std::collections::BTreeMap<String, Vec<&str>> {
    let mut by_field: std::collections::BTreeMap<String, Vec<&str>> =
        std::collections::BTreeMap::new();
    for s in k.allowed_scopes.iter().flatten() {
        // BYOK K1: the caller-credential kind is stated under its own one word.
        let field = if s.kind == CALLER_CREDENTIAL_KIND {
            Some(ALLOW_CALLER_CREDENTIAL.to_owned())
        } else {
            busbar_kernel::plane_grants::grant::grant_field(&s.kind)
        };
        let Some(field) = field else {
            continue;
        };
        let values = by_field.entry(field).or_default();
        if !values.contains(&s.value.as_str()) {
            values.push(s.value.as_str());
        }
    }
    by_field
}

/// The ETag hashes the STORED row, never the view (ADMIN-API-1.6 4.2): today's `key_meta` body
/// plus the stored fields 1.6 added, each omitted while it holds its default, so a key minted
/// under 1.5.5 keeps its ETag value. The derived and foreign fields (`etag`, `state`,
/// `revocation`, `credentials`, `last_used_at`) are never hashed, so a last-used flush or a
/// denylist sync cannot move it; a rename or a rotation does. `origin` is fixed at import and is
/// not hashed either, so a migrated key keeps the ETag it had.
fn etag_basis(k: &VirtualKey) -> Value {
    let mut meta = json!({
        "id": k.id,
        "name": k.name,
        "group": k.group,
        "enabled": k.enabled,
        "created_at": k.created_at,
        "labels": k.labels,
    });
    for (field, values) in stated_grants(k) {
        meta[field] = json!(values);
    }
    // A key that states no grant list at all is not the key scoped to nothing: the basis says so,
    // so the two never share an ETag. Never served (`key_meta` states it as `null` grants).
    if k.allowed_scopes.is_none() {
        meta[UNSCOPED] = json!(true);
    }
    let stored: [(&str, Option<Value>); 8] = [
        // The audience a key is bound to; omitted (never `null`) on a plain key.
        ("aud", k.aud.as_ref().map(|v| json!(v))),
        ("expires_at", k.expires_at.map(|v| json!(v))),
        ("deleted_at", k.deleted_at.map(|v| json!(v))),
        ("minted_by", k.minted_by.as_ref().map(|v| json!(v))),
        ("minted_via", k.idp_provider.as_ref().map(|v| json!(v))),
        ("idp_subject", k.idp_subject.as_ref().map(|v| json!(v))),
        ("binding_mode", k.binding_mode.as_ref().map(|v| json!(v))),
        (
            "admin",
            k.admin.as_ref().map(
                |g| json!({ "scope": g.scope, "verbs": g.verbs, "verbs_all": g.verbs.is_empty() }),
            ),
        ),
    ];
    for (field, value) in stored {
        if let Some(value) = value {
            meta[field] = value;
        }
    }
    if k.rotation_count > 0 || k.rotated_at.is_some() {
        meta["rotation"] = rotation_json(k);
    }
    meta
}

fn rotation_json(k: &VirtualKey) -> Value {
    json!({
        "generation": k.rotation_count.saturating_add(1).to_string(),
        "rotated_at": k.rotated_at,
        "count": k.rotation_count.to_string(),
    })
}

fn key_etag(k: &VirtualKey) -> String {
    busbar_contract::sha256_hex(etag_basis(k).to_string().as_bytes())[..16].to_string()
}

/// The key as every key response serves it: the stored row's fields, the ETag over that row, and
/// the nullable members present as `null` while unset. `state`, `revocation` and `credentials`
/// belong to [`key_view`], which reads what the row cannot say.
fn key_meta(k: &VirtualKey) -> Value {
    let mut meta = etag_basis(k);
    fill_grants(&mut meta, k);
    for field in [
        "expires_at",
        "deleted_at",
        "minted_by",
        "minted_via",
        "idp_subject",
        "binding_mode",
        "admin",
    ] {
        if meta.get(field).is_none() {
            meta[field] = Value::Null;
        }
    }
    meta["rotation"] = rotation_json(k);
    meta["origin"] = match &k.migrated_from {
        Some(from) => json!({ "migrated_from": from }),
        None => json!("created"),
    };
    meta["etag"] = json!(key_etag(k));
    meta
}

/// The view's grants: every grant field a loaded plane names (`allowed_<root term>`), each the key's
/// list of that grant, `[]` where a scoped key holds none of it, `null` on a key that states no grant
/// list at all. The basis's unscoped marker is not served.
fn fill_grants(meta: &mut Value, k: &VirtualKey) {
    if let Value::Object(fields) = meta {
        fields.remove(UNSCOPED);
    }
    for field in busbar_kernel::plane_grants::grant::grant_fields()
        .into_iter()
        .chain([ALLOW_CALLER_CREDENTIAL.to_owned()])
    {
        if meta.get(&field).is_none() {
            meta[field] = match k.allowed_scopes {
                Some(_) => json!([]),
                None => Value::Null,
            };
        }
    }
}

/// The shape an issued credential mints with (IF §12.8): the declaring auth plugin's D_ISSUED_SHAPE, read from
/// the kernel's `IssuedShapes`, never from the plugin's statement marks. No admitted plugin declaring `kind`
/// answers core's refusal text. Minting is unchanged: CSPRNG through `busbar_crypto`, every symbol after the
/// prefix with equal weight.
pub fn issued_shape(
    shapes: &busbar_kernel::issued::IssuedShapes,
    kind: &str,
) -> Result<busbar_contract::auth_calls::IssuedShape, String> {
    shapes
        .for_issuing(kind)
        .map(|s| busbar_contract::auth_calls::IssuedShape {
            id_prefix: s.id_prefix.to_string(),
            id_len: s.id_len,
            id_alphabet: s.id_alphabet.to_string(),
            secret_len: s.secret_len,
            secret_alphabet: s.secret_alphabet.to_string(),
        })
}

type Revocations = std::collections::BTreeMap<String, (String, u64)>;

async fn revocations_of(
    gov: &busbar_kernel::governance::GovState,
) -> busbar_kernel::governance::RecordStoreResult<Revocations> {
    Ok(gov
        .core_store()?
        .identity()
        .list_revocations()
        .await?
        .into_iter()
        .map(|r| (r.subject, (r.reason, r.at)))
        .collect())
}

/// `key_meta` plus what only the Store and the denylist know: the disposition, why and when a
/// revoked key was revoked, and the credential index (public ids; never a secret).
async fn key_view(
    gov: &busbar_kernel::governance::GovState,
    k: &VirtualKey,
    revocations: Option<&Revocations>,
) -> busbar_kernel::governance::RecordStoreResult<Value> {
    let owned;
    let revocations = match revocations {
        Some(held) => held,
        None => {
            owned = revocations_of(gov).await?;
            &owned
        }
    };
    let credentials = gov.core_store()?.identity().list_credentials(&k.id).await?;
    let mut meta = key_meta(k);
    meta["state"] = json!(key_state(k, gov, busbar_kernel::store::now()));
    meta["revocation"] = revocations.get(&k.id).map_or(
        Value::Null,
        |(reason, at)| json!({ "reason": reason, "at": at }),
    );
    meta["credentials"] = json!(credentials
        .iter()
        .filter(|c| c.revoked_at.is_none())
        .map(credential_json)
        .collect::<Vec<_>>());
    Ok(meta)
}

/// `key_view` for a handler that holds the app handle rather than the governance state.
async fn key_view_of(
    handle: &std::sync::Arc<busbar_kernel::state::AppHandle>,
    k: &VirtualKey,
) -> Result<Value, Box<Response>> {
    let Some(gov) = handle.load().governance.clone() else {
        return Ok(key_meta(k));
    };
    key_view(&gov, k, None)
        .await
        .map_err(|e| Box::new(internal_error("key_view", &e)))
}

/// The one spelling of "every item of this kind" in a grant is `["*"]` (GRANT-SCOPE rule 3): `*`
/// is legal only as the sole member of one kind's list, and no item of any kind is named `*`.
/// `plane` is every grant field's (`allowed_<root term>`) lifted scopes, every plane alike.
fn wildcard_refusal(plane: Option<&[busbar_contract::records::ScopeRef]>) -> Option<String> {
    let mut by_kind: std::collections::BTreeMap<&str, Vec<&str>> =
        std::collections::BTreeMap::new();
    for scope in plane.into_iter().flatten() {
        by_kind
            .entry(scope.kind.as_str())
            .or_default()
            .push(scope.value.as_str());
    }
    by_kind
        .values()
        .any(|list| list.len() > 1 && list.contains(&"*"))
        .then(|| {
            "`*` stands alone: `[\"*\"]` grants every item of one kind, and no item is named `*`"
                .to_string()
        })
}

/// BYOK K4: the refusal of a caller-credential grant naming no Caller-source member set of `live`
/// (the running configuration's, [`live_caller_sets`]): each name is such a set or `*`, else the mint
/// or PATCH is refused with BUSBAR-3188 naming it. Only names are written, never a value. A plane
/// grant is not judged here.
fn caller_grant_refusal(
    live: &[&str],
    plane: Option<&[busbar_contract::records::ScopeRef]>,
) -> Option<String> {
    let unknown = plane.into_iter().flatten().find(|scope| {
        scope.kind == CALLER_CREDENTIAL_KIND
            && scope.value != busbar_kernel::plane_grants::grant::ALL_ITEMS
            && !live.contains(&scope.value.as_str())
    })?;
    Some(
        busbar_kernel::diagnostics::KEY_CALLER_GRANT_UNKNOWN
            .coded(format_args!(
                "`{ALLOW_CALLER_CREDENTIAL}` names `{}`, which is no member set of the running \
                 configuration whose members are `upstream_credentials: passthrough`; name such a \
                 set, or `*`",
                unknown.value
            ))
            .to_string(),
    )
}

/// KC2 tail (designer 2A-sec 15:44 K5, 19:43): what a refused mint or PATCH row states of the caller-credential
/// grant it asked for: the grant's word only (`{"asked": ["allow_caller_credential"]}`), never a set name; `None`
/// when the body asked none.
fn refused_grant_asked(plane: Option<&[busbar_contract::records::ScopeRef]>) -> Option<Value> {
    plane?
        .iter()
        .any(|scope| scope.kind == CALLER_CREDENTIAL_KIND)
        .then(|| json!({ "asked": [ALLOW_CALLER_CREDENTIAL] }))
}

/// [`key_err`] for a refused mint or PATCH that asked a grant (KC2 tail): its one `rejected` row states `asked`
/// ([`refused_grant_asked`]); with nothing asked it is [`key_err`]'s row.
fn key_grant_err(who: KeyAudit<'_>, asked: Option<&Value>, e: &AdminError, cond: Cond) -> Response {
    match (who, asked) {
        (
            KeyAudit::Mutation {
                verb,
                resource,
                actor,
            },
            Some(asked),
        ) => {
            audit::AUDIT.record_row(busbar_kernel::audit::auditlog::AuditRowInput {
                action: verb.to_string(),
                resource: resource.to_string(),
                outcome: audit::OUTCOME_REJECTED.to_string(),
                principal: actor.to_string(),
                data: grant_audit_data(asked),
                ..Default::default()
            });
            crate::v1::json::err_json_cond(e, cond)
        }
        _ => key_err(who, e, cond),
    }
}

/// The running configuration's Caller-source member sets, every seat alike: the names a key's
/// `allow_caller_credential` may state (BYOK K4).
fn live_caller_sets(app: &busbar_kernel::state::App) -> Vec<&str> {
    let mut sets: Vec<&str> = Vec::new();
    for seat in app.port_seats.iter() {
        for set in seat.request_routes.caller_source_sets() {
            if !sets.contains(&set) {
                sets.push(set);
            }
        }
    }
    sets
}

pub(crate) fn lift_plane_grants(
    body: Value,
) -> Option<(Value, Option<Vec<busbar_contract::records::ScopeRef>>)> {
    let Value::Object(mut fields) = body else {
        return Some((body, None));
    };
    let grant_fields: Vec<(String, Vec<String>)> = fields
        .keys()
        .filter_map(|field| {
            busbar_kernel::governance::plane_grant_kinds(field).map(|kinds| (field.clone(), kinds))
        })
        .collect();
    let mut plane: Option<Vec<busbar_contract::records::ScopeRef>> = None;
    // BYOK K1: the caller-credential grant, the role binding's own word, lifted by this same lift
    // into the one kind the reach check judges a Caller-source set by. `null` states nothing.
    if let Some(value) = fields.remove(ALLOW_CALLER_CREDENTIAL) {
        if !value.is_null() {
            let list = plane.get_or_insert_with(Vec::new);
            for name in value.as_array()? {
                list.push(busbar_contract::records::ScopeRef {
                    kind: CALLER_CREDENTIAL_KIND.to_owned(),
                    value: name.as_str()?.to_string(),
                });
            }
        }
    }
    for (field, kinds) in grant_fields {
        let value = fields.remove(&field)?;
        // J-K1: core's own field name is the reserved grant kind's only source; a plane term naming it is refused.
        if kinds.iter().any(|kind| kind == CALLER_CREDENTIAL_KIND) {
            return None;
        }
        if !kinds
            .iter()
            .all(|kind| busbar_kernel::governance::plane_declares_kind(kind))
        {
            return None;
        }
        if value.is_null() {
            continue;
        }
        let names = value.as_array()?;
        let list = plane.get_or_insert_with(Vec::new);
        for kind in &kinds {
            for name in names {
                list.push(busbar_contract::records::ScopeRef {
                    kind: kind.clone(),
                    value: name.as_str()?.to_string(),
                });
            }
        }
    }
    // One canonical order (kind, then item), whatever order the body stated them in: two mints of
    // the same scopes store the same bytes, hash to the same ETag and admit alike.
    if let Some(list) = plane.as_mut() {
        list.sort_by(|a, b| {
            (a.kind.as_str(), a.value.as_str()).cmp(&(b.kind.as_str(), b.value.as_str()))
        });
        // KC4: one entry per (kind, item), as every view shows it.
        list.dedup_by(|a, b| a.kind == b.kind && a.value == b.value);
    }
    Some((Value::Object(fields), plane))
}

/// A key's state at `now`: the caller's one reading, so the revoked check and the expiry compare
/// the same instant, and a list of keys is judged at one instant.
fn key_state(k: &VirtualKey, gov: &busbar_kernel::governance::GovState, now: u64) -> &'static str {
    disposition(k, gov.is_revoked_at(&k.id, now), now)
}

/// The one derived disposition of a key row: tombstoned, then revoked, then expired (its own
/// `expires_at` has passed), then disabled, else active.
fn disposition(k: &VirtualKey, revoked: bool, now: u64) -> &'static str {
    if k.deleted_at.is_some() {
        "tombstoned"
    } else if revoked {
        "revoked"
    } else if k.expires_at.is_some_and(|at| now >= at) {
        "expired"
    } else if !k.enabled {
        "disabled"
    } else {
        "active"
    }
}

/// The `GET /keys` filters ADMIN-API-1.6 4.2 adds to `enabled`, `prefix` and `group`.
#[derive(Default)]
struct KeyFilter {
    state: Option<String>,
    labels: Vec<(String, String)>,
    expires_before: Option<u64>,
    grant: Option<(String, String)>,
    admin: Option<bool>,
    minted_via: Option<String>,
}

impl KeyFilter {
    /// Reads the repeated query pairs; `label` repeats and ANDs, every other name's last value
    /// wins. The error is the 400 text.
    fn parse(pairs: &[(String, String)]) -> Result<Self, String> {
        let mut filter = Self::default();
        for (name, value) in pairs {
            match name.as_str() {
                "state" => {
                    if !matches!(
                        value.as_str(),
                        "active" | "disabled" | "revoked" | "expired" | "tombstoned"
                    ) {
                        return Err(
                            "invalid `state` filter: expected active|disabled|revoked|expired|tombstoned"
                                .into(),
                        );
                    }
                    filter.state = Some(value.clone());
                }
                "label" => match value.split_once(':') {
                    Some((key, val)) if !key.is_empty() => {
                        filter.labels.push((key.into(), val.into()));
                    }
                    _ => return Err("invalid `label` filter: expected <key>:<value>".into()),
                },
                "expires_before" => {
                    filter.expires_before = Some(value.parse::<u64>().map_err(|_| {
                        "invalid `expires_before` filter: expected unix seconds".to_string()
                    })?);
                }
                "grant" => match value.split_once(':') {
                    Some((kind, name)) if !kind.is_empty() && !name.is_empty() => {
                        filter.grant = Some((kind.into(), name.into()));
                    }
                    _ => return Err("invalid `grant` filter: expected <kind>:<value>".into()),
                },
                "admin" => {
                    filter.admin =
                        Some(value.parse::<bool>().map_err(|_| {
                            "invalid `admin` filter: expected true|false".to_string()
                        })?);
                }
                "minted_via" => filter.minted_via = Some(value.clone()),
                _ => {}
            }
        }
        Ok(filter)
    }

    /// Whether a key in `state` passes. A tombstoned key is listed only on request: `include`
    /// or `state=tombstoned`.
    fn admits(&self, k: &VirtualKey, state: &str, include_tombstoned: bool) -> bool {
        (include_tombstoned
            || self.state.as_deref() == Some("tombstoned")
            || k.deleted_at.is_none())
            && self.state.as_deref().is_none_or(|s| s == state)
            && self
                .labels
                .iter()
                .all(|(key, val)| k.labels.get(key).is_some_and(|v| v == val))
            && self
                .expires_before
                .is_none_or(|before| k.expires_at.is_some_and(|at| at < before))
            && self.grant.as_ref().is_none_or(|(kind, value)| {
                // Listed exactly when the one Approve judgement says the key reaches it.
                busbar_kernel::plane_grants::grant::Grants::of(k).permits(kind, value)
            })
            && self.admin.is_none_or(|want| k.admin.is_some() == want)
            && self
                .minted_via
                .as_deref()
                .is_none_or(|via| k.idp_provider.as_deref() == Some(via))
    }
}

/// One entry of `credentials[]`: the public handle and where it sits, never a secret.
fn credential_json(c: &busbar_contract::records::CredentialMeta) -> Value {
    json!({
        "public_id": c.public_id,
        "kind": c.kind,
        "slot": c.slot,
        "created_at": c.created_at,
    })
}

fn disabled_write(who: KeyAudit<'_>) -> Response {
    key_err(
        who,
        &AdminError::Conflict(
            "governance is not enabled on this server; enable `governance:` in config.yaml to \
             manage virtual keys"
                .into(),
        ),
        Cond::GovernanceOff,
    )
}

fn disabled_empty_list() -> Response {
    json_response(
        StatusCode::OK,
        json!({ "items": [], "next_cursor": serde_json::Value::Null }),
    )
}

fn disabled_read() -> Response {
    key_err(
        KeyAudit::Read,
        &AdminError::not_found_because("key", "governance is not enabled on this server"),
        Cond::GovernanceOff,
    )
}

fn reject_overlong_id(who: KeyAudit<'_>, id: &str) -> Option<Response> {
    if id.len() > MAX_KEY_ID_LEN {
        Some(key_err(
            who,
            &AdminError::Validation("id must be <= 64 characters".into()),
            Cond::Overlong,
        ))
    } else {
        None
    }
}

#[cfg(test)]
#[path = "tests/reject_overlong_id_tests.rs"]
mod reject_overlong_id_tests;

fn join_error(op: &str, e: &tokio::task::JoinError) -> Response {
    diag_error!(ADMIN_STORE_TASK_JOIN_FAILED, operation = op, error = %e, "admin store task failed to join");
    crate::v1::json::err_json(&AdminError::Internal)
}

const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// The mint's or rotate's `Idempotency-Key`, judged by THE ONE predicate
/// ([`crate::valid_idempotency_key`]) before anything is done. A header that is present but
/// malformed (empty, not ASCII, outside the alphabet or over 128) is refused: ignoring it would
/// run the credential effect unbound, so the caller's retry would mint or rotate a second time.
#[allow(clippy::result_large_err)]
fn key_idempotency_header(
    who: KeyAudit<'_>,
    headers: &axum::http::HeaderMap,
) -> Result<Option<String>, Response> {
    let Some(raw) = headers.get(IDEMPOTENCY_KEY_HEADER) else {
        return Ok(None);
    };
    match raw.to_str() {
        Ok(key) if crate::valid_idempotency_key(key) => Ok(Some(key.to_string())),
        _ => Err(key_err(
            who,
            &AdminError::Validation(
                "Idempotency-Key must be 1 to 128 characters of A-Z a-z 0-9 . _ : -; nothing was done"
                    .into(),
            ),
            Cond::MalformedIdempotencyKey,
        )),
    }
}

/// Idempotency-Key replays of a mint or rotate. The answer carries the once-shown token, so it
/// is held only as the exact response bytes in wiped custody: eviction, replacement, expiry and
/// drop wipe it, and a replay writes those bytes verbatim (DES-359 r3 L6).
pub type KeyReplayCache = crate::idempotency::IdempotencyCache<SecureVec>;

/// The one credential a mint issued beside the token, as its answer shows it once.
pub(crate) struct IssuedAnswer<'s> {
    pub(crate) kind: &'s str,
    pub(crate) public_id: &'s str,
    pub(crate) secret: &'s str,
}

/// A mint or rotate answer, WRITTEN STRAIGHT INTO CUSTODY (#436): `view` (the key's fields, no
/// secret in it) as JSON, then `token` and, for a mint that issued a credential, `issued`, each
/// secret escaped by [`push_json_string`] into the same wiped buffer. No `Value` tree, `String` or
/// encoder temporary ever holds a secret, so nothing is freed in the clear. `None` only when `view`
/// is not an object or the memory cannot be had. The view is a serde_json tree, so serde_json writes
/// it, as [`json_response`] writes every other key answer: under `arbitrary_precision` only
/// serde_json knows its own number token, and any other writer spells a number as a marker map.
pub(crate) fn secret_key_answer(
    view: &Value,
    token: &str,
    issued: Option<IssuedAnswer<'_>>,
) -> Option<SecureVec> {
    fn put(out: &mut SecureVec, bytes: &[u8]) -> Option<()> {
        out.extend(bytes).ok()
    }
    let mut out = SecureVec::new();
    serde_json::to_writer(&mut out, view).ok()?;
    if out.as_slice().first() != Some(&b'{') || out.as_slice().last() != Some(&b'}') {
        return None;
    }
    out.truncate(out.len() - 1);
    if out.as_slice() != b"{" {
        put(&mut out, b",")?;
    }
    put(&mut out, b"\"token\":")?;
    push_json_string(&mut out, token).ok()?;
    if let Some(issued) = issued {
        put(&mut out, b",\"issued\":[{\"kind\":")?;
        busbar_contract::json::to_writer(&mut out, issued.kind).ok()?;
        put(&mut out, b",\"public_id\":")?;
        busbar_contract::json::to_writer(&mut out, issued.public_id).ok()?;
        put(&mut out, b",\"secret\":")?;
        push_json_string(&mut out, issued.secret).ok()?;
        put(&mut out, b"}]")?;
    }
    put(&mut out, b"}")?;
    Some(out)
}

/// A key answer as the response body, its bytes in custody of their own: the body owns a wiped
/// copy, so the bytes the caller is sent are wiped when the response is done with them. No
/// re-parse and no `Value` tree.
pub(crate) fn answer_response(status: StatusCode, answer: &SecureVec) -> Response {
    (
        status,
        [(CONTENT_TYPE, busbar_contract::protocol::APPLICATION_JSON)],
        Bytes::from_owner(answer.clone()),
    )
        .into_response()
}

/// Marks a mint or rotate answered from this node's replay slot: the original request performed
/// and audited the operation (even when its caller went away), so the replay records no row.
#[derive(Clone, Copy)]
pub(crate) struct ReplayedKeyAnswer;

/// Answer a mint or rotate again from its replay slot: the same bytes, marked replayed.
fn replayed_key_answer(status: StatusCode, answer: &SecureVec) -> Response {
    let mut response = answer_response(status, answer);
    response.extensions_mut().insert(ReplayedKeyAnswer);
    response
}

/// Answer a mint or rotate: the reserved replay slot keeps the answer in custody and the caller
/// is sent the same bytes.
pub(crate) fn commit_key_answer(
    reservation: Option<crate::idempotency::Reservation<'_, SecureVec>>,
    status: StatusCode,
    answer: SecureVec,
) -> Response {
    let response = answer_response(status, &answer);
    if let Some(reservation) = reservation {
        reservation.commit(answer, busbar_kernel::store::now());
    }
    response
}

async fn complete_key_mutation(
    op: &'static str,
    mutation: impl std::future::Future<Output = Response> + Send + 'static,
) -> Response {
    let context = busbar_kernel::auth::effect::current();
    let audit_request = busbar_kernel::audit::auditlog::current_request();
    // The spawned future does not inherit the admin request's async-locals: carry its request id and
    // correlation across, so the refusal envelope, its `X-Request-Id` and the audit row all name
    // the one request id the admin unit minted (a refused key write answered its own fallback id).
    let request_id = busbar_kernel::admin::gate::request_id_in_scope();
    let correlation = busbar_kernel::admin::gate::correlation_in_scope();
    let mutation = async move {
        let correlated = async move {
            match correlation {
                Some(correlation) => {
                    busbar_kernel::admin::gate::with_correlation(correlation, mutation).await
                }
                None => mutation.await,
            }
        };
        match request_id {
            Some(id) => busbar_kernel::admin::gate::with_request_id(id, correlated).await,
            None => correlated.await,
        }
    };
    match tokio::spawn(busbar_kernel::audit::auditlog::scope_request(
        audit_request,
        busbar_kernel::auth::effect::scope(context, mutation),
    ))
    .await
    {
        Ok(response) => response,
        Err(error) => join_error(op, &error),
    }
}

async fn admit_key_effect(
    handle: &std::sync::Arc<busbar_kernel::state::AppHandle>,
    who: KeyAudit<'_>,
) -> Result<busbar_kernel::auth::effect::PinnedEffect, Box<Response>> {
    let context = busbar_kernel::auth::effect::current();
    match busbar_kernel::auth::effect::PinnedEffect::admit(handle, context).await {
        Ok(effect) => Ok(effect),
        Err(error) => {
            record_key_refusal(who);
            Err(Box::new(crate::v1::json::err_json(&AdminError::from(
                error,
            ))))
        }
    }
}

async fn start_key_effect(
    handle: &std::sync::Arc<busbar_kernel::state::AppHandle>,
    effect: &busbar_kernel::auth::effect::PinnedEffect,
) -> Option<busbar_kernel::auth::effect::Completion> {
    effect.start(handle).await.ok()
}

fn key_effect_forbidden(who: KeyAudit<'_>) -> Response {
    record_key_refusal(who);
    crate::v1::json::err_json(&AdminError::Forbidden {
        needed: busbar_contract::authz::Scope::Full,
    })
}

async fn claim_in_store(
    store: busbar_kernel::persistence::scoped::ScopedStore,
    key: (String, String),
    fingerprint: [u8; 32],
) -> Result<Result<Claim, Refused>, crate::idempotency::BindingMismatch> {
    // The replay window is the store's clock, shared by every node (DES-345 §1), never this node's.
    let now = match durable::store_now(&store).await {
        Ok(now) => now,
        Err(refused) => return Ok(Err(refused)),
    };
    durable::claim_bound(&store, &key, fingerprint, now).await
}

async fn settle_in_store(
    store: busbar_kernel::persistence::scoped::ScopedStore,
    claim: Option<Claim>,
    settled: Settled,
) {
    let Some(claim) = claim else {
        return;
    };
    let outcome = match durable::store_now(&store).await {
        Ok(now) => durable::settle(&store, &claim, now, &settled).await,
        Err(why) => Err(format!("{why:?}")),
    };
    if let Err(why) = outcome {
        diag_error!(ADMIN_STORE_OPERATION_FAILED, operation = "idempotency.settle", error = %why, "the store did not keep an Idempotency-Key's outcome; a retry is refused as in flight until the claim lapses");
    }
}

fn replay_store(
    gov: &busbar_kernel::governance::GovState,
) -> busbar_kernel::governance::RecordStoreResult<busbar_kernel::persistence::scoped::ScopedStore> {
    durable::scoped_store(gov.core_store_handle()?).map_err(|error| {
        busbar_kernel::governance::RecordStoreError::from(format!("admin replay scope: {error:?}"))
    })
}

fn applied_mutation(operation: &str, resource: &str) -> Response {
    json_response(
        StatusCode::CONFLICT,
        json!({
            "error": busbar_kernel::admin::gate::error_object("mutation_applied", None, "The mutation committed; cache reconciliation is incomplete", &busbar_contract::json::json!({}), &busbar_kernel::admin::gate::current_request_id()),
            "effect": "applied", "operation": operation, "resource": resource,
            "recovery": if operation == "key.rotate" { "rotate_with_new_action" } else { "reread_resource" },
            "credential_recoverable": false
        }),
    )
}

fn idempotency_mismatch(who: KeyAudit<'_>) -> Response {
    record_key_refusal(who);
    json_response(
        StatusCode::CONFLICT,
        json!({
            "error": busbar_kernel::admin::gate::error_object("idempotency_mismatch", None, "Idempotency-Key is bound to different exact request bytes", &busbar_contract::json::json!({}), &busbar_kernel::admin::gate::current_request_id()),
            "effect": "not_applied"
        }),
    )
}

fn claim_refused(who: KeyAudit<'_>, refused: Refused) -> Response {
    let ran = match refused {
        Refused::InFlight | Refused::Retained(_) => {
            return key_err(
                who,
                &AdminError::Conflict(
                    "a request with this Idempotency-Key is already in flight".into(),
                ),
                Cond::IdempotencyInFlight,
            )
        }
        Refused::Unavailable(why) => {
            diag_error!(ADMIN_STORE_OPERATION_FAILED, operation = "idempotency.claim", error = %why, "admin store operation failed");
            record_key_refusal(who);
            return crate::v1::json::err_json(&AdminError::Unavailable(
                "the store could not record this Idempotency-Key; nothing was done".into(),
            ));
        }
        Refused::Applied(what) => {
            let operation = match who {
                KeyAudit::Mutation { verb, .. } => verb,
                KeyAudit::Read => "key",
            };
            return json_response(
                StatusCode::CONFLICT,
                json!({
                    "error": busbar_kernel::admin::gate::error_object("mutation_applied", None, "The earlier mutation committed; its once-shown secret cannot be replayed here", &busbar_contract::json::json!({}), &busbar_kernel::admin::gate::current_request_id()),
                    "effect": "applied", "operation": operation, "resource": what,
                    "recovery": if operation == "key.rotate" { "rotate_with_new_action" } else { "reread_resource" },
                    "credential_recoverable": false
                }),
            );
        }
        Refused::Answer(_) => "an earlier request".to_string(),
    };
    key_err(
        who,
        &AdminError::Conflict(format!(
            "a request with this Idempotency-Key already ran ({ran}); its once-shown secret is not \
             kept, so it cannot be replayed here"
        )),
        Cond::IdempotencyInFlight,
    )
}

const UNBOUND_BUCKET_LABEL: &str = "(no group)";

async fn check_key_cap(
    gov: &busbar_kernel::governance::GovState,
    cap: usize,
    group: Option<&str>,
    exclude_id: Option<&str>,
) -> busbar_kernel::governance::RecordStoreResult<Option<(String, usize)>> {
    if cap == 0 {
        return Ok(None);
    }
    let keys = gov.all_keys_async().await?;
    // One reading for the whole count, taken after the read above: every key is judged at it.
    let now = busbar_kernel::store::now();
    Ok(check_key_cap_for_keys(
        &keys,
        cap,
        group,
        exclude_id,
        |id| gov.is_revoked_at(id, now),
    ))
}

fn check_key_cap_for_keys(
    keys: &[VirtualKey],
    cap: usize,
    group: Option<&str>,
    exclude_id: Option<&str>,
    is_revoked: impl Fn(&str) -> bool,
) -> Option<(String, usize)> {
    if cap == 0 {
        return None;
    }
    let n = keys
        .iter()
        .filter(|k| k.group.as_deref() == group)
        .filter(|k| Some(k.id.as_str()) != exclude_id)
        .filter(|k| {
            k.group
                .as_deref()
                .map(|g| !g.starts_with(busbar_kernel::governance::SELF_KEY_GROUP_PREFIX))
                .unwrap_or(true)
        })
        .filter(|k| k.enabled && !is_revoked(&k.id))
        .count();
    if n >= cap {
        return Some((group.unwrap_or(UNBOUND_BUCKET_LABEL).to_string(), n));
    }
    None
}

pub(crate) async fn create_key(
    axum::extract::State(handle): axum::extract::State<
        std::sync::Arc<busbar_kernel::state::AppHandle>,
    >,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,

    axum::Extension(replays): axum::Extension<std::sync::Arc<KeyReplayCache>>,
    minter: Option<axum::Extension<busbar_kernel::auth::AdminWhoSlot>>,
    body: Bytes,
) -> Response {
    complete_key_mutation(
        "create_key",
        create_key_owned(
            handle,
            principal,
            headers,
            replays,
            minter.map(|m| m.0),
            body,
        ),
    )
    .await
}

async fn create_key_owned(
    handle: std::sync::Arc<busbar_kernel::state::AppHandle>,
    principal: busbar_kernel::auth::AuthPrincipal,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    replays: std::sync::Arc<KeyReplayCache>,
    minter: Option<busbar_kernel::auth::AdminWhoSlot>,
    body: Bytes,
) -> Response {
    let app = handle.load();
    let actor = principal.actor_id().to_string();

    let who = KeyAudit::Mutation {
        verb: "key.create",
        resource: KEY_RESOURCE_NONE,
        actor: &actor,
    };

    let idem_key = match key_idempotency_header(who, &headers) {
        Ok(key) => key,
        Err(response) => return response,
    };

    let idem_ckey: Option<(String, String)> = idem_key
        .as_ref()
        .map(|k| (actor.clone(), crate::idempotency::create_replay_key(k)));
    let fingerprint = busbar_contract::digest::sha256(&body);
    let mut idem_reservation: Option<crate::idempotency::Reservation<'_, SecureVec>> = None;
    if let Some(ref ck) = idem_ckey {
        match replays.probe_bound(ck.clone(), fingerprint, busbar_kernel::store::now()) {
            Ok(Probe::NoKey) => {}

            Ok(Probe::Replay(cached)) => return replayed_key_answer(StatusCode::CREATED, &cached),

            Ok(Probe::InFlight) => {
                return key_err(
                    who,
                    &AdminError::Conflict(
                        "a request with this Idempotency-Key is already in flight".into(),
                    ),
                    Cond::IdempotencyInFlight,
                );
            }

            Ok(Probe::Reserved(r)) => idem_reservation = Some(r),
            Err(crate::idempotency::BindingMismatch) => return idempotency_mismatch(who),
        }
    }
    let Some(gov) = &app.governance else {
        return disabled_write(who);
    };
    // UD-09: with no `store:` a minted key would be kept nowhere past this process.
    if gov.is_storeless() {
        return key_err(
            who,
            &AdminError::Conflict(
                busbar_kernel::persistence::unpersisted::STORELESS_REFUSAL.into(),
            ),
            Cond::GovernanceOff,
        );
    }

    let parsed = busbar_kernel::json::parse::<Value>(&body)
        .ok()
        .and_then(lift_plane_grants)
        .and_then(|(rest, plane)| {
            serde_json::from_value::<CreateKeyReq>(rest)
                .ok()
                .map(|req| (req, plane))
        });
    let (req, mut plane_scopes) = match parsed {
        Some(req) => req,
        None => {
            diag_debug!(
                ADMIN_CREATEKEY_MALFORMED_BODY,
                "create_key: {}",
                busbar_kernel::json::parse_err_log(body.len())
            );
            return key_err(
                who,
                &AdminError::Validation("invalid JSON".into()),
                Cond::MalformedBody,
            );
        }
    };

    if let Err(message) = req.validate_audience() {
        return key_err(
            who,
            &AdminError::Validation(message.into()),
            Cond::MalformedBody,
        );
    }

    if let Some(message) = wildcard_refusal(plane_scopes.as_deref()) {
        return key_err(who, &AdminError::Validation(message), Cond::MalformedBody);
    }
    // The issued credential this mint asks for: the kind and shape an admitted auth plugin declares.
    let issued = match req.issued_kind(app.auth.issued_shapes()) {
        Ok(issued) => issued,
        Err(message) => {
            return key_err(who, &AdminError::Validation(message), Cond::MalformedBody);
        }
    };

    let admin_grant = match req.admin_grant(plane_scopes.as_ref().is_some_and(|p| !p.is_empty())) {
        Ok(grant) => grant,
        Err(message) => {
            return key_err(who, &AdminError::Validation(message), Cond::MalformedBody);
        }
    };
    if admin_grant.is_some() {
        let caller = crate::v1::json::whoami_of(&app, minter, &headers).await;
        let full = caller
            .as_ref()
            .is_some_and(|c| busbar_kernel::auth::effect::full_operator(&c.door));
        if !full {
            return key_effect_forbidden(who);
        }
        plane_scopes = Some(Vec::new());
    }
    deny_by_default(&mut plane_scopes);

    if req.name.len() > MAX_KEY_NAME_LEN {
        return key_err(
            who,
            &AdminError::Validation("name must be <= 256 characters".into()),
            Cond::Overlong,
        );
    }

    if let Err(msg) = validate_mint_labels(&req.labels) {
        return key_err(who, &AdminError::Validation(msg), Cond::InvalidLabels);
    }

    if !gov.signing_enabled() {
        return key_err(
            who,
            &AdminError::Conflict(
                "signed-token minting is unavailable: no signing key is configured (set \
             auth.signing_key - busbar no longer auto-generates one; run \
             `busbar --generate-signing-key`)"
                    .into(),
            ),
            Cond::NoSigningKey,
        );
    }

    if issued.is_some() && !gov.at_rest_enabled() {
        return key_err(
            who,
            &AdminError::Conflict(busbar_kernel::governance::at_rest::NO_KEY_REFUSAL.to_string()),
            Cond::NoSigningKey,
        );
    }

    let now = busbar_kernel::store::now();
    let (exp, explicit) = match (req.expires_in.as_deref(), req.expires_at) {
        (Some(_), Some(_)) => {
            return key_err(
                who,
                &AdminError::Validation(
                    "expires_in and expires_at are mutually exclusive; set at most one".into(),
                ),
                Cond::KeyExpiryFields,
            );
        }
        (Some(dur), None) => match parse_duration_secs(dur) {
            Ok(secs) => (now.saturating_add(secs), true),
            Err(msg) => return key_err(who, &AdminError::Validation(msg), Cond::KeyExpiryFields),
        },
        (None, Some(at)) => {
            if at <= now {
                return key_err(
                    who,
                    &AdminError::Validation("expires_at is in the past".into()),
                    Cond::KeyExpiryFields,
                );
            }
            (at, true)
        }
        (None, None) => (now.saturating_add(DEFAULT_KEY_TTL_SECS), false),
    };

    let requested_ttl = exp.saturating_sub(now);
    let caller_roles: &[String] = principal.0.as_ref().map_or(&[], |p| p.roles.as_slice());

    let requested_binding_mode = busbar_kernel::governance::SELF_KEY_BINDING_MODE_APP;

    let mint_req = MintRequest::new(
        caller_roles,
        plane_scopes.as_deref(),
        requested_ttl,
        explicit,
        Some(requested_binding_mode),
    );
    // KC2 tail: a refusal of this grant names it, by its word only.
    let asked = refused_grant_asked(plane_scopes.as_deref());
    let exp = match app.mint_policy.check_mint(&mint_req) {
        Ok(ttl) => now.saturating_add(ttl),
        Err(msg) => {
            return key_grant_err(
                who,
                asked.as_ref(),
                &AdminError::Validation(msg),
                Cond::KeyExpiryFields,
            )
        }
    };
    // KC1: the 3188 check runs AFTER the ceiling: a capped minter never learns live set names from which refusal
    // it gets.
    if let Some(message) = caller_grant_refusal(&live_caller_sets(&app), plane_scopes.as_deref()) {
        return key_grant_err(
            who,
            asked.as_ref(),
            &AdminError::Validation(message),
            Cond::MalformedBody,
        );
    }

    if req.group.is_none() && req.parent.is_some() {
        return key_err(
            who,
            &AdminError::Validation(
                "`parent` was given without `group`; `parent` names the group to auto-provision \
             `group` under, so `group` is required with it"
                    .into(),
            ),
            Cond::ParentWithoutGroup,
        );
    }

    enum MintOutcome {
        Applied {
            key_id: String,
        },
        TokenOnly(Box<(busbar_kernel::governance::VirtualKey, Secret<String>)>),
        Issued(
            Box<(
                busbar_kernel::governance::VirtualKey,
                Secret<String>,
                String,
                Secret<String>,
            )>,
        ),
        AtCap {
            group: String,
            n: usize,
            cap: usize,
        },
    }

    // KC2: the grants this mint states, for every row that records it (the Applied path included).
    let minted_grants = grant_view(&VirtualKey {
        allowed_scopes: plane_scopes.clone(),
        ..Default::default()
    });
    let spec = NewKeySpec {
        name: req.name,
        plane_scopes,
        group: req.group.clone(),
        labels: req.labels,
        minted_by: Some(actor.clone()),
        binding_mode: Some(requested_binding_mode.to_string()),
        admin: admin_grant,
    };

    let audience = req.audience;
    let issued_kind = issued.as_ref().map(|(kind, _)| kind.clone());
    let want_group = req.group.clone();
    let want_parent = req.parent.clone();
    let gov = gov.clone();
    let txn_actor = actor.clone();

    let replay_store = match replay_store(&gov) {
        Ok(store) => store,
        Err(error) => return internal_error("idempotency.scope", &error),
    };
    let claim = match idem_reservation.as_ref() {
        Some(r) => match claim_in_store(replay_store.clone(), r.key().clone(), fingerprint).await {
            Ok(Ok(claim)) => Some(claim),
            Ok(Err(refused)) => return claim_refused(who, refused),
            Err(crate::idempotency::BindingMismatch) => return idempotency_mismatch(who),
        },
        None => None,
    };

    if let Some(r) = idem_reservation.as_mut() {
        r.in_flight();
    }
    let res = crate::v1::json::config_transaction(&handle, move |txn| {
        let current = txn.app();







        let provisioned = match want_group.as_deref() {
            Some(group) => {
                crate::v1::json::plan_mint_group(
                    current,
                    group,
                    want_parent.as_deref(),
                    &txn_actor,
                )
                .map_err(|error| mint_group_refusal(current, want_parent.as_deref(), error))?
            }
            None => None,
        };


        let cap = current.max_keys_per_principal;



        let cap_group = spec.group.clone();
        let did_provision = provisioned.is_some();







        let provision_names = provisioned.as_ref().map(|_| {
            (
                want_group.clone().unwrap_or_default(),
                want_parent.clone().unwrap_or_default(),
                txn_actor.clone(),
            )
        });

        // `installed`: the published generation that provisioned the group (none: no provision).
        let mint = move |installed: Option<std::sync::Arc<busbar_kernel::state::App>>| async move {
            let identity_guard = gov.identity_mint_guard(spec.minted_by.as_deref().unwrap_or("")).await;


            if let (Some(installed), Some((group, parent, actor))) = (installed, provision_names) {
                audit::AUDIT.record_by(
                    "group.provision",
                    &format!("group:{group}"),
                    audit::OUTCOME_APPLIED,
                    &actor,
                );
                installed.record_version(&actor, &format!("group.provision group:{group} (auto, parent {parent})"));
            }
            let minted: Result<MintOutcome, busbar_kernel::governance::MintError> = async {
                if let Some((group, n)) = check_key_cap(&gov, cap, cap_group.as_deref(), None).await? {
                    return Ok(MintOutcome::AtCap { group, n, cap });
                }
                if let Some((kind, shape)) = &issued {
                    gov.mint_signed_with_credential_claimed_async(spec, exp, now, kind, shape, &identity_guard).await
                        .map(|m| MintOutcome::Issued(Box::new(m)))
                } else {
                    match audience.as_deref() {
                        Some(audience) => gov.mint_signed_for_audience_claimed_async(spec, exp, now, audience, &identity_guard).await,
                        None => gov.mint_signed_claimed_async(spec, exp, now, &identity_guard).await,
                    }
                    .map(|m| MintOutcome::TokenOnly(Box::new(m)))
                }
            }.await;
            let minted = match minted {
                Err(busbar_kernel::governance::MintError::Applied { key_id, .. }) => {
                    diag_error!(ADMIN_STORE_OPERATION_FAILED, operation = "create_key", key_id = %key_id, "key mint committed but cache reconciliation failed; no secret was returned");
                    Ok(MintOutcome::Applied { key_id })
                }
                result => result,
            }
            .map_err(|e| {
                diag_error!(ADMIN_STORE_OPERATION_FAILED, operation = "create_key", error = %e, "admin store operation failed");
                AdminError::Internal
            })?;
            Ok(crate::v1::json::Outcome::Value((
                minted,
                did_provision,
            )))
        };
        match provisioned {
            // The judged copy only names the group tree; the published generation is built fresh
            // over disk and the Store overlay (never the serving App's native owners).
            Some(judged) => {
                let groups = judged.groups_registry.clone();
                let group = want_group.clone().unwrap_or_default();
                let actor = txn_actor.clone();
                let origin = format!("group.provision by {txn_actor}");
                let snapshot = current.clone();
                Ok(txn.store_write_async(async move {
                    let (next, rotate, limits) = Box::pin(crate::v1::service::build_with_groups(
                        &snapshot,
                        groups,
                        "group.provision",
                    ))
                    .await?;
                    let installed = std::sync::Arc::new(next);
                    Ok(crate::v1::json::Outcome::commit_rates_async_then(
                        installed.clone(),
                        busbar_kernel::governance::group_provision::persist_provisioned_group_async(
                            installed.clone(),
                            group,
                            actor,
                        ),
                        limits,
                        origin,
                        async move {
                            if let Some(rotate) = rotate {
                                rotate.await;
                            }
                            mint(Some(installed)).await
                        },
                    ))
                }))
            }
            None => Ok(txn.store_write_async(mint(None))),
        }
    })
    .await;
    let (minted, provisioned_group) = match res {
        Ok(v) => v,

        Err(e) => {
            record_key_refusal(who);
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }

            if !matches!(e, AdminError::Internal) {
                settle_in_store(replay_store, claim, Settled::Released).await;
            }
            return crate::v1::json::err_json(&e);
        }
    };

    let (key, token, issued_secret) = match minted {
        MintOutcome::Applied { key_id } => {
            // KC2: this row grants the privilege too, so it states the grants.
            audit::AUDIT.record_row(busbar_kernel::audit::auditlog::AuditRowInput {
                action: "key.create".into(),
                resource: format!("key:{key_id}"),
                outcome: audit::OUTCOME_APPLIED.into(),
                principal: actor.clone(),
                data: grant_audit_data(&json!({ "after": minted_grants })),
                ..Default::default()
            });
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }
            settle_in_store(
                replay_store,
                claim,
                Settled::Applied(format!("key:{key_id}")),
            )
            .await;
            return crate::v1::json::err_json(&AdminError::Conflict(format!(
                "MINT APPLIED (new secret not returned): key '{key_id}' was committed but cache reconciliation failed; revoke or delete this key before minting a replacement"
            )));
        }
        MintOutcome::AtCap { group, n, cap } => {
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }
            settle_in_store(replay_store, claim, Settled::Released).await;
            return key_err(
                who,
                &AdminError::Conflict(format!(
                    "group '{group}' already has {n} live key(s), at the \
                     `limits.max_keys_per_principal` cap of {cap}; revoke or delete an existing \
                     key before minting another",
                )),
                Cond::AtKeyCap,
            );
        }
        MintOutcome::TokenOnly(b) => {
            let (key, token) = *b;
            (key, token, None)
        }
        MintOutcome::Issued(b) => {
            let (key, token, access_key_id, secret_access_key) = *b;
            (key, token, Some((access_key_id, secret_access_key)))
        }
    };
    // BYOK K5: the row states the grants the key was minted with, its `allow_caller_credential` list
    // among them (names only).
    audit::AUDIT.record_row(busbar_kernel::audit::auditlog::AuditRowInput {
        action: "key.create".into(),
        resource: format!("key:{}", key.id),
        outcome: audit::OUTCOME_APPLIED.into(),
        principal: actor.clone(),
        data: grant_audit_data(&json!({ "after": grant_view(&key) })),
        ..Default::default()
    });
    // The mint is committed and its secret is returned once: a failed read of the credential index
    // must not lose it, so the view falls back to the row's own fields.
    let mut body = match key_view_of(&handle, &key).await {
        Ok(view) => view,
        Err(_) => {
            let mut view = key_meta(&key);
            view["revocation"] = Value::Null;
            view["credentials"] = json!([]);
            view
        }
    };
    body["state"] = json!("active");
    body["expires_at"] = json!(exp);
    body["group_provisioned"] = json!(provisioned_group);

    let answer = {
        let seal = busbar_kernel::seal::lend();
        let issued = match (&issued_secret, &issued_kind) {
            (Some((public_id, secret)), Some(kind)) => Some(IssuedAnswer {
                kind,
                public_id,
                secret: secret.expose(&seal),
            }),
            _ => None,
        };
        secret_key_answer(&body, token.expose(&seal), issued)
    };
    let Some(answer) = answer else {
        // The mint is committed and its answer cannot be held: the slot stays in flight, so a retry is refused
        // and never mints twice.
        if let Some(r) = idem_reservation.take() {
            r.leak();
        }
        settle_in_store(
            replay_store,
            claim,
            Settled::Applied(format!("key:{}", key.id)),
        )
        .await;
        return crate::v1::json::err_json(&AdminError::Conflict(format!(
            "MINT APPLIED (new secret not returned): key '{}' was committed but its answer could not be held; revoke or delete this key before minting a replacement",
            key.id
        )));
    };
    let response = commit_key_answer(idem_reservation.take(), StatusCode::CREATED, answer);
    settle_in_store(
        replay_store,
        claim,
        Settled::Applied(format!("key:{}", key.id)),
    )
    .await;
    response
}

/// Partial update to an existing key. Keys are PURE AUTH (1.5.0), so the mutable surface is
/// auth-shaped only. Every field is optional; only the present ones change. The credential and name are
/// immutable here (rotate/recreate for those); grants, labels and expiry are replaced in place.
///
/// `group` is THREE-STATE via serde double-option (`Option<Option<String>>`):
/// - absent (`#[serde(default)]` -> outer `None`): leave the binding unchanged.
/// - JSON `null` (`Some(None)`): UNBIND to no group (authed + unlimited).
/// - a value (`Some(Some(name))`): REBIND to that group (must exist; mint-parity check).
///
/// A single `Option<T>` could not tell absent from present-null, so a binding could never be
/// cleared once set. `enabled` is a plain `Option<bool>` (a bool has no clear state). The 1.4.x
/// per-key budget and rate cap fields are GONE: limits live on the group.
///
/// Grants are each loaded plane's `allowed_<root term>` (a plane's member sets among the kinds it
/// grants), lifted from the body before it is read here: each stated field replaces the key's grant
/// of every kind its plane declares, by the mint's rules (a list = those items, `["*"]` alone = every
/// item, `[]` = none); a kind not stated keeps its grant, except on a key minted with no grant at
/// all, which is then held deny-by-default like a mint stating only these kinds. A field naming no
/// loaded plane's grant is an unknown member and refuses the body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UpdateKeyReq {
    #[serde(default)]
    enabled: Option<bool>,
    /// Rebind or UNBIND the key's group. Absent = unchanged; `null` = unbind. The double `Option`
    /// is what distinguishes those two, so the schema describes it as a nullable string.
    #[serde(default, deserialize_with = "double_option")]
    #[cfg_attr(feature = "openapi-schema", schemars(with = "Option<String>"))]
    group: Option<Option<String>>,
    /// Replace the key's labels (the whole map), by the mint's label rules.
    #[serde(default)]
    labels: Option<std::collections::BTreeMap<String, String>>,
    /// The key's hard expiry, Unix seconds, in the future; `null` clears it; absent = unchanged.
    /// A token never outlives its own signed `exp`.
    #[serde(default, deserialize_with = "double_option")]
    #[cfg_attr(feature = "openapi-schema", schemars(with = "Option<u64>"))]
    expires_at: Option<Option<u64>>,
}

/// The grant kinds a PATCH body states (each non-null plane grant `allowed_<root term>`: every
/// kind its plane declares), each to be replaced whole, an empty list included. The same reading
/// [`lift_plane_grants`] lifts by, so a stated kind is replaced by exactly the scopes lifted for it.
fn stated_grant_kinds(body: &Value) -> Vec<String> {
    let Value::Object(fields) = body else {
        return Vec::new();
    };
    let mut kinds: Vec<String> = Vec::new();
    for (field, _) in fields.iter().filter(|(_, value)| !value.is_null()) {
        let caller = (field == ALLOW_CALLER_CREDENTIAL).then(|| CALLER_CREDENTIAL_KIND.to_owned());
        for kind in busbar_kernel::governance::plane_grant_kinds(field)
            .into_iter()
            .flatten()
            .chain(caller)
        {
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
    }
    kinds
}

/// A key's grants (its `allow_caller_credential` list among them), labels and expiry as its view
/// states them: what a `key.patch` audit row carries before and after, and a `key.create` row after.
/// KC2: a grant-stating row's data: the change as written, or `{"grants": "unavailable"}` when it cannot be encoded,
/// never an empty statement that reads as "no grant".
fn grant_audit_data(change: &Value) -> audit::AuditData {
    audit::AuditData::from_json(&change.to_string()).unwrap_or_else(|_| {
        audit::AuditData::from_json(r#"{"grants":"unavailable"}"#).unwrap_or_default()
    })
}

fn grant_view(k: &VirtualKey) -> Value {
    let mut view = etag_basis(k);
    fill_grants(&mut view, k);
    let Value::Object(basis) = view else {
        return Value::Null;
    };
    Value::Object(
        basis
            .into_iter()
            .filter(|(field, _)| {
                field.starts_with("allowed_")
                    || field == ALLOW_CALLER_CREDENTIAL
                    || field == "labels"
                    || field == "expires_at"
            })
            .collect(),
    )
}

pub(crate) async fn update_key(
    axum::extract::State(handle): axum::extract::State<
        std::sync::Arc<busbar_kernel::state::AppHandle>,
    >,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(id): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: Bytes,
) -> Response {
    complete_key_mutation(
        "update_key",
        update_key_owned(handle, principal, id, headers, body),
    )
    .await
}

async fn update_key_owned(
    handle: std::sync::Arc<busbar_kernel::state::AppHandle>,
    principal: busbar_kernel::auth::AuthPrincipal,
    id: String,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();

    let resource = format!("key:{id}");
    let who = KeyAudit::Mutation {
        verb: "key.patch",
        resource: &resource,
        actor: &actor,
    };

    if handle.load().governance.is_none() {
        return disabled_write(who);
    }
    if let Some(resp) = reject_overlong_id(who, &id) {
        return resp;
    }

    let if_match = match parse_key_if_match(who, &headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let parsed = busbar_kernel::json::parse::<Value>(&body)
        .ok()
        .and_then(|value| {
            let stated = stated_grant_kinds(&value);
            lift_plane_grants(value).map(|(rest, plane)| (rest, plane, stated))
        })
        .and_then(|(rest, plane, stated)| {
            serde_json::from_value::<UpdateKeyReq>(rest)
                .ok()
                .map(|req| (req, plane, stated))
        });
    let (req, plane_scopes, stated_kinds) = match parsed {
        Some(parsed) => parsed,
        None => {
            diag_debug!(
                ADMIN_UPDATEKEY_MALFORMED_BODY,
                "update_key: {}",
                busbar_kernel::json::parse_err_log(body.len())
            );
            return key_err(
                who,
                &AdminError::Validation("invalid JSON".into()),
                Cond::MalformedBody,
            );
        }
    };

    enum UpdateOutcome {
        Applied,
        /// The key before and after the patch (the audit row carries both).
        Updated(
            Box<(
                busbar_kernel::governance::VirtualKey,
                busbar_kernel::governance::VirtualKey,
            )>,
        ),
        NotFound,
        EtagStale,

        AtCap {
            group: String,
            n: usize,
            cap: usize,
        },
        /// Refused: the request would re-enable a revoked key (the coded message).
        Revoked(String),
        /// Refused: the patched grant is one no mint could hold (an admin key's, or past the
        /// caller's mint-policy ceiling).
        Refused(String, Cond),
    }
    if let Some(message) = wildcard_refusal(plane_scopes.as_deref()) {
        return key_err(who, &AdminError::Validation(message), Cond::MalformedBody);
    }
    let caller_refusal = {
        let app = handle.load();
        caller_grant_refusal(&live_caller_sets(&app), plane_scopes.as_deref())
    };
    // KC2 tail: a refusal of the caller-credential grant this PATCH asks names it, by its word only.
    let asked = refused_grant_asked(plane_scopes.as_deref());
    // KC2: the grants this PATCH states, for the row its Applied path writes.
    let patched_grants = grant_view(&VirtualKey {
        allowed_scopes: plane_scopes.clone(),
        ..Default::default()
    });
    if let Some(Err(msg)) = req.labels.as_ref().map(validate_mint_labels) {
        return key_err(who, &AdminError::Validation(msg), Cond::InvalidLabels);
    }
    if req
        .expires_at
        .flatten()
        .is_some_and(|at| at <= busbar_kernel::store::now())
    {
        return key_err(
            who,
            &AdminError::Validation("expires_at is in the past".into()),
            Cond::KeyExpiryFields,
        );
    }
    let roles: Vec<String> = principal
        .0
        .as_ref()
        .map_or_else(Vec::new, |p| p.roles.clone());
    let effect_context = busbar_kernel::auth::effect::current();
    let res = crate::v1::json::config_transaction(&handle, move |txn| {
        let current = txn.app();
        let effect_app = current.clone();
        let Some(gov) = current.governance.clone() else {


            return Err(AdminError::Conflict(
                "governance is not enabled on this server; enable `governance:` in config.yaml to \
                 manage virtual keys"
                    .into(),
            )
            .declared(Cond::GovernanceOff));
        };
        if let Some(Some(group)) = req.group.as_ref() {
            if !current.groups_registry.contains_key(group.as_str()) {
                return Err(AdminError::Validation(format!(
                    "group '{group}' does not exist in the top-level groups block; configure it \
                     first (e.g. {group}: {{ limits: [ {{ budget: 0, per: month }} ] }})"
                ))
                .declared(Cond::RebindTargetMissing));
            }
        }
        let UpdateKeyReq {
            enabled,
            group,
            labels,
            expires_at,
        } = req;

        let cap = current.max_keys_per_principal;
        Ok(txn.store_write_async(async move {
            let identity_guard = gov.identity_key_guard(&id).await;
            if let Some(context) = effect_context {
                context.revalidate(&effect_app).await
                    .map_err(AdminError::from)?;
            }
            let outcome: busbar_kernel::governance::RecordStoreResult<UpdateOutcome> = async {






                let Some(before) = gov.core_store()?.identity().get_key(&id).await? else {
                    return Ok(UpdateOutcome::NotFound);
                };
                if let Some(tag) = &if_match {
                    if key_etag(&before) != *tag {
                        return Ok(UpdateOutcome::EtagStale);
                    }
                }


















                let revoked = gov.is_revoked(&before.id);
                let dest_group = match group.as_ref() {
                    Some(g) => g.clone(),
                    None => before.group.clone(),
                };
                let was_counted = before.enabled && !revoked;
                let will_be_counted = enabled.unwrap_or(before.enabled) && !revoked;
                if will_be_counted && (!was_counted || dest_group != before.group) {
                    if let Some((g, n)) =
                        check_key_cap(&gov, cap, dest_group.as_deref(), Some(id.as_str())).await?
                    {
                        return Ok(UpdateOutcome::AtCap { group: g, n, cap });
                    }
                }
                // Each stated kind's grant is replaced whole; the kinds not stated keep theirs.
                let allowed_scopes = (!stated_kinds.is_empty()).then(|| {
                    let mut list: Vec<busbar_contract::records::ScopeRef> = before
                        .allowed_scopes
                        .iter()
                        .flatten()
                        .filter(|scope| !stated_kinds.contains(&scope.kind))
                        .cloned()
                        .collect();
                    list.extend(plane_scopes.into_iter().flatten());
                    list
                });
                if let Some(list) = allowed_scopes.as_deref() {
                    if before.admin.is_some() && !list.is_empty() {
                        return Ok(UpdateOutcome::Refused(
                            "an `admin` key carries no other grant: no plane grant".into(),
                            Cond::MalformedBody,
                        ));
                    }
                    let mint_req = MintRequest::new(&roles, Some(list), 0, false, None);
                    if let Err(message) = effect_app.mint_policy.check_mint(&mint_req) {
                        return Ok(UpdateOutcome::Refused(message, Cond::KeyExpiryFields));
                    }
                    // KC1: the 3188 check after the ceiling (no live set name to a capped minter).
                    if let Some(message) = &caller_refusal {
                        return Ok(UpdateOutcome::Refused(message.clone(), Cond::MalformedBody));
                    }
                }
                let edit = busbar_kernel::governance::KeyEdit {
                    enabled,
                    group,
                    allowed_scopes: allowed_scopes.map(Some),
                    labels,
                    expires_at,
                };
                Ok(match gov.edit_key_outcome_claimed_async(&id, edit, &identity_guard).await {
                    Err(busbar_kernel::governance::KeyMutationError::Applied { .. }) => UpdateOutcome::Applied,
                    Err(busbar_kernel::governance::KeyMutationError::Store(error)) => return Err(error),
                    Err(revoked @ busbar_kernel::governance::KeyMutationError::Revoked { .. }) => UpdateOutcome::Revoked(revoked.to_string()),
                    Ok(Some(key)) => UpdateOutcome::Updated(Box::new((before, key))),
                    Ok(None) => UpdateOutcome::NotFound,
                })
            }.await;
            let outcome = outcome.map_err(|e| {
                diag_error!(ADMIN_STORE_OPERATION_FAILED, operation = "update_key", error = %e, "admin store operation failed");
                AdminError::Internal
            })?;
            Ok(crate::v1::json::Outcome::Value(outcome))
        }))
    })
    .await;
    match res {
        Ok(UpdateOutcome::Applied) => {
            // KC2: this row changes the privilege too, so it states the grants the PATCH asked for.
            audit::AUDIT.record_row(busbar_kernel::audit::auditlog::AuditRowInput {
                action: "key.patch".into(),
                resource: resource.clone(),
                outcome: audit::OUTCOME_APPLIED.into(),
                principal: actor.clone(),
                data: grant_audit_data(&json!({ "stated": patched_grants })),
                ..Default::default()
            });
            applied_mutation("key.patch", &resource)
        }
        Ok(UpdateOutcome::Updated(edited)) => {
            let (before, key) = *edited;
            let change = json!({ "before": grant_view(&before), "after": grant_view(&key) });
            audit::AUDIT.record_row(busbar_kernel::audit::auditlog::AuditRowInput {
                action: "key.patch".into(),
                resource: resource.clone(),
                outcome: audit::OUTCOME_APPLIED.into(),
                principal: actor.clone(),
                data: grant_audit_data(&change),
                ..Default::default()
            });
            match key_view_of(&handle, &key).await {
                Ok(body) => json_response(StatusCode::OK, body),
                Err(response) => *response,
            }
        }
        Ok(UpdateOutcome::EtagStale) => {
            key_err(who,
                &AdminError::VersionConflict(
                    "If-Match ETag is stale: the key changed since you read it (re-read and retry)"
                        .into(),
                ),
                Cond::StaleIfMatch,
            )
        }
        Ok(UpdateOutcome::NotFound) => {
            key_err(who, &AdminError::not_found("key"), Cond::UnknownResource)
        }
        Ok(UpdateOutcome::AtCap { group, n, cap }) => {
            key_err(who,
                &AdminError::Conflict(format!(
                    "group '{group}' already has {n} live key(s), at the \
                     `limits.max_keys_per_principal` cap of {cap}; revoke or delete one of its keys \
                     before rebinding or re-enabling another into it",
                )),
                Cond::AtKeyCap,
            )
        }
        Ok(UpdateOutcome::Revoked(message)) => {
            key_err(who, &AdminError::Conflict(message), Cond::KeyRevoked)
        }
        Ok(UpdateOutcome::Refused(message, cond)) => {
            key_grant_err(who, asked.as_ref(), &AdminError::Validation(message), cond)
        }


        Err(e) => {
            record_key_refusal(who);
            crate::v1::json::err_json(&e)
        }
    }
}

pub(crate) async fn list_keys(
    busbar_kernel::state::CurrentApp(app): busbar_kernel::state::CurrentApp,
    axum::extract::Query(pairs): axum::extract::Query<Vec<(String, String)>>,
) -> Response {
    // The last value of a repeated name wins, except `label`, which repeats and ANDs.
    let q: std::collections::HashMap<String, String> = pairs.iter().cloned().collect();
    let enabled = match q.get("enabled") {
        None => None,
        Some(v) => match v.parse::<bool>() {
            Ok(b) => Some(b),
            Err(_) => {
                return key_err(
                    KeyAudit::Read,
                    &AdminError::Validation("invalid `enabled` filter: expected true|false".into()),
                    Cond::InvalidQueryValue,
                )
            }
        },
    };
    let prefix = q.get("prefix").cloned();

    let group = q.get("group").cloned();

    // The one `limit` rule of every list, refused here (before the cursor) so the read is audited.
    let limit = match crate::v1::json::cursor::limit(&q, crate::v1::contract::LIST_LIMIT_DEFAULT) {
        Ok(limit) => limit,
        Err(why) => {
            return key_err(
                KeyAudit::Read,
                &AdminError::Validation(why),
                Cond::InvalidQueryValue,
            )
        }
    };
    let digest = crate::v1::json::cursor::filter_digest_of_pairs(&pairs);
    let window = match crate::v1::json::cursor::window(&q, "keys", &digest, limit) {
        Ok(w) => w,
        Err(response) => return *response,
    };

    let include_tombstoned = match q.get("include") {
        None => false,
        Some(v) if v == "tombstoned" => true,
        Some(_) => {
            return key_err(
                KeyAudit::Read,
                &AdminError::Validation("invalid `include` filter: expected `tombstoned`".into()),
                Cond::InvalidQueryValue,
            )
        }
    };
    let filter = match KeyFilter::parse(&pairs) {
        Ok(filter) => filter,
        Err(why) => {
            return key_err(
                KeyAudit::Read,
                &AdminError::Validation(why),
                Cond::InvalidQueryValue,
            )
        }
    };
    let Some(gov) = &app.governance else {
        return disabled_empty_list();
    };
    let gov = gov.clone();
    let listed_gov = gov.clone();
    let res: busbar_kernel::governance::RecordStoreResult<_> = async move {
        let keys = gov.all_keys_async().await?;
        let revocations = revocations_of(&gov).await?;
        // The list's one reading, taken after its reads: every row's state is judged at it.
        let now = busbar_kernel::store::now();

        Ok::<_, busbar_kernel::governance::RecordStoreError>((
            keys.into_iter()
                .map(|k| {
                    let state = key_state(&k, &gov, now);
                    (k, state)
                })
                .collect::<Vec<_>>(),
            revocations,
        ))
    }
    .await;
    match res {
        Ok((keys, revocations)) => {
            let mut filtered: Vec<_> = keys
                .iter()
                .filter(|(k, state)| filter.admits(k, state, include_tombstoned))
                .filter(|(k, _)| enabled.is_none_or(|e| k.enabled == e))
                .filter(|(k, _)| prefix.as_deref().is_none_or(|p| k.id.starts_with(p)))
                .filter(|(k, _)| {
                    group
                        .as_deref()
                        .is_none_or(|g| k.group.as_deref() == Some(g))
                })
                .collect();

            filtered.sort_by(|(a, _), (b, _)| a.id.cmp(&b.id));
            let more = filtered
                .iter()
                .filter(|(k, _)| {
                    window
                        .after
                        .as_deref()
                        .is_none_or(|after| k.id.as_str() > after)
                })
                .count()
                > limit;
            let mut page = Vec::new();
            let mut last_id = None;
            for (k, _) in filtered
                .into_iter()
                .filter(|(k, _)| {
                    window
                        .after
                        .as_deref()
                        .is_none_or(|after| k.id.as_str() > after)
                })
                .take(limit)
            {
                last_id = Some(k.id.clone());
                match key_view(&listed_gov, k, Some(&revocations)).await {
                    Ok(view) => page.push(view),
                    Err(e) => return internal_error("list_keys", &e),
                }
            }

            let next_cursor = last_id
                .filter(|_| more)
                .map(|id| crate::v1::json::cursor::encode("keys", &digest, &id));
            json_response(
                StatusCode::OK,
                json!({ "items": page, "next_cursor": next_cursor }),
            )
        }
        Err(e) => internal_error("list_keys", &e),
    }
}

enum RotateOutcome {
    Forbidden,
    Applied,
    Rotated(Box<busbar_kernel::governance::RotatedCredential>),

    Unknown,

    PastCeiling(String),
}

pub(crate) async fn rotate_key(
    axum::extract::State(handle): axum::extract::State<
        std::sync::Arc<busbar_kernel::state::AppHandle>,
    >,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(id): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,

    axum::Extension(replays): axum::Extension<std::sync::Arc<KeyReplayCache>>,
    body: Bytes,
) -> Response {
    complete_key_mutation(
        "rotate_key",
        rotate_key_owned(handle, principal, id, headers, replays, body),
    )
    .await
}

async fn rotate_key_owned(
    handle: std::sync::Arc<busbar_kernel::state::AppHandle>,
    principal: busbar_kernel::auth::AuthPrincipal,
    id: String,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    replays: std::sync::Arc<KeyReplayCache>,
    body: Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();

    let resource = format!("key:{id}");
    let who = KeyAudit::Mutation {
        verb: "key.rotate",
        resource: &resource,
        actor: &actor,
    };
    if let Some(resp) = reject_overlong_id(who, &id) {
        return resp;
    }

    let idem_ckey: Option<(String, String)> = match key_idempotency_header(who, &headers) {
        Ok(key) => key.map(|k| {
            (
                actor.clone(),
                crate::idempotency::rotate_replay_key(&id, &k),
            )
        }),
        Err(response) => return response,
    };
    let fingerprint = busbar_contract::digest::sha256(&body);
    let mut idem_reservation: Option<crate::idempotency::Reservation<'_, SecureVec>> = None;
    if let Some(ref ck) = idem_ckey {
        match replays.probe_bound(ck.clone(), fingerprint, busbar_kernel::store::now()) {
            Ok(Probe::NoKey) => {}
            Ok(Probe::Replay(cached)) => return replayed_key_answer(StatusCode::OK, &cached),
            Ok(Probe::InFlight) => {
                return key_err(
                    who,
                    &AdminError::Conflict(
                        "a request with this Idempotency-Key is already in flight".into(),
                    ),
                    Cond::IdempotencyInFlight,
                );
            }
            Ok(Probe::Reserved(r)) => idem_reservation = Some(r),
            Err(crate::idempotency::BindingMismatch) => return idempotency_mismatch(who),
        }
    }
    let effect_guard = match admit_key_effect(&handle, who).await {
        Ok(admitted) => admitted,
        Err(response) => return *response,
    };
    let app = effect_guard.app();
    let Some(gov) = &app.governance else {
        return disabled_write(who);
    };
    let gov = gov.clone();
    let gid = id.clone();

    let now = busbar_kernel::store::now();
    let caller_roles: Vec<String> = principal
        .0
        .as_ref()
        .map_or_else(Vec::new, |p| p.roles.clone());
    let policy = std::sync::Arc::clone(&app.mint_policy);

    let replay_store = match replay_store(&gov) {
        Ok(store) => store,
        Err(error) => return internal_error("idempotency.scope", &error),
    };
    let claim = match idem_reservation.as_ref() {
        Some(r) => match claim_in_store(replay_store.clone(), r.key().clone(), fingerprint).await {
            Ok(Ok(claim)) => Some(claim),
            Ok(Err(refused)) => return claim_refused(who, refused),
            Err(crate::idempotency::BindingMismatch) => return idempotency_mismatch(who),
        },
        None => None,
    };

    if let Some(r) = idem_reservation.as_mut() {
        r.in_flight();
    }
    let handle_for_view = handle.clone();
    let res: busbar_kernel::governance::RecordStoreResult<_> = async move {
        let identity_guard = gov.identity_key_guard(&gid).await;
        let Some(_completion) = start_key_effect(&handle, &effect_guard).await else {
            return Ok(RotateOutcome::Forbidden);
        };

        let Some(key) = gov
            .core_store()?
            .identity()
            .get_key(&gid)
            .await?
            .filter(|k| k.deleted_at.is_none())
        else {
            return Ok(RotateOutcome::Unknown);
        };
        let ttl = match policy.check_mint(&MintRequest::new(
            &caller_roles,
            key.allowed_scopes.as_deref(),
            DEFAULT_KEY_TTL_SECS,
            false,
            key.binding_mode.as_deref(),
        )) {
            Ok(ttl) => ttl,
            Err(msg) => return Ok(RotateOutcome::PastCeiling(msg)),
        };

        Ok(
            match gov
                .rotate_key_outcome_claimed_async(&gid, now.saturating_add(ttl), &identity_guard)
                .await
            {
                Err(busbar_kernel::governance::KeyMutationError::Applied { .. }) => {
                    RotateOutcome::Applied
                }
                Err(busbar_kernel::governance::KeyMutationError::Store(error)) => {
                    return Err(error)
                }
                Err(revoked @ busbar_kernel::governance::KeyMutationError::Revoked { .. }) => {
                    return Err(revoked.into())
                }
                Ok(Some(rotated)) => RotateOutcome::Rotated(Box::new(rotated)),
                Ok(None) => RotateOutcome::Unknown,
            },
        )
    }
    .await;
    match res {
        Ok(RotateOutcome::Forbidden) => {
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }
            settle_in_store(replay_store, claim, Settled::Released).await;
            key_effect_forbidden(who)
        }
        Ok(RotateOutcome::Applied) => {
            audit::AUDIT.record_by("key.rotate", &resource, audit::OUTCOME_APPLIED, &actor);
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }
            settle_in_store(replay_store, claim, Settled::Applied(resource.clone())).await;
            applied_mutation("key.rotate", &resource)
        }
        Ok(RotateOutcome::Rotated(rotated)) => {
            audit::AUDIT.record_by("key.rotate", &resource, audit::OUTCOME_APPLIED, &actor);
            let mut body = match key_view_of(&handle_for_view, &rotated.key).await {
                Ok(view) => view,
                Err(response) => {
                    if let Some(r) = idem_reservation.take() {
                        r.clear();
                    }
                    settle_in_store(replay_store, claim, Settled::Applied(resource.clone())).await;
                    return *response;
                }
            };

            body["expires_at"] = json!(rotated.exp);
            let answer = secret_key_answer(
                &body,
                rotated.token.expose(&busbar_kernel::seal::lend()),
                None,
            );
            let Some(answer) = answer else {
                // Rotated, and the new token cannot be held: the slot stays in flight (a retry is refused,
                // never rotated twice) and the caller is told the rotate applied.
                if let Some(r) = idem_reservation.take() {
                    r.leak();
                }
                settle_in_store(replay_store, claim, Settled::Applied(resource.clone())).await;
                return applied_mutation("key.rotate", &resource);
            };
            let response = commit_key_answer(idem_reservation.take(), StatusCode::OK, answer);
            settle_in_store(replay_store, claim, Settled::Applied(resource.clone())).await;
            response
        }

        Ok(RotateOutcome::Unknown) => {
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }
            settle_in_store(replay_store, claim, Settled::Released).await;
            key_err(who, &AdminError::not_found("key"), Cond::UnknownResource)
        }
        Ok(RotateOutcome::PastCeiling(msg)) => {
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }
            settle_in_store(replay_store, claim, Settled::Released).await;
            key_err(who, &AdminError::Validation(msg), Cond::KeyExpiryFields)
        }
        Err(e) => {
            if let Some(r) = idem_reservation.take() {
                r.clear();
            }

            record_key_refusal(who);
            internal_error("rotate_key", &e)
        }
    }
}

pub(crate) async fn revoke_key(
    axum::extract::State(handle): axum::extract::State<
        std::sync::Arc<busbar_kernel::state::AppHandle>,
    >,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(id): Path<String>,
) -> Response {
    complete_key_mutation("revoke_key", revoke_key_owned(handle, principal, id)).await
}

async fn revoke_key_owned(
    handle: std::sync::Arc<busbar_kernel::state::AppHandle>,
    principal: busbar_kernel::auth::AuthPrincipal,
    id: String,
) -> Response {
    let actor = principal.actor_id().to_string();

    let resource = format!("key:{id}");
    let who = KeyAudit::Mutation {
        verb: "key.revoke",
        resource: &resource,
        actor: &actor,
    };
    let effect_guard = match admit_key_effect(&handle, who).await {
        Ok(admitted) => admitted,
        Err(response) => return *response,
    };
    let app = effect_guard.app();
    let Some(gov) = &app.governance else {
        return disabled_write(who);
    };
    if let Some(resp) = reject_overlong_id(who, &id) {
        return resp;
    }
    let gov = gov.clone();
    let id_for_task = id.clone();

    enum RevokeOutcome {
        Applied,
        NotFound,
        Forbidden,
    }
    let res: busbar_kernel::governance::RecordStoreResult<_> = async move {
        let identity_guard = gov.identity_key_guard(&id_for_task).await;
        let Some(_completion) = start_key_effect(&handle, &effect_guard).await else {
            return Ok(RevokeOutcome::Forbidden);
        };

        let exists = gov
            .core_store()?
            .identity()
            .get_key(&id_for_task)
            .await?
            .is_some();
        if !exists {
            return Ok(RevokeOutcome::NotFound);
        }
        gov.revoke_claimed_async(&id_for_task, "revoked via admin API", &identity_guard)
            .await?;
        Ok(RevokeOutcome::Applied)
    }
    .await;
    match res {
        Ok(RevokeOutcome::Forbidden) => key_effect_forbidden(who),
        Ok(RevokeOutcome::Applied) => {
            audit::AUDIT.record_by("key.revoke", &resource, audit::OUTCOME_APPLIED, &actor);
            json_response(StatusCode::OK, json!({ "revoked": id }))
        }
        Ok(RevokeOutcome::NotFound) => {
            key_err(who, &AdminError::not_found("key"), Cond::UnknownResource)
        }
        Err(e) => {
            record_key_refusal(who);
            internal_error("revoke_key", &e)
        }
    }
}

pub(crate) async fn get_key(
    busbar_kernel::state::CurrentApp(app): busbar_kernel::state::CurrentApp,
    Path(id): Path<String>,
) -> Response {
    let Some(gov) = &app.governance else {
        return disabled_read();
    };
    if let Some(resp) = reject_overlong_id(KeyAudit::Read, &id) {
        return resp;
    }
    let gov = gov.clone();
    let id2 = id.clone();

    let res: busbar_kernel::governance::RecordStoreResult<_> = async move {
        let Some(k) = gov.core_store()?.identity().get_key(&id2).await? else {
            return Ok(None);
        };
        // The key row was read; its credential index and the denylist are separate reads.
        let view = key_view(&gov, &k, None).await;
        Ok(Some((k, view)))
    }
    .await;
    let res = match res {
        Ok(Some((_, Err(e)))) => return index_unavailable("get_key", &e),
        Ok(Some((k, Ok(meta)))) => Ok(Some((k, meta))),
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    match res {
        Ok(Some((k, meta))) => {
            let etag = key_etag(&k);
            let mut resp = json_response(StatusCode::OK, meta);
            if let Ok(v) = axum::http::HeaderValue::from_str(&format!("\"{etag}\"")) {
                resp.headers_mut().insert(axum::http::header::ETAG, v);
            }
            resp
        }
        Ok(None) => key_err(
            KeyAudit::Read,
            &AdminError::not_found("key"),
            Cond::UnknownResource,
        ),
        Err(e) => internal_error("get_key", &e),
    }
}

pub(crate) async fn key_usage(
    busbar_kernel::state::CurrentApp(app): busbar_kernel::state::CurrentApp,
    Path(id): Path<String>,
) -> Response {
    let Some(gov) = &app.governance else {
        return disabled_read();
    };
    if let Some(resp) = reject_overlong_id(KeyAudit::Read, &id) {
        return resp;
    }
    let now = busbar_kernel::store::now();
    let gov2 = gov.clone();
    let id2 = id.clone();

    let cost = app.cost.clone();
    let res: busbar_kernel::governance::RecordStoreResult<_> = async move {
        let key = gov2.core_store()?.identity().get_key(&id2).await?;

        let Some(key) = key.filter(|k| k.deleted_at.is_none()) else {
            return Ok::<_, busbar_kernel::governance::RecordStoreError>(None);
        };

        let usage = gov2
            .derived_bucket_usage_priced_async(
                &cost,
                &id2,
                busbar_kernel::governance::WINDOW_TOTAL,
                true,
                now,
            )
            .await?;
        Ok::<_, busbar_kernel::governance::RecordStoreError>(Some((usage, Some(key))))
    }
    .await;
    match res {
        Ok(Some((Err(refused), _))) => crate::v1::json::err_json_cond(
            &crate::v1::service::usage_refusal("key_usage", &refused),
            Cond::Unpriced,
        ),
        Ok(Some((Ok(u), key))) => {
            let headroom = key
                .as_ref()
                .and_then(|k| gov.rate_headroom(&app.cost, k, None, now));

            json_response(
                StatusCode::OK,
                json!({
                    "id": id,
                    "budget_period": busbar_kernel::governance::WINDOW_TOTAL,
                    "window_start": 0,
                    "as_of": now,
                    "group": key.as_ref().and_then(|k| k.group.clone()),
                    "spend_cents": u.spend_cents,
                    "units": crate::v1::contract::UnitCountView::list(&u.units),
                    "requests": u.requests,
                    "rate_headroom": headroom,
                }),
            )
        }
        Ok(None) => key_err(
            KeyAudit::Read,
            &AdminError::not_found("key"),
            Cond::UnknownResource,
        ),
        Err(e) => internal_error("key_usage", &e),
    }
}

pub(crate) async fn delete_key(
    axum::extract::State(handle): axum::extract::State<
        std::sync::Arc<busbar_kernel::state::AppHandle>,
    >,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(id): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
) -> Response {
    complete_key_mutation(
        "delete_key",
        delete_key_owned(handle, principal, id, headers),
    )
    .await
}

async fn delete_key_owned(
    handle: std::sync::Arc<busbar_kernel::state::AppHandle>,
    principal: busbar_kernel::auth::AuthPrincipal,
    id: String,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
) -> Response {
    let actor = principal.actor_id().to_string();

    let resource = format!("key:{id}");
    let who = KeyAudit::Mutation {
        verb: "key.delete",
        resource: &resource,
        actor: &actor,
    };
    let effect_guard = match admit_key_effect(&handle, who).await {
        Ok(admitted) => admitted,
        Err(response) => return *response,
    };
    let app = effect_guard.app();
    let Some(gov) = &app.governance else {
        return disabled_write(who);
    };
    if let Some(resp) = reject_overlong_id(who, &id) {
        return resp;
    }

    let if_match = match parse_key_if_match(who, &headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    enum DeleteOutcome {
        Forbidden,
        Applied,
        Deleted,
        NotFound,
        EtagStale,
    }
    let gov = gov.clone();
    let id_for_task = id.clone();
    let task_actor = actor.clone();
    let res: busbar_kernel::governance::RecordStoreResult<_> = async move {
        let identity_guard = gov.identity_key_guard(&id_for_task).await;
        let Some(_completion) = start_key_effect(&handle, &effect_guard).await else {
            return Ok(DeleteOutcome::Forbidden);
        };

        let key = gov.core_store()?.identity().get_key(&id_for_task).await?;
        match key {
            None => Ok(DeleteOutcome::NotFound),

            Some(k) if k.deleted_at.is_some() => Ok(DeleteOutcome::NotFound),
            Some(k) => {
                if let Some(expected) = &if_match {
                    if key_etag(&k) != *expected {
                        return Ok(DeleteOutcome::EtagStale);
                    }
                }

                match gov
                    .delete_key_outcome_claimed_async(&id_for_task, &identity_guard)
                    .await
                {
                    Ok(()) => Ok(DeleteOutcome::Deleted),
                    Err(busbar_kernel::governance::KeyMutationError::Applied { .. }) => {
                        Ok(DeleteOutcome::Applied)
                    }
                    Err(revoked @ busbar_kernel::governance::KeyMutationError::Revoked { .. }) => {
                        Err(revoked.into())
                    }
                    Err(busbar_kernel::governance::KeyMutationError::Store(error)) => {
                        audit::AUDIT.record_by(
                            "key.revoke",
                            &format!("key:{id_for_task}"),
                            audit::OUTCOME_APPLIED,
                            &task_actor,
                        );
                        Err(error)
                    }
                }
            }
        }
    }
    .await;
    match res {
        Ok(DeleteOutcome::Forbidden) => key_effect_forbidden(who),
        Ok(DeleteOutcome::Applied) => {
            audit::AUDIT.record_by("key.delete", &resource, audit::OUTCOME_APPLIED, &actor);
            applied_mutation("key.delete", &resource)
        }
        Ok(DeleteOutcome::Deleted) => {
            audit::AUDIT.record_by("key.delete", &resource, audit::OUTCOME_APPLIED, &actor);

            StatusCode::NO_CONTENT.into_response()
        }
        Ok(DeleteOutcome::NotFound) => {
            key_err(who, &AdminError::not_found("key"), Cond::UnknownResource)
        }
        Ok(DeleteOutcome::EtagStale) => key_err(
            who,
            &AdminError::VersionConflict(
                "If-Match ETag is stale: the key changed since you read it (re-read and retry)"
                    .into(),
            ),
            Cond::StaleIfMatch,
        ),
        Err(e) => {
            record_key_refusal(who);
            internal_error("delete_key", &e)
        }
    }
}

#[cfg(test)]
#[path = "tests/key_cap_tests.rs"]
mod key_cap_tests;

#[cfg(test)]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/provision_tests.rs"]
mod provision_tests;

#[cfg(test)]
#[path = "tests/key_custody_tests.rs"]
mod key_custody_tests;

#[cfg(test)]
#[path = "tests/admin_pure_contracts.rs"]
mod admin_pure_contracts;

#[cfg(test)]
#[path = "tests/applied_key_outcomes.rs"]
mod applied_key_outcomes;

#[cfg(test)]
#[path = "tests/key_answer_wipe_tests.rs"]
mod key_answer_wipe_tests;

#[cfg(test)]
#[path = "tests/key_grant_generated_tests.rs"]
mod key_grant_generated_tests;

#[cfg(test)]
#[path = "tests/key_caller_grant_tests.rs"]
mod key_caller_grant_tests;
