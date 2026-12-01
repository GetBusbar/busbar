// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 8: hook attachments.
//!
//! A hook is DEFINED once in the top-level `hooks:` map and ATTACHED by bare name to an ordered
//! list: core's every-walk list (written under the fallback plane's root term,
//! `<root term>.hooks`), one member set's list (`<root term>.<set>.hooks`, for a plane whose member
//! sets sit directly in its block), a plane section's own `hooks`, or one plane instance's `hooks`.
//! Root terms, set paths and nouns are read off the admitted planes' declarations, never spelled
//! here. `PUT|DELETE /hooks/{name}/attachments/{target}` edits exactly one of those lists, as a
//! whole-list `set` on the document layer, so an edit never depends on a list index and rides the
//! same Store transaction, source binding, shadow check and restart scoping as every other document
//! edit. `HookView.attachments` reads the same lists back.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use busbar_contract::member_set::MemberSetWords;
use busbar_contract::section::REGISTRATION_HOOKS_KEY;
use busbar_kernel::config::document_patch::DocumentPatch;
use busbar_kernel::state::{App, AppHandle};
use serde_json::Value;

use super::config_document::{apply, DocumentRequest, EditAudit, Planner};
use super::{err_json, err_json_cond, if_match_version, json_body, respond, response_snapshot};
use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::{
    AdminError, HookAttachRequest, HookAttachment, HookPosition, HookPositionWord,
};
use crate::v1::service::AdminService;

/// The set path of a plane whose member sets are direct children of its block
/// (`<root term>.<set>`): the only one an attach target `<root term>.<set>` names without also
/// being the `<section>.<instance>` target of one of that plane's registrations.
const DIRECT_SET_PATH: &str = "/*";

/// One admitted plane whose member sets sit directly in its block: its root term
/// (`config_section`), its words, and whether it is the fallback plane.
struct SetPlane {
    root: &'static str,
    words: MemberSetWords,
    fallback: bool,
}

/// Every admitted plane that declares its member sets directly in its block, in plane order.
fn set_planes() -> impl Iterator<Item = SetPlane> {
    busbar_kernel::plane_driver::registry::plane_decls()
        .iter()
        .filter(|decl| {
            decl.member_set_paths.contains(&DIRECT_SET_PATH) && !decl.config_section.is_empty()
        })
        .map(|decl| SetPlane {
            root: decl.config_section,
            words: decl.words,
            fallback: decl.fallback,
        })
}

/// The [`SetPlane`] whose root term is `root`, if one is admitted.
fn set_plane(root: &str) -> Option<SetPlane> {
    set_planes().find(|plane| plane.root == root)
}

/// The root term core's ONE every-walk list (`App::global_hooks`) is written under: the fallback
/// plane's, when that plane is a [`SetPlane`] (the 1.5.5 all-sets `hooks` list sat in its block).
pub(super) fn global_root() -> Option<&'static str> {
    set_planes()
        .find(|plane| plane.fallback)
        .map(|plane| plane.root)
}

/// One attach point, parsed from the `{target}` path segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Point {
    /// The fallback plane's `<root term>`: core's every-walk list.
    Global(String),
    /// `<root term>.<set>`: one member set's list.
    Definition { root: String, name: String },
    /// `<section>`: a plane section's own list.
    Section(String),
    /// `<section>.<instance>`: one plane instance's list.
    Instance(String, String),
}

impl Point {
    pub(super) fn parse(target: &str) -> Result<Self, AdminError> {
        let bad = || {
            let mut forms: Vec<String> = global_root()
                .map(|root| format!("`{root}`"))
                .into_iter()
                .chain(set_planes().map(|plane| format!("`{}.<{}>`", plane.root, plane.words.set)))
                .collect();
            forms.push("`<section>`".to_owned());
            AdminError::Validation(format!(
                "invalid attach target `{target}`: expected {} or `<section>.<instance>`",
                forms.join(", ")
            ))
        };
        if target.is_empty() {
            return Err(bad());
        }
        let (head, rest) = match target.split_once('.') {
            None => (target, None),
            Some((head, rest)) => (head, Some(rest)),
        };
        if rest.is_none() && global_root() == Some(head) {
            return Ok(Self::Global(head.to_owned()));
        }
        if let (Some(name), Some(_)) = (rest, set_plane(head)) {
            return if name.is_empty() {
                Err(bad())
            } else {
                Ok(Self::Definition {
                    root: head.to_owned(),
                    name: name.to_owned(),
                })
            };
        }
        match rest {
            None => Ok(Self::Section(target.to_owned())),
            Some(instance) if !head.is_empty() && !instance.is_empty() => {
                Ok(Self::Instance(head.to_owned(), instance.to_owned()))
            }
            Some(_) => Err(bad()),
        }
    }

    /// The RFC 6901 pointer to this point's list in the config document.
    pub(super) fn pointer(&self) -> String {
        fn seg(s: &str) -> String {
            s.replace('~', "~0").replace('/', "~1")
        }
        match self {
            Self::Global(root) => format!("/{}/hooks", seg(root)),
            Self::Definition { root, name } => format!("/{}/{}/hooks", seg(root), seg(name)),
            Self::Section(section) => format!("/{}/hooks", seg(section)),
            Self::Instance(section, instance) => {
                format!("/{}/{}/hooks", seg(section), seg(instance))
            }
        }
    }

    /// The error for a point the running configuration does not have.
    fn missing(&self) -> (AdminError, Option<Cond>) {
        match self {
            Self::Global(_) => (AdminError::Internal, None),
            Self::Definition { root, name } => {
                let set = set_plane(root)
                    .map_or(MemberSetWords::CORE, |plane| plane.words)
                    .set;
                (
                    AdminError::not_found(format!("{set} `{name}`")),
                    Some(Cond::UnknownResource),
                )
            }
            Self::Section(section) => (
                AdminError::Validation(format!(
                    "no plane section `{section}` is configured; nothing to attach to"
                )),
                Some(Cond::InvalidConfig),
            ),
            Self::Instance(section, instance) => (
                AdminError::Validation(format!(
                    "`{section}` has no configured instance `{instance}`; nothing to attach to"
                )),
                Some(Cond::InvalidConfig),
            ),
        }
    }
}

fn names(value: Option<&Value>) -> Option<Vec<String>> {
    Some(
        value?
            .as_array()?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
    )
}

fn section_of<'a>(app: &'a App, key: &str) -> Option<&'a Value> {
    app.configured_view.as_ref()?.sections.get(key)
}

/// The attached hook names at `point` in the running configuration, in firing order; `None` when
/// the configuration has no such point. The declared root term answers what its walks fire, the
/// two lists the seat binds (`WalkPlan::new(cfg.global_hooks, section hooks)`, walked global first):
/// core's `App::global_hooks`, then the names of the plane section's own `hooks` list (where the
/// attach writes) not already in it. While `App::global_hooks` names any hook, the overlay shadows
/// `/<root>/hooks` (`config_document::shadowed_path`), so an edit planned on this list never
/// writes an overlay name into the section.
pub(super) fn list_at(app: &App, point: &Point) -> Option<Vec<String>> {
    match point {
        Point::Global(root) => {
            let mut fired = app.global_hooks.clone();
            let section = names(
                section_of(app, root).and_then(|section| section.get(REGISTRATION_HOOKS_KEY)),
            );
            for name in section.unwrap_or_default() {
                if !fired.contains(&name) {
                    fired.push(name);
                }
            }
            Some(fired)
        }
        Point::Definition { root, name } => names(
            section_of(app, root)?
                .get("definitions")?
                .get(name)?
                .get("gates"),
        ),
        Point::Section(section) => names(
            section_of(app, "hook_attachments")?
                .get(section)?
                .get("section"),
        ),
        Point::Instance(section, instance) => names(
            section_of(app, "hook_attachments")?
                .get(section)?
                .get("entries")?
                .get(instance),
        ),
    }
}

/// Every attach point of the running configuration with its list, in a stable order.
fn all_points(app: &App) -> Vec<(Point, Vec<String>)> {
    let mut out = Vec::new();
    for plane in set_planes() {
        if plane.fallback {
            let point = Point::Global(plane.root.to_owned());
            if let Some(list) = list_at(app, &point) {
                out.push((point, list));
            }
        }
        let Some(Value::Object(defs)) =
            section_of(app, plane.root).and_then(|p| p.get("definitions"))
        else {
            continue;
        };
        let mut defined: Vec<_> = defs.keys().collect();
        defined.sort();
        for name in defined {
            let point = Point::Definition {
                root: plane.root.to_owned(),
                name: name.clone(),
            };
            if let Some(list) = list_at(app, &point) {
                out.push((point, list));
            }
        }
    }
    if let Some(Value::Object(sections)) = section_of(app, "hook_attachments") {
        let mut keys: Vec<_> = sections.keys().collect();
        keys.sort();
        let root = global_root();
        for section in keys {
            // The every-walk list's section is listed once, as its `Point::Global` above.
            if root != Some(section.as_str()) {
                let point = Point::Section(section.clone());
                if let Some(list) = list_at(app, &point) {
                    out.push((point, list));
                }
            }
            let mut instances: Vec<String> = sections[section]
                .get("entries")
                .and_then(Value::as_object)
                .map(|e| e.keys().cloned().collect())
                .unwrap_or_default();
            instances.sort();
            for instance in instances {
                // A member set's list already listed as its `Point::Definition` is not listed twice.
                let defined = Point::Definition {
                    root: section.clone(),
                    name: instance.clone(),
                };
                if out.iter().any(|(listed, _)| *listed == defined) {
                    continue;
                }
                let point = Point::Instance(section.clone(), instance);
                if let Some(list) = list_at(app, &point) {
                    out.push((point, list));
                }
            }
        }
    }
    out
}

/// `HookView.attachments` for `hook`: every list that names it.
pub(crate) fn attachments_of(app: &App, hook: &str) -> Vec<HookAttachment> {
    attachments_in(all_points(app), hook)
}

/// [`attachments_of`] over already-read lists.
pub(super) fn attachments_in(points: Vec<(Point, Vec<String>)>, hook: &str) -> Vec<HookAttachment> {
    points
        .into_iter()
        .filter_map(|(point, list)| {
            let position = list.iter().position(|n| n == hook)?;
            let target = target_of(&point);
            let instance = match point {
                Point::Instance(_, instance) => Some(instance),
                _ => None,
            };
            Some(HookAttachment {
                target,
                instance,
                position: u32::try_from(position).unwrap_or(u32::MAX),
            })
        })
        .collect()
}

/// The list after attaching `hook` at `position`; `None` when the list already reads that way.
/// `last` on an attached hook leaves it where it is, so a repeated attach is a no-op.
pub(super) fn attach(
    list: &[String],
    hook: &str,
    position: HookPosition,
) -> Result<Option<Vec<String>>, AdminError> {
    let attached = list.iter().position(|n| n == hook);
    let mut next: Vec<String> = list.iter().filter(|n| *n != hook).cloned().collect();
    match position {
        HookPosition::Word(HookPositionWord::Last) => {
            if attached.is_some() {
                return Ok(None);
            }
            next.push(hook.to_owned());
        }
        HookPosition::Index(index) => {
            let index = usize::try_from(index).unwrap_or(usize::MAX);
            if index > next.len() {
                return Err(AdminError::Validation(format!(
                    "position {index} is past the end of the list (the last place is {})",
                    next.len()
                )));
            }
            next.insert(index, hook.to_owned());
        }
    }
    Ok((next != list).then_some(next))
}

/// The list after detaching `hook`; `None` when it was not attached.
pub(super) fn detach(list: &[String], hook: &str) -> Option<Vec<String>> {
    list.iter().any(|n| n == hook).then(|| {
        list.iter()
            .filter(|n| *n != hook)
            .cloned()
            .collect::<Vec<_>>()
    })
}

fn whole_list(point: &Point, list: &[String]) -> Result<DocumentRequest, AdminError> {
    let pointer = point.pointer();
    DocumentPatch::from_json(&busbar_contract::json::json!({"set": {pointer: list}}))
        .map(DocumentRequest::patch)
        .map_err(|error| AdminError::Validation(error.to_string()))
}

/// Everything refused before the transaction opens, each with its own closed reason.
fn admit(app: &App, hook: &str, point: &Point) -> Result<(), (AdminError, Option<Cond>)> {
    if !app.hook_registry.contains_key(hook) {
        return Err((
            AdminError::not_found(format!("hook `{hook}`")),
            Some(Cond::UnknownResource),
        ));
    }
    if app.base_hook_names.contains(hook) {
        return Err((
            AdminError::Conflict(format!(
                "hook `{hook}` is defined in the base config file; edit config.yaml (the API \
                 cannot silently shadow operator file config)"
            )),
            Some(Cond::BaseDefined),
        ));
    }
    if list_at(app, point).is_none() {
        return Err(point.missing());
    }
    Ok(())
}

fn refuse(
    action: &str,
    hook: &str,
    actor: &str,
    error: &AdminError,
    cond: Option<Cond>,
) -> Response {
    super::audit::AUDIT.record_by(
        action,
        &format!("hook:{hook}"),
        super::audit::OUTCOME_REJECTED,
        actor,
    );
    match cond {
        Some(cond) => err_json_cond(error, cond),
        None => err_json(error),
    }
}

async fn edit(
    handle: Arc<AppHandle>,
    principal: busbar_kernel::auth::AuthPrincipal,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    name: String,
    target: String,
    action: &'static str,
    // `Some` attaches at this position, `None` detaches.
    position: Option<HookPosition>,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = match if_match_version(&headers) {
        Ok(expected) => expected,
        Err(response) => return response,
    };
    let point = match Point::parse(&target) {
        Ok(point) => point,
        Err(error) => return refuse(action, &name, &actor, &error, Some(Cond::MalformedBody)),
    };
    if let Err((error, cond)) = admit(&handle.load(), &name, &point) {
        return refuse(action, &name, &actor, &error, cond);
    }
    let audit = EditAudit {
        action,
        resource: format!("hook:{name}"),
        origin: format!("{action} {target} by {actor}"),
        note: format!("{action} hook:{name} {target}"),
    };
    let planned = (point, name.clone());
    let plan: Planner = Box::new(move |app| {
        let (point, hook) = planned;
        let Some(list) = list_at(app, &point) else {
            return Err(point.missing().0);
        };
        let next = match position {
            Some(position) => attach(&list, &hook, position)?,
            None => Some(detach(&list, &hook).ok_or_else(|| {
                AdminError::not_found(format!(
                    "attachment of hook `{hook}` at `{}`",
                    target_of(&point)
                ))
            })?),
        };
        next.map(|next| whole_list(&point, &next)).transpose()
    });
    let committed = match apply(&handle, &actor, expected, audit, plan).await {
        Ok(committed) => committed,
        Err(response) => return *response,
    };
    committed.etag.attach(respond(
        StatusCode::OK,
        AdminService::new(response_snapshot(committed.installed).await)
            .get_hook(&name)
            .await,
    ))
}

fn target_of(point: &Point) -> String {
    match point {
        Point::Global(root) => root.clone(),
        Point::Definition { root, name } => format!("{root}.{name}"),
        Point::Section(section) => section.clone(),
        Point::Instance(section, instance) => format!("{section}.{instance}"),
    }
}

/// `PUT /hooks/{name}/attachments/{target}`.
pub(crate) async fn put_attachment(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path((name, target)): Path<(String, String)>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let request: HookAttachRequest = match json_body(&body, "hook attachment") {
        Ok(request) => request,
        Err(response) => return *response,
    };
    edit(
        handle,
        principal,
        headers,
        name,
        target,
        "hook.attach",
        Some(request.position),
    )
    .await
}

/// `DELETE /hooks/{name}/attachments/{target}`.
pub(crate) async fn delete_attachment(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path((name, target)): Path<(String, String)>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
) -> Response {
    edit(
        handle,
        principal,
        headers,
        name,
        target,
        "hook.detach",
        None,
    )
    .await
}
