// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The production [`Wires`] (IF §12.19): a CARRIER_STDIO generation is a child process core spawns itself, a
//! core HTTP carrier one is a held request sent through [`HeldHttp`].
//!
//! The child starts in `StdioCommand.cwd` with exactly `argv` and the resolved `env` (nothing inherited), stdin and
//! stdout piped to the carrier, and is killed when its generation ends (the [`Child`] is the wire's `hold`). A
//! `LocalProgram` pin is checked against the path that will be spawned before the child exists, so not one byte is
//! written to a program the operator did not approve. The kernel opens no socket: the held HTTP request is the
//! connector's ([`HeldHttp`] is its seam, judged by the same guard as every dial).

use std::process::Stdio;
use std::sync::Arc;

use busbar_contract::secret_ref::SecretRef;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::CARRIER_STDIO;
use busbar_plugin_sdk::records::tag;
use busbar_ports::plane::core_carrier;
use tokio::io::AsyncRead;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use super::carrier::{Wire, Wires};
use super::ChannelReq;
use crate::plugin_records::RecordsDenied;
use crate::upstreams::{ProgramPin, StdioCommand, UpstreamDef};

/// How a child's `env` references turn into values (custody, at spawn: every respawn resolves again, so a rotated
/// secret reaches the next child). `None` = a reference that does not resolve: the child is not spawned.
pub trait SpawnSecrets: Send + Sync + 'static {
    fn resolve<'a>(&'a self, secret: &'a SecretRef) -> BoxFut<'a, Option<String>>;
}

/// One held request: the head a core HTTP carrier CHANNEL stated, and what the far end sends back.
pub struct HeldRequest<'a> {
    pub method: &'a str,
    /// Path and query as the plane wrote them.
    pub path: &'a str,
    pub headers: Vec<(&'a str, &'a [u8])>,
    pub body: &'a [u8],
    pub storage: busbar_contract::storage::StorageSource,
    /// The channel is CH_PER_CALLER: it belongs to one verified subject, so it may present that subject's own
    /// connection grant (a caller-mode registration). A shared channel never does.
    pub per_caller: bool,
    /// That subject (its verified ID_SUBJECT); `None` = no principal.
    pub principal: Option<&'a str>,
}

/// Sends a held request to a configured upstream and relays its response body. The connector judges the dial
/// (egress class, plaintext only when the instance accepts it) and adds the upstream's credential; a refused dial or
/// a non-2xx answer is `Unavailable`.
pub trait HeldHttp: Send + Sync + 'static {
    fn available(&self, _upstream: &UpstreamDef) -> bool {
        true
    }
    fn open<'a>(
        &'a self,
        upstream: &'a UpstreamDef,
        request: HeldRequest<'a>,
    ) -> BoxFut<'a, Result<Box<dyn AsyncRead + Send + Unpin>, RecordsDenied>>;
}

/// One spawned child: its piped stdin and stdout, and what stops it when dropped (the wire's `hold`).
pub struct Spawned {
    pub stdin: ChildStdin,
    pub stdout: ChildStdout,
    /// Dropping it stops the child (and, under [`ChildSpawn`] implementations that contain it, every process the
    /// child started).
    pub hold: Box<dyn Send>,
}

/// How a configured `command` is started once its argv, env and working directory are set. The kernel has no
/// `unsafe` and links no OS process-group code, so containment of the child's whole process tree (a group kill, a
/// Windows Job) is the composition root's ([`PlainSpawn`] kills the child alone, the old behaviour).
pub trait ChildSpawn: Send + Sync + 'static {
    /// Starts `command` (stdin and stdout piped, stderr inherited, `kill_on_drop` set by the caller). `None` = it
    /// could not be started or contained: the generation does not open.
    fn spawn<'a>(&'a self, command: &'a mut Command) -> BoxFut<'a, Option<Spawned>>;
}

/// [`ChildSpawn`] with tokio alone: dropping the hold kills the child; a process it forked survives it.
pub struct PlainSpawn;

impl ChildSpawn for PlainSpawn {
    fn spawn<'a>(&'a self, command: &'a mut Command) -> BoxFut<'a, Option<Spawned>> {
        Box::pin(async move {
            let mut child: Child = command
                .spawn()
                .inspect_err(
                    |error| tracing::warn!(error = %error, "could not start a channel child"),
                )
                .ok()?;
            let stdin = child.stdin.take()?;
            let stdout = child.stdout.take()?;
            Some(Spawned {
                stdin,
                stdout,
                hold: Box::new(child),
            })
        })
    }
}

/// [`Wires`] over child processes and [`HeldHttp`].
pub struct ProcessWires {
    secrets: Arc<dyn SpawnSecrets>,
    http: Option<Arc<dyn HeldHttp>>,
    spawn: Arc<dyn ChildSpawn>,
}

impl ProcessWires {
    /// `http` = `None`: no core HTTP carrier channel can open. Children are started by [`PlainSpawn`] until
    /// [`ProcessWires::spawning`] names another.
    #[must_use]
    pub fn new(secrets: Arc<dyn SpawnSecrets>, http: Option<Arc<dyn HeldHttp>>) -> Self {
        Self {
            secrets,
            http,
            spawn: Arc::new(PlainSpawn),
        }
    }

    /// Children are started (and contained) by `spawn`.
    #[must_use]
    pub fn spawning(mut self, spawn: Arc<dyn ChildSpawn>) -> Self {
        self.spawn = spawn;
        self
    }

    async fn child(
        &self,
        upstream: &UpstreamDef,
        req: &ChannelReq<'_>,
    ) -> Result<Wire, RecordsDenied> {
        req.check_command(upstream)?;
        let command = upstream.command.as_ref().ok_or(RecordsDenied::Invalid)?;
        let (program, args) = command.argv.split_first().ok_or(RecordsDenied::Invalid)?;
        pinned(command, program).await?;
        let mut spawn = Command::new(&**program);
        spawn.args(args.iter().map(|arg| &**arg)).env_clear();
        for (name, secret) in &command.env {
            let value = self
                .secrets
                .resolve(secret)
                .await
                .ok_or(RecordsDenied::Unavailable)?;
            spawn.env(&**name, value);
        }
        if let Some(cwd) = &command.cwd {
            spawn.current_dir(&**cwd);
        }
        spawn
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        req.check_command(upstream)?;
        let spawned = self
            .spawn
            .spawn(&mut spawn)
            .await
            .ok_or(RecordsDenied::Unavailable)?;
        req.check_command(upstream)?;
        Ok(Wire {
            read: Box::new(spawned.stdout),
            write: Some(Box::new(spawned.stdin)),
            hold: spawned.hold,
        })
    }

    async fn held(
        &self,
        upstream: &UpstreamDef,
        req: &ChannelReq<'_>,
        storage: busbar_contract::storage::StorageSource,
    ) -> Result<Wire, RecordsDenied> {
        let http = self.http.as_ref().ok_or(RecordsDenied::Unavailable)?;
        let (mut method, mut path) = (None, None);
        let mut headers = Vec::new();
        let mut body = Vec::new();
        for rec in req.head {
            let rec = rec.map_err(|_| RecordsDenied::Invalid)?;
            match rec.tag {
                tag::H_METHOD => method = Some(rec.text().map_err(|_| RecordsDenied::Invalid)?),
                tag::H_PATH => path = Some(rec.text().map_err(|_| RecordsDenied::Invalid)?),
                tag::PAIR => headers.push(rec.pair().map_err(|_| RecordsDenied::Invalid)?),
                tag::FACT_TEXT if req.flags & busbar_plugin_sdk::plane::CH_WATCH != 0 => {}
                busbar_plugin_sdk::plane::tag::UP_BODY
                    if req.flags & busbar_plugin_sdk::plane::CH_WATCH != 0 =>
                {
                    if rec.body.len()
                        > busbar_plugin_sdk::plane::CH_BODY_MAX.saturating_sub(body.len())
                    {
                        return Err(RecordsDenied::Invalid);
                    }
                    body.extend_from_slice(rec.body);
                }
                _ => return Err(RecordsDenied::Invalid),
            }
        }
        let (Some(method), Some(path)) = (method, path) else {
            return Err(RecordsDenied::Invalid);
        };
        let read = http
            .open(
                upstream,
                HeldRequest {
                    method,
                    path,
                    headers,
                    body: &body,
                    storage,
                    per_caller: req.flags & busbar_plugin_sdk::plane::CH_PER_CALLER != 0,
                    principal: req.principal,
                },
            )
            .await?;
        Ok(Wire {
            read,
            write: None,
            hold: Box::new(()),
        })
    }
}

/// A `LocalProgram` pin: the spawned path is the approved one (absolute, and the same file once links resolve).
async fn pinned(command: &StdioCommand, program: &str) -> Result<(), RecordsDenied> {
    let ProgramPin::LocalProgram { key } = &command.pin else {
        return Ok(());
    };
    let (program, key) = (program.to_owned(), key.to_string());
    let same = tokio::task::spawn_blocking(move || {
        let (spawned, approved) = (std::fs::canonicalize(&program), std::fs::canonicalize(&key));
        program == key
            && matches!((spawned, approved), (Ok(spawned), Ok(approved)) if spawned == approved)
    })
    .await
    .unwrap_or(false);
    if same {
        Ok(())
    } else {
        Err(RecordsDenied::Invalid)
    }
}

impl Wires for ProcessWires {
    fn open_held<'a>(
        &'a self,
        upstream: &'a UpstreamDef,
        req: &'a ChannelReq<'a>,
        storage: busbar_contract::storage::StorageSource,
    ) -> BoxFut<'a, Result<Wire, RecordsDenied>> {
        Box::pin(self.held(upstream, req, storage))
    }
    fn available(&self, upstream: &UpstreamDef) -> bool {
        self.http
            .as_ref()
            .is_some_and(|http| http.available(upstream))
    }
    fn open<'a>(
        &'a self,
        upstream: &'a UpstreamDef,
        req: &'a ChannelReq<'a>,
    ) -> BoxFut<'a, Result<Wire, RecordsDenied>> {
        Box::pin(async move {
            match req.carrier {
                CARRIER_STDIO => self.child(upstream, req).await,
                core_carrier::HTTP => self.held(upstream, req, req.budget.storage()).await,
                _ => Err(RecordsDenied::Invalid),
            }
        })
    }
}
