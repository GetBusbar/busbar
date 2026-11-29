// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECRET ADAPTER: `typed::secret::Secret` on the rc.2 secret kind (`kinds::secret`, abi 2). It alone knows the
//! secret vocabulary on the wire: the CONFIG record a reference arrives in, the VALUE record and the F_LEASE_S fact
//! an answer is, and the D_REF_SCHEMA / D_RESOLVES_OFFLINE / D_SUGAR / D_CEILING describe items. Swapping the
//! secret wire means rewriting this file; no plugin source changes.

use super::secret::{Role, Secret};
use super::{Ctx, Fail};
use crate::host::Host;
use crate::need::ChainBytes;
use crate::plugin::Describe;
use crate::records::{Full, Records, Reply, Writer, record_size, tag};
use crate::secret as wire;

/// The resolved value's sink: `put` the secret bytes once, then `lease_s` if the backend leased it. On rc.2 it is
/// the answer buffer the bridge appends to the host's block, sized once so it never grows (a growth would leave an
/// unwiped copy); the buffer wipes itself on drop.
pub struct Value<'o> {
    reply: Reply,
    _out: core::marker::PhantomData<&'o mut ()>,
}

/// One FACT record (head and `FactRec`), the room a lease takes after the value.
const LEASE_ROOM: usize = 24;

impl Value<'_> {
    /// The secret bytes, exactly as resolved.
    pub fn put(&mut self, value: &[u8]) -> Result<(), Fail> {
        let room = record_size(value.len()).and_then(|n| n.checked_add(LEASE_ROOM));
        self.reply = Reply::with_capacity(room.ok_or(Full)?);
        Ok(self.reply.put(wire::tag::VALUE, value)?)
    }

    /// The backend's lease on the value, in seconds. Core alone turns it into a cache TTL.
    pub fn lease_s(&mut self, seconds: u64) -> Result<(), Fail> {
        Ok(self.reply.put_fact(wire::F_LEASE_S, seconds)?)
    }
}

/// The legacy `Secret::resolve` of a typed source: the reference is read in place in the chain's first poll; a
/// source that answers at once never awaits.
pub fn resolve<'p, T: Secret>(
    p: &'p T,
    h: &'static Host,
    reference: ChainBytes,
) -> impl Future<Output = Result<Reply, Fail>> + Send + 'p {
    async move {
        let (cx, mut out) = (
            Ctx::new(h),
            Value {
                reply: Reply::new(),
                _out: core::marker::PhantomData,
            },
        );
        let pending = reference.with(|request| p.resolve(cx, settings(request), &mut out))?;
        if let Some(pending) = pending {
            p.fetch(cx, pending, &mut out).await?;
        }
        Ok(out.reply)
    }
}

/// The reference's settings inside a resolve request: the body of its one leading CONFIG record (the loader's
/// `encode_reference`). No such record is no settings at all, which a source refuses (fail-closed).
fn settings(request: &[u8]) -> &[u8] {
    Records::new(request)
        .next()
        .and_then(Result::ok)
        .filter(|rec| rec.tag == tag::CONFIG)
        .map_or(&b""[..], |rec| rec.body)
}

/// `Open::describe` for a secret source, the whole of it in the rc.2 order: the schema and the plugin's own items,
/// then the ceiling, D_REF_SCHEMA, D_RESOLVES_OFFLINE and D_SUGAR.
pub fn describe<T: Secret>(d: &mut Describe<'_>) {
    super::adapter::describe_head::<T>(d);
    if T::CEILING_US != 0 {
        d.ceiling_us(wire::M_RESOLVE, T::CEILING_US);
    }
    if !T::REF_SCHEMA.is_empty() {
        ref_schema(d, T::REF_SCHEMA);
    }
    if T::OFFLINE {
        d.item(wire::tag::D_RESOLVES_OFFLINE, &[]);
    }
    if let Some(s) = T::SUGAR {
        let role = match s.role {
            Role::None => wire::SUGAR_ROLE_NONE,
            Role::Fill => wire::SUGAR_ROLE_FILL,
            Role::Path => wire::SUGAR_ROLE_PATH,
        };
        let flags = if s.alias { wire::SUGAR_ALIAS } else { 0 };
        let texts = [s.word, s.key, s.shown, s.names];
        d.item_pod_nested(wire::tag::D_SUGAR, &wire::SugarRec { role, flags }, |n| {
            texts.into_iter().try_for_each(|t| n.put_text(tag::TEXT, t))
        });
    }
}

/// D_REF_SCHEMA at a position of the plugin's choosing, from its `Plugin::describe` (then `REF_SCHEMA` is empty).
pub fn ref_schema(d: &mut Describe<'_>, schema: &str) {
    d.item_text(wire::tag::D_REF_SCHEMA, schema);
}

/// `typed_plugin!(Secret, T, ..)`'s kind arm: the legacy secret trait over the typed one.
#[doc(hidden)]
#[macro_export]
macro_rules! __typed_secret {
    ($T:ty) => {
        impl $crate::Secret for $T {
            fn resolve(
                &self,
                h: &'static $crate::__wire::host::Host,
                reference: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::secret_adapter::resolve(self, h, reference)
            }
        }
    };
}
