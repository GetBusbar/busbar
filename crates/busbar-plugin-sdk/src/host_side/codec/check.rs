// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the generic check and narrate answers (§3 round 32, MIGRATE-INTERFACE M3, D295): the
//! ENDPOINT records a CHECK declares, whether an answer holds settled records or boot lines, and the BOOT_LINE
//! records of a `narrate` answer. Moved here from plugin-loader's instance code (one codec); core words the
//! refusal (its instance name, its code) around the reason these answer.

use crate::need::{egress, need_flag, op};
use crate::plugin::{ENDPOINT_DEST_MAX, ENDPOINTS_MAX};
use crate::records::{BOOT_LINE_INFO, BOOT_LINE_STDERR, BootLineRec, EndpointRec, Records, tag};

/// One ENDPOINT record a CHECK answer declared, bounds-checked.
pub struct EndpointRead<'o> {
    /// The need op the plugin will use: `op::OPEN` or `op::FETCH`.
    pub op: u32,
    /// The `NeedRec.flags` encoding: TLS bits 0..=3 and the egress class in bits 16..=19.
    pub flags: u32,
    /// The destination, at most `ENDPOINT_DEST_MAX` bytes of UTF-8.
    pub dest: &'o str,
}

/// The ENDPOINT records of a CHECK answer, in answer order, each handed to `f`. More than 16, a dest over 2,048
/// bytes or not UTF-8, an op other than OPEN/FETCH, an egress above `LOOPBACK_ALLOWED`, or any stray flag bit is
/// `Err(why)`; `f`'s own refusal (core's) ends the walk with its reason.
pub fn read_endpoints<'o>(
    answer: &'o [u8],
    f: &mut dyn FnMut(EndpointRead<'o>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut count = 0;
    for rec in Records::new(answer) {
        let rec = rec.map_err(|_| "malformed record")?;
        if rec.tag != tag::ENDPOINT {
            continue;
        }
        if count == ENDPOINTS_MAX {
            return Err("more than 16");
        }
        let (head, dest) = rec.pod_tail::<EndpointRec>().map_err(|_| "bad size")?;
        if head.op != op::OPEN && head.op != op::FETCH {
            return Err("op");
        }
        let known = need_flag::TLS_MASK | need_flag::EGRESS_MASK;
        let class = (head.flags & need_flag::EGRESS_MASK) >> need_flag::EGRESS_SHIFT;
        if head.flags & !known != 0 || class > egress::LOOPBACK_ALLOWED {
            return Err("flags");
        }
        if dest.len() > ENDPOINT_DEST_MAX {
            return Err("dest over 2,048 bytes");
        }
        let dest = core::str::from_utf8(dest).map_err(|_| "dest not UTF-8")?;
        f(EndpointRead {
            op: head.op,
            flags: head.flags,
            dest,
        })?;
        count += 1;
    }
    Ok(())
}

/// Whether `answer` holds a record tagged one of `tags` (before any malformed record); `Err` when a malformed
/// record comes first.
pub fn holds_any(answer: &[u8], tags: &[u16]) -> Result<bool, super::Invalid> {
    for rec in Records::new(answer) {
        let rec = rec.map_err(|_| super::Invalid)?;
        if tags.contains(&rec.tag) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The settled records a check answer may hold only from an image whose D_FORMATS states `FMT_CHECK_SETTLES`.
pub const SETTLED_TAGS: [u16; 2] = [tag::CONFIG, tag::CORE_CFG];

/// One boot line a plane narrated: to stderr (`true`) or as an info event (`false`), and its text.
pub struct BootLineRead<'o> {
    pub stderr: bool,
    pub text: &'o str,
}

/// The BOOT_LINE records of a `narrate` answer, in answer order, each handed to `f`. Any other record, a kind other
/// than BOOT_LINE_STDERR or BOOT_LINE_INFO, a nonzero `_r` or a line that is not UTF-8 is `Err(why)`.
pub fn read_boot_lines<'o>(
    answer: &'o [u8],
    f: &mut dyn FnMut(BootLineRead<'o>),
) -> Result<(), &'static str> {
    for rec in Records::new(answer) {
        let rec = rec.map_err(|_| "answered a malformed record")?;
        if rec.tag != tag::BOOT_LINE {
            return Err("answered a record that is not a boot line");
        }
        let (head, text) = rec
            .pod_tail::<BootLineRec>()
            .map_err(|_| "answered a boot line without its BootLineRec")?;
        let stderr = match (head.kind, head._r) {
            (BOOT_LINE_STDERR, 0) => true,
            (BOOT_LINE_INFO, 0) => false,
            _ => return Err("answered a boot line of an unknown kind"),
        };
        let text =
            core::str::from_utf8(text).map_err(|_| "answered a boot line that is not UTF-8")?;
        f(BootLineRead { stderr, text });
    }
    Ok(())
}
