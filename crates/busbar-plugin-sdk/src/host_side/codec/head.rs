// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the head vocabulary (`vocab::head1`) a transport hands up: a head's H_STATUS and its PAIR
//! fields. Core applies HTTP's own rules (hop-by-hop fields, content-length) to what these read.

use crate::records::{RecErr, Records, U32Rec, tag};

/// What one head record states.
pub enum HeadPart<'o> {
    Status(u32),
    Field(&'o str, &'o [u8]),
}

/// Why a head did not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadFault {
    /// A record does not frame.
    Record,
    /// An H_STATUS is not one U32Rec.
    Status,
    /// A PAIR does not read.
    Field,
}

/// Every H_STATUS and PAIR of a head, in order, handed to `f`; other records are skipped.
pub fn head_parts<'o>(records: &'o [u8], f: &mut dyn FnMut(HeadPart<'o>)) -> Result<(), HeadFault> {
    for record in Records::new(records) {
        let record = record.map_err(|_| HeadFault::Record)?;
        match record.tag {
            tag::H_STATUS => f(HeadPart::Status(
                record.pod::<U32Rec>().map_err(|_| HeadFault::Status)?.value,
            )),
            tag::PAIR => {
                let (name, value) = record.pair().map_err(|_| HeadFault::Field)?;
                f(HeadPart::Field(name, value));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The PAIR fields of a head, in order; a malformed record is an `Err` item.
pub fn head_fields(records: &[u8]) -> impl Iterator<Item = Result<(&str, &[u8]), RecErr>> {
    Records::new(records).filter_map(|record| match record {
        Ok(record) if record.tag == tag::PAIR => Some(record.pair()),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    })
}

/// The first H_STATUS of a head, read up to its first malformed record; `None` when none reads.
pub fn first_status(head: &[u8]) -> Option<u32> {
    Records::new(head)
        .map_while(Result::ok)
        .find(|record| record.tag == tag::H_STATUS)
        .and_then(|record| record.pod::<U32Rec>().ok())
        .map(|status| status.value)
}

/// A request head a server-role transport hands up: H_METHOD, H_PATH, H_AUTHORITY, H_SCHEME at most once each, and
/// PAIR fields, nothing else.
pub struct RequestHeadRead<'o> {
    pub method: Option<&'o str>,
    pub path: Option<&'o str>,
    pub authority: Option<&'o str>,
    pub scheme: Option<&'o str>,
    /// How many PAIR fields, and their name and value bytes in total.
    pub fields: usize,
    pub field_bytes: usize,
}

/// Why a request head did not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestHeadFault {
    /// Malformed, a text stated twice, or a record a request head does not hold.
    Invalid,
    /// An H_PATH past `max_target` bytes, or more than `max_fields` fields (the host's caps).
    TooLarge,
    /// The field byte total does not fit a `usize`.
    Capacity,
}

/// Reads a request head (the host's caps as arguments); the PAIR fields themselves are [`head_fields`].
pub fn read_request_head(
    bytes: &[u8],
    max_target: usize,
    max_fields: usize,
) -> Result<RequestHeadRead<'_>, RequestHeadFault> {
    let add = |left: usize, right: usize| left.checked_add(right).ok_or(RequestHeadFault::Capacity);
    let (mut method, mut path, mut authority, mut scheme) = (None, None, None, None);
    let mut fields = 0usize;
    let mut field_bytes = 0usize;
    for record in Records::new(bytes) {
        let record = record.map_err(|_| RequestHeadFault::Invalid)?;
        match record.tag {
            tag::H_METHOD | tag::H_PATH | tag::H_AUTHORITY | tag::H_SCHEME => {
                let text = record.text().map_err(|_| RequestHeadFault::Invalid)?;
                let destination = match record.tag {
                    tag::H_METHOD => &mut method,
                    tag::H_PATH => &mut path,
                    tag::H_AUTHORITY => &mut authority,
                    _ => &mut scheme,
                };
                if destination.replace(text).is_some() {
                    return Err(RequestHeadFault::Invalid);
                }
                if record.tag == tag::H_PATH && text.len() > max_target {
                    return Err(RequestHeadFault::TooLarge);
                }
            }
            tag::PAIR => {
                let (name, value) = record.pair().map_err(|_| RequestHeadFault::Invalid)?;
                fields = add(fields, 1)?;
                if fields > max_fields {
                    return Err(RequestHeadFault::TooLarge);
                }
                field_bytes = add(add(field_bytes, name.len())?, value.len())?;
            }
            _ => return Err(RequestHeadFault::Invalid),
        }
    }
    Ok(RequestHeadRead {
        method,
        path,
        authority,
        scheme,
        fields,
        field_bytes,
    })
}
