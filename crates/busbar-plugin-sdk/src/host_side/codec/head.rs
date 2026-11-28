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
