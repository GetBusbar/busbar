// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The quarantine note a written journal can carry: a `ChainBreak` body naming a hole in the
//! chain. Journals already written hold these, so the reader stays.

/// Where a quarantine leaves a hole in the journal's chain, and the only place a chain may skip
/// numbers or a link and still verify. See [`crate::journal::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bridge {
    /// The last record kept before the hole.
    pub before: (u64, u64),
    /// The first record kept after it, or `None` when the chain resumes with whatever is written
    /// next.
    pub after: Option<(u64, u64)>,
}

/// What a quarantine's `ChainBreak` body says about where the set-aside bytes were: the segment, the
/// first byte, and the hole they leave in the chain. Read back so that a chain carrying the break
/// verifies across the hole it names, and so that a hole re-found at a later boot is not recorded a
/// second time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineNote {
    /// Which segment.
    pub segment: u64,
    /// The first byte set aside.
    pub offset: u64,
    /// The hole it names in the chain, on a body that names one.
    pub bridge: Option<Bridge>,
}

impl QuarantineNote {
    /// Read a quarantine `ChainBreak` body back. `None` for any other body.
    #[must_use]
    pub fn read(body: &[u8]) -> Option<Self> {
        let mut r = crate::journal::BodyReader::new(body);
        if r.text()? != QUARANTINE_BODY_TAG {
            return None;
        }
        let _segment_file = r.text()?;
        let segment = r.num()?;
        let offset = r.num()?;
        let _damage_at = r.num()?;
        let _bytes = r.num()?;
        let _kept = r.text()?;
        let _at = r.num()?;
        let _count = r.num()?;

        let bridge = read_bridge(&mut r);
        Some(QuarantineNote {
            segment,
            offset,
            bridge,
        })
    }
}

/// Read the optional bridge after the fixed fields. Both presence flags use the values 0 and 1.
fn read_bridge(r: &mut crate::journal::BodyReader<'_>) -> Option<Bridge> {
    if r.num()? != 1 {
        return None;
    }
    let before = (r.num()?, r.num()?);
    let has_after = r.num()?;
    let after = (r.num()?, r.num()?);
    let after = match has_after {
        0 => None,
        1 => Some(after),
        _ => return None,
    };
    Some(Bridge { before, after })
}

/// The first field of a quarantine's `ChainBreak` body, which tells it apart from the break an
pub const QUARANTINE_BODY_TAG: &str = "journal-quarantine";

#[cfg(test)]
mod tests {
    use super::{read_bridge, Bridge};
    use crate::journal::{BodyReader, BodyWriter};

    #[test]
    fn bridge_flags_use_only_the_defined_values() {
        assert_eq!(read_bridge(&mut BodyReader::new(&[])), None);

        for (has_before, has_after, expected) in [
            (0, 1, None),
            (2, 1, None),
            (
                1,
                0,
                Some(Bridge {
                    before: (7, 4),
                    after: None,
                }),
            ),
            (
                1,
                1,
                Some(Bridge {
                    before: (7, 4),
                    after: Some((7, 6)),
                }),
            ),
            (1, 2, None),
        ] {
            let mut suffix = BodyWriter::new();
            suffix
                .num(has_before)
                .num(7)
                .num(4)
                .num(has_after)
                .num(7)
                .num(6);
            let suffix = suffix.finish();
            assert_eq!(
                read_bridge(&mut BodyReader::new(&suffix)),
                expected,
                "flags ({has_before}, {has_after})"
            );
        }
    }
}
