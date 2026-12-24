// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the loader's bounds checks: where segments are mapped, and what may lie in which.

use super::*;

const READ: (bool, bool) = (true, false);
const CODE: (bool, bool) = (true, true);
const NONE: (bool, bool) = (false, false);

fn segments(of: &[(usize, usize, (bool, bool))]) -> Segments {
    let mapped = |&(start, end, (read, execute)): &(usize, usize, (bool, bool))| Mapped {
        start,
        end,
        read,
        execute,
    };
    Segments(of.iter().map(mapped).collect())
}

fn refused(got: Result<(), ImageError>) -> bool {
    matches!(got, Err(ImageError::Bounds("what")))
}

#[test]
fn a_segment_is_placed_relative_to_the_symbol_and_never_wraps() {
    assert_eq!(placed(0x5000, 0x1000, 0x2000, 0x10), Some((0x6000, 0x6010)));
    // An image loaded below the address its file prefers.
    assert_eq!(
        placed(0x5000, 0x18_0000, 0x17_f000, 0x10),
        Some((0x4000, 0x4010))
    );
    assert_eq!(placed(0x5000, 0x9000, 0x1000, 1), None, "below address 0");
    assert_eq!(
        placed(usize::MAX - 8, 0, 16, 1),
        None,
        "a start past the end"
    );
    assert_eq!(placed(0x5000, 0, 0, u64::MAX), None, "an end past the end");
}

#[test]
fn a_view_lies_in_one_readable_segment() {
    let mapped = segments(&[
        (0x1000, 0x2000, READ),
        (0x2000, 0x3000, READ),
        (0x3000, 0x4000, NONE),
    ]);
    assert!(mapped.check("what", 0x1ff8, 8, 8).is_ok());
    assert!(refused(mapped.check("what", 0x1ff8, 16, 8)), "across two");
    assert!(refused(mapped.check("what", 0x3000, 8, 8)), "unreadable");
    assert!(refused(mapped.check("what", 0x1001, 8, 8)), "misaligned");
    assert!(refused(mapped.check("what", usize::MAX - 7, 16, 8)));
    assert!(refused(mapped.check("what", 0, 8, 8)));
}

#[test]
fn an_entry_lies_in_an_executable_segment() {
    let mapped = segments(&[(0x1000, 0x2000, CODE), (0x2000, 0x3000, READ)]);
    assert!(mapped.check_code("what", 0x1000).is_ok());
    assert!(mapped.check_code("what", 0x1fff).is_ok());
    assert!(refused(mapped.check_code("what", 0x2000)), "data");
    assert!(refused(mapped.check_code("what", 0xfff)), "unmapped");
}

#[test]
fn access_is_read_from_each_formats_own_bits() {
    let elf = |p_flags| access(SegmentFlags::Elf { p_flags });
    assert_eq!(elf(object::elf::PF_R | object::elf::PF_X), CODE);
    assert_eq!(elf(object::elf::PF_R | object::elf::PF_W), READ);
    assert_eq!(elf(0), NONE);
    let macho = |initprot| {
        access(SegmentFlags::MachO {
            flags: 0,
            maxprot: 7,
            initprot,
        })
    };
    assert_eq!(macho(5), CODE);
    assert_eq!(macho(3), READ);
    assert_eq!(macho(0), NONE, "what it could become is not what it is");
    let coff = |characteristics| access(SegmentFlags::Coff { characteristics });
    assert_eq!(coff(0x6000_0020), CODE);
    assert_eq!(coff(0xC000_0040), READ);
    assert_eq!(access(SegmentFlags::None), NONE);
}
