// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! G04 (boundary plan): core names no vendor credential field. The head fields core withholds by a list
//! of its own are the generic three (`authorization`, `proxy-authorization`, `cookie`); every other client
//! credential field is the distribution's packaging data, stated by the composition root in every build
//! before any configuration is read (designer 2A-sec-A 16:22 B1), never a literal of core's.

use crate::plane_driver::port::CLIENT_CREDENTIAL_FIELDS;

#[test]
fn core_withholds_by_a_list_of_its_own_only_the_generic_three() {
    assert_eq!(
        CLIENT_CREDENTIAL_FIELDS.as_slice(),
        ["authorization", "proxy-authorization", "cookie"].as_slice(),
        "core's own list names the generic three only"
    );
}
