// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller's credential has one holder that wipes on drop. The router's auth layer judges no
//! request of its own (BA-F-9: a non-admin request reaching it with no native admission is refused,
//! `one_authn_tests.rs`), so the custody pinned here is the line session's.

use std::sync::Arc;

/// A line session's credential (read from its environment variable) is moved into the admission
/// in a holder that wipes on drop: the admission task is its last holder.
#[test]
fn a_line_sessions_credential_enters_admission_in_a_wiping_holder() {
    fn wipes<T: zeroize::ZeroizeOnDrop, F>(
        _: fn(
            Arc<crate::state::App>,
            crate::limits::process_admission::RequestLease,
            Option<T>,
            Option<String>,
        ) -> F,
    ) {
    }
    wipes(crate::auth::admit::admit_session);
}
