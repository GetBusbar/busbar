// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AUDIT_REREAD: an idle audit stream reads the log again at least once a second.

use super::*;

#[test]
fn audit_reread_waits_at_most_one_second_between_reads() {
    assert_eq!(AUDIT_REREAD, Duration::from_secs(1));
    assert_eq!(
        reread_wait(Duration::from_millis(999)),
        Duration::from_millis(999)
    );
    assert_eq!(reread_wait(Duration::from_secs(1)), Duration::from_secs(1));
    assert_eq!(
        reread_wait(Duration::from_millis(1001)),
        Duration::from_secs(1)
    );
    assert_eq!(reread_wait(Duration::from_secs(30)), Duration::from_secs(1));
}
