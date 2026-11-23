// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{http_date_unix, retry_after_secs};

#[test]
fn accepts_each_http_date_form_and_rejects_extra_fields() {
    for date in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(http_date_unix(date, 784_111_777), Some(784_111_777));
        assert_eq!(http_date_unix(&format!("{date} extra"), 784_111_777), None);
    }
}

#[test]
fn an_obsolete_date_uses_the_full_fifty_year_boundary() {
    let start_of_2000 = 946_684_800;
    assert_eq!(
        retry_after_secs(b"Saturday, 01-Jan-50 00:00:00 GMT", start_of_2000),
        Some(1_577_923_200)
    );
    assert_eq!(
        retry_after_secs(b"Sunday, 01-Jan-50 00:00:01 GMT", start_of_2000),
        Some(0)
    );
}

#[test]
fn excess_date_fields_do_not_allocate() {
    let input = "Sun, 06 Nov 1994 08:49:37 GMT excess fields";
    let (allocations, date) = crate::alloc_counter::allocations_with(|| http_date_unix(input, 0));
    assert_eq!(date, None);
    assert_eq!(allocations, 0);
}
