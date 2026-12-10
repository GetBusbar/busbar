// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn intern_name_reuses_the_same_allocation_for_a_repeated_name() {
    let a1 = intern_name("plugin-a-unique-for-this-test");
    let a2 = intern_name("plugin-a-unique-for-this-test");
    assert_eq!(
        a1.as_ptr(),
        a2.as_ptr(),
        "the same name must reuse the SAME leaked allocation, not leak a fresh one each call"
    );
    let b = intern_name("plugin-b-unique-for-this-test");
    assert_ne!(
        a1.as_ptr(),
        b.as_ptr(),
        "a different name is a different allocation"
    );
    assert_eq!(b, "plugin-b-unique-for-this-test");
}

#[test]
fn is_library_file_matches_only_this_platforms_extension() {
    let expected_ext = if cfg!(target_os = "windows") {
        ".dll"
    } else if cfg!(target_os = "macos") {
        ".dylib"
    } else {
        ".so"
    };
    assert!(is_library_file(&format!("libfoo{expected_ext}")));
    assert!(!is_library_file("libfoo.txt"));
    assert!(!is_library_file("libfoo"));
    assert!(!is_library_file("README.md"));

    for other_ext in [".dll", ".dylib", ".so"] {
        if other_ext == expected_ext {
            continue;
        }
        assert!(
            !is_library_file(&format!("libfoo{other_ext}")),
            "a foreign platform's library extension ({other_ext}) must be rejected on this \
                 platform (expects {expected_ext})"
        );
    }
}

#[test]
fn list_plugin_files_filters_to_libraries_only_and_sorts() {
    let dir = std::env::temp_dir().join(format!(
        "busbar-list-plugin-files-{}-{}",
        std::process::id(),
        {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            format!(
                "{}-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos()),
                line!(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
        }
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ext = if cfg!(target_os = "windows") {
        ".dll"
    } else if cfg!(target_os = "macos") {
        ".dylib"
    } else {
        ".so"
    };
    std::fs::write(dir.join(format!("zzz{ext}")), b"not a real library").unwrap();
    std::fs::write(dir.join(format!("aaa{ext}")), b"not a real library either").unwrap();
    std::fs::write(dir.join("readme.txt"), b"not a library at all").unwrap();
    let files = list_plugin_files(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        files,
        vec![format!("aaa{ext}"), format!("zzz{ext}")],
        "only library-extension files, sorted, no dlopen (garbage bytes never rejected here)"
    );
}

#[test]
fn the_library_extension_match_uses_this_filesystems_case_rule() {
    let dir = std::env::temp_dir().join(format!("busbar-libext-case-{}-{}", std::process::id(), {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "{}-{}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            line!(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }));
    std::fs::create_dir_all(&dir).unwrap();
    let upper = if cfg!(target_os = "windows") {
        "shouty.DLL"
    } else if cfg!(target_os = "macos") {
        "shouty.DYLIB"
    } else {
        "shouty.SO"
    };
    std::fs::write(dir.join(upper), b"not a real library").unwrap();
    let files = list_plugin_files(&dir);
    let _ = std::fs::remove_dir_all(&dir);

    #[cfg(target_os = "windows")]
    assert_eq!(
        files,
        vec![upper.to_string()],
        "NTFS is case-insensitive: an uppercase extension names a loadable DLL and must be listed"
    );
    #[cfg(not(target_os = "windows"))]
    assert!(
        files.is_empty(),
        "unix filenames are case-sensitive: {upper} is not the library the loader would resolve, so \
         it must not be reported as one (got {files:?})"
    );
}

#[test]
fn plugin_library_filename_matches_this_platforms_naming_convention() {
    let name = plugin_library_filename("busbar_foo_plugin");
    if cfg!(target_os = "windows") {
        assert_eq!(name, "busbar_foo_plugin.dll");
    } else if cfg!(target_os = "macos") {
        assert_eq!(name, "libbusbar_foo_plugin.dylib");
    } else {
        assert_eq!(name, "libbusbar_foo_plugin.so");
    }
}

#[path = "ffi_guard_tests.rs"]
mod ffi_guard_tests;

/// LIM-SESSION_CEILING_MAX_S (adapters/plane.rs): a plane's stated session ceiling
/// (D_SESSION_CEILING_S) is at most the whole seconds the engine's nanosecond clock holds
/// (u64::MAX / 1e9). A describe stating exactly that loads with it; one second more, or 0, is
/// refused as `describe.session_ceiling_s`.
#[test]
fn session_ceiling_max_s_admits_n_and_refuses_n_plus_one() {
    use crate::adapters::plane::{decode_describe, DescribeInvalid};
    use busbar_plugin_sdk::plane::{self as p, tag as t};
    use busbar_plugin_sdk::records::{tag as g, Records, Reply, U64Rec, Writer};
    let max = u64::MAX / 1_000_000_000;
    let stating = |seconds: u64| {
        let mut r = Reply::new();
        let route = 1;
        r.put_pod(
            t::D_ROUTE_CALLER,
            &p::RouteCallerRec {
                route,
                class: p::CALLER_HOLDER,
            },
        )
        .unwrap();
        r.put_pod_tail(
            t::D_ROUTE,
            &p::RouteRec {
                route,
                methods: busbar_plugin_sdk::host_side::codec::plane::describe::METHOD_POST,
                flags: 0,
                auth: 0,
            },
            b"/v1/chat",
        )
        .unwrap();
        r.put_pod_tail(
            t::D_ROUTE_ADMISSION,
            &p::RouteAdmissionRec {
                route,
                scope: p::SCOPE_NONE,
                money: p::MONEY_NONE,
                callers: p::CALLERS_SHARED,
            },
            b"",
        )
        .unwrap();
        r.put_text(t::D_PROVIDER_PROTOCOL, "word-a").unwrap();
        r.put(g::D_LEDGER, b"tokens.in").unwrap();
        r.put(
            g::D_LEDGER_SUM,
            &busbar_plugin_sdk::unit_sum::body("tokens", &["tokens.in"]).unwrap(),
        )
        .unwrap();
        r.put_pod(t::D_SESSION_CEILING_S, &U64Rec { value: seconds })
            .unwrap();
        decode_describe(Records::new(r.as_bytes()), p::ALL, 0).map(|d| d.session_ceiling_s)
    };
    assert_eq!(
        stating(max),
        Ok(Some(max)),
        "the clock's whole seconds load"
    );
    for refused in [max + 1, 0] {
        assert_eq!(
            stating(refused),
            Err(DescribeInvalid("describe.session_ceiling_s")),
            "{refused} s is refused"
        );
    }
}
