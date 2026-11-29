// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A line diff of two canonical texts (the A1 proof: every changed line is a listed contract change). Lines
//! only in `old` print as `- `, only in `new` as `+ `, each under the `/* == section == */` line it is in.

/// The changed lines of `new` against `old`, grouped under their section line; empty when equal.
pub fn diff(old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let n = a.len();
    let m = b.len();
    // lcs[i][j] = the longest common subsequence of a[i..] and b[j..].
    let mut lcs = vec![0u32; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[at(i, j)] = if a[i] == b[j] {
                lcs[at(i + 1, j + 1)] + 1
            } else {
                lcs[at(i + 1, j)].max(lcs[at(i, j + 1)])
            };
        }
    }
    let mut out = String::new();
    let mut section = "";
    let mut shown = String::new();
    let note = |out: &mut String, section: &str, shown: &mut String, line: String| {
        if *shown != section {
            out.push_str(section);
            out.push('\n');
            *shown = section.to_string();
        }
        out.push_str(&line);
        out.push('\n');
    };
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            if a[i].starts_with("/* == ") {
                section = a[i];
            }
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[at(i, j + 1)] >= lcs[at(i + 1, j)]) {
            if b[j].starts_with("/* == ") {
                section = b[j];
            }
            note(&mut out, section, &mut shown, format!("+ {}", b[j]));
            j += 1;
        } else {
            note(&mut out, section, &mut shown, format!("- {}", a[i]));
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_texts_have_no_diff() {
        assert_eq!(diff("a\nb\n", "a\nb\n"), "");
    }

    #[test]
    fn a_changed_line_shows_once_each_side_under_its_section() {
        let old = "/* == s == */\n#define A 1\n#define B 2\n";
        let new = "/* == s == */\n#define A 1\n#define B 3\n#define C 4\n";
        assert_eq!(
            diff(old, new),
            "/* == s == */\n+ #define B 3\n+ #define C 4\n- #define B 2\n"
        );
    }
}
