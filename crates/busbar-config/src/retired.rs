// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The launch variables 1.5.5 read and 1.6.0 retired (BUSBAR-3029). An old launcher is converted, never refused:
//! boot and `--validate` say one line for each one set ([`notices`]), before reading the configuration, and the
//! start goes on. The table is data (`retired_env.txt`), so the names stay spelled in one table.

/// The table: `name|empty is unset|carry|line` rows.
const TABLE: &str = include_str!("retired_env.txt");

/// What 1.6 says of a worker variable that is set but not a positive integer (not read, as 1.5.5 did not).
const WORKER_COUNT_NOT_READ: &str =
    "does not read it: it is not a positive integer, so the next source in the order 1.5.5 used chooses the \
     data-plane worker count; set `advanced.worker_threads` in config.yaml, then remove it from the launcher";

/// One row of the table.
struct Retired {
    name: &'static str,
    empty_is_unset: bool,
    carry: &'static str,
    line: &'static str,
}

fn table() -> impl Iterator<Item = Retired> {
    TABLE
        .lines()
        .filter(|row| !row.is_empty() && !row.starts_with('#'))
        .filter_map(|row| {
            let mut fields = row.splitn(4, '|');
            Some(Retired {
                name: fields.next()?,
                empty_is_unset: fields.next()? == "1",
                carry: fields.next()?,
                line: fields.next()?,
            })
        })
}

/// The value of `row`'s variable when it counts as set.
fn set(row: &Retired) -> Option<std::ffi::OsString> {
    std::env::var_os(row.name).filter(|v| !(row.empty_is_unset && v.is_empty()))
}

/// One `BUSBAR-3029` line for every set retired variable, in the table's order, naming what 1.6 does with it and
/// never echoing its value.
pub fn notices() -> Vec<String> {
    table()
        .filter_map(|row| set(&row).map(|value| (row, value)))
        .map(|(row, value)| {
            let positive = value
                .to_str()
                .and_then(|v| v.trim().parse::<std::num::NonZeroUsize>().ok())
                .is_some();
            let line = if row.carry == "workers" && !positive {
                WORKER_COUNT_NOT_READ
            } else {
                row.line
            };
            format!("BUSBAR-3029: {} is set; busbar 1.6 {line}.", row.name)
        })
        .collect()
}

/// The providers catalog path a 1.5.5 launcher's variable names, as 1.5.5 read it.
pub fn providers_path() -> Option<String> {
    table()
        .find(|row| row.carry == "providers")
        .and_then(|row| set(&row))
        .map(|v| v.to_string_lossy().into_owned())
}

/// The name of the retired providers catalog variable from the single-source table.
pub fn providers_name() -> &'static str {
    table()
        .find(|row| row.carry == "providers")
        .map_or("", |row| row.name)
}

/// The positive integer worker count from the `index`-th retired worker variable (`carry == "workers"`).
pub fn worker_count(index: usize) -> Option<usize> {
    let row = table().filter(|r| r.carry == "workers").nth(index)?;
    set(&row)?
        .to_str()?
        .trim()
        .parse::<std::num::NonZeroUsize>()
        .ok()
        .map(std::num::NonZeroUsize::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_reads_five_rows_with_their_carry() {
        let rows: Vec<Retired> = table().collect();
        assert_eq!(rows.len(), 5);
        assert_eq!(
            rows.iter().filter(|r| r.carry == "workers").count(),
            2,
            "two worker variables"
        );
        assert!(rows.iter().all(|r| !r.line.ends_with('.')));
        assert_eq!(rows.iter().filter(|r| r.empty_is_unset).count(), 1);
    }
}
