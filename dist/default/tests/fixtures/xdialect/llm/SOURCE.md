# llm (models plane) cross-dialect test corpus

Source repository: https://git.getbusbar.dev/GetBusbar/busbar-plane-llm

Source revision: `60265adedf3dacdc949d5ccc04b385491c2dd16b` (the parent of `8dcc6eb3`, the pt2a sweep
that archived the plugin's `vendor_spec` tests).

Source directory: `plane-models-plugin/tests/vendor_spec/`.

This directory keeps that directory byte for byte, except its two Rust files, `readers.rs` (the plugin's
vendor-spec reader module) and `xdialect/native.rs` (the plugin's native-dialect test module): no engine
test reads either, and the tree's Rust scans (compiled tests, serde_json, licence words) would judge them
as engine code. The product pin (dist/default/Cargo.toml `busbar-plane-models`) no longer contains the
corpus; the engine owns this copy so updating the product cannot silently remove cross-dialect coverage.
`xdialect/shapes.tsv` verifies every vendor document's digest when the table is loaded. A row that fails
against the product is a translation finding, never quarantined here.

`docs/protocols.md` is the same revision's `docs/protocols.md`, byte for byte: the cases' `dropped` rows
name lines of it (`doc: docs/protocols.md`), read from this directory as the plane repository root
(`busbar_plugin_test::spec::plane_root` stops at a directory holding this file).
