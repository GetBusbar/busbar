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
