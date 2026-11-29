# llm (models plane) cross-dialect test corpus

Source repository: https://git.getbusbar.dev/GetBusbar/busbar-plane-llm

Source revision: `60265adedf3dacdc949d5ccc04b385491c2dd16b` (the parent of `8dcc6eb3`, the pt2a sweep
that archived the plugin's `vendor_spec` tests).

Source directory: `plane-models-plugin/tests/vendor_spec/`.

This directory keeps that directory byte for byte, except `readers.rs` (the plugin's own vendor-spec
reader module, which no engine test reads). The product pin (dist/default/Cargo.toml
`busbar-plane-models`) no longer contains the corpus; the engine owns this copy so updating the
product cannot silently remove cross-dialect coverage. `xdialect/shapes.tsv` verifies every vendor
document's digest when the table is loaded. A row that fails against the product is a translation
finding, never quarantined here.
