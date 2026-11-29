# mcp (tools plane) cross-revision test corpus

Source repository: https://git.getbusbar.dev/GetBusbar/busbar-plane-mcp

Source revision: `2506631a7b39d7bf458a153d98d67b706d7e6590` (the parent of `8a2a8f2b`, the sweep that
last removed the plugin's `vendor_spec` tests on the line the product pin descends from).

Source paths: `plane-tools-plugin/tests/vendor_spec/` (kept here as `vendor_spec/`) and
`plane-tools-plugin/tests/vendor_spec.rs` (kept here as `vendor_spec.rs.txt`: the harness reads it as
text, for the digests it pins, and never compiles it).

Both are kept byte for byte. The product pin (dist/default/Cargo.toml `busbar-plane-tools`) no longer
contains them; the engine owns this copy so updating the product cannot silently remove cross-revision
coverage. Every schema document is digest-verified against `vendor_spec.rs.txt` before use. A row
that fails against the product is a translation finding, never quarantined here.
