# A2A cross-dialect test corpus

Source repository: https://git.getbusbar.dev/GetBusbar/busbar-plane-a2a

Source revision: `05e543bcd91c39c01799fccd67d74e1891fc3db4` (XD-5).

Source directory: `plane-a2a-plugin/tests/vendor_spec/`.

This directory preserves that complete directory byte for byte. One edit since: the `shapes.tsv` header's first column is `protocol` (it was `dialect`; INTERFACE-MOVE row 7, the reader in
`busbar-plugin-test` spec.rs accepts only the new header). The engine owns this
test corpus independently of the product dependency revision: product revision
`1cf5f9894f42f0f539d869238add3d29d36aea1c` does not contain it. Updating the product
must not silently remove cross-dialect coverage. The source revision above pins the
cases, every matrix row, deployment, local-operation matrix, and vendor documents;
`shapes.tsv` additionally verifies the document digests when the table is loaded.

The original artifacts explicitly describe missing runner capabilities. Preserve
those failures until the actual runner and product implement the specified behavior.
