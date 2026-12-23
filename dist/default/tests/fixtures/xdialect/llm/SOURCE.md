# llm (models plane) cross-dialect test corpus

Source repository: https://github.com/GetBusbar/busbar-plane-llm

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

Three engine-owned expectation files diverge from `60265adedf3dacdc949d5ccc04b385491c2dd16b` for GitHub
#1874 (where the engine stopped short-circuiting upstream `429`/`503` heads into synthetic `503` refusals
and instead replays the provider's status and translated error message on exhaustion):
`xdialect/cases/chat_upstream_429.json`, `xdialect/cases/chat_upstream_503.json`, and the matching
comment in `xdialect/cells.tsv`.

`xdialect/cases/speech_text.json` diverges too: a Gemini speech answer that reports `usageMetadata` is
billed the tokens it reports (`input`, `output`), as a transcription is, and only an answer that counts
nothing itself (OpenAI's bare audio) is billed the `characters` of its request, so the case states its
units by upstream.

`docs/protocols.md` is the same revision's `docs/protocols.md`, byte for byte: the cases' `dropped` rows
name lines of it (`doc: docs/protocols.md`), read from this directory as the plane repository root
(`busbar_plugin_test::spec::plane_root` stops at a directory holding this file).

## Upstream vendor documents and third-party notices

Every vendored third-party API specification and protocol reference in this directory is listed with
its upstream source URL, pinned revision/commit, SHA-256 digest, and license/attribution notice in
[`LICENSES.md`](LICENSES.md):

- `openai-openapi-91cc0564.yaml` — OpenAI OpenAPI specification (`https://github.com/openai/openai-openapi`, revision `91cc0564`, MIT)
- `anthropic-e50cf35b.yml` — Anthropic API OpenAPI specification (snapshot `e50cf35b`, `https://platform.claude.com/docs/en/api/overview`)
- `botocore-bedrock-runtime-2023-09-30-service-2.json` — AWS `botocore` Bedrock Runtime service model (`https://github.com/boto/botocore`, commit `e5c8122617a2c5c7e40bd364a835d5e38fd6e038`, Apache-2.0)
- `cohere-openapi.yaml` — Cohere OpenAPI specification (`https://github.com/cohere-ai/cohere-developer-experience`, commit `b5d0e3bc0b64e5d9ad3c05b5c364641822593c94`)
- `gemini-interactions-openapi.json` — Google Gemini Interactions OpenAPI specification (`https://ai.google.dev/static/api/interactions.openapi.json`, `v1beta`, Apache-2.0)
- `gemini-v1beta-discovery-20260923.json` — Google Generative Language API `v1beta` Discovery Document (revision `20260923`, `https://developers.generativeai.google/api`, Apache-2.0)
- `google-aip-0193.md` — Google AIP-193 ("Errors") (`https://github.com/aip-dev/google.aip.dev`, commit `2739ccfe25b831fb5c67d2815cd8729e495c3738`, CC-BY-4.0)
- `google-rpc-code.proto.txt` — Google `google/rpc/code.proto` (`https://github.com/googleapis/googleapis`, commit `ebd1d23ac613b177828dad42ad8dfb13ba498279`, Apache-2.0)
