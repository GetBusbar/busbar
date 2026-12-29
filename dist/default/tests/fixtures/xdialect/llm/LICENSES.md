# Third-Party Licenses and Notices

This directory holds unmodified upstream vendor API specifications and protocol
reference documents used solely as test fixtures for cross-dialect schema and
wire-format validation (`xdialect/shapes.tsv` pins each document by SHA-256).

Each document remains under its respective upstream copyright and license terms
summarized below. The full text of the Apache License, Version 2.0 is provided
in the repository root [`LICENSE`](../../../../../../LICENSE).

## Inventory

| File | Upstream Source | Revision / Date | License / Terms |
|---|---|---|---|
| `openai-openapi-91cc0564.yaml` | [openai/openai-openapi](https://github.com/openai/openai-openapi) | `91cc0564` (`info.version` `2.3.0`) | MIT |
| `anthropic-e50cf35b.yml` | [Anthropic API OpenAPI specification](https://platform.claude.com/docs/en/api/overview) | Snapshot `e50cf35b` (OpenAPI 3.1.0) | Published by Anthropic, PBC (see below) |
| `botocore-bedrock-runtime-2023-09-30-service-2.json` | [boto/botocore](https://github.com/boto/botocore) (`botocore/data/bedrock-runtime/2023-09-30/service-2.json`) | `e5c8122617a2c5c7e40bd364a835d5e38fd6e038` | Apache-2.0 (see NOTICE below) |
| `cohere-openapi.yaml` | [cohere-ai/cohere-developer-experience](https://github.com/cohere-ai/cohere-developer-experience) (`cohere-openapi.yaml`) | `b5d0e3bc0b64e5d9ad3c05b5c364641822593c94` | Cohere Terms of Use (`https://cohere.com/terms-of-use`) |
| `gemini-interactions-openapi.json` | [Google Gemini Interactions OpenAPI](https://ai.google.dev/static/api/interactions.openapi.json) | `v1beta` (OpenAPI 3.0.3, fetched 2026-11-20) | Apache-2.0 / Google Developers Site Policies |
| `gemini-v1beta-discovery-20260923.json` | [Google Generative Language API Discovery (`v1beta`)](https://developers.generativeai.google/api) | Revision `20260923` | Apache-2.0 / Google Developers Site Policies |
| `google-aip-0193.md` | [aip-dev/google.aip.dev](https://github.com/aip-dev/google.aip.dev) (`aip/general/0193.md`) | `2739ccfe25b831fb5c67d2815cd8729e495c3738` | CC-BY-4.0 (see attribution below) |
| `google-rpc-code.proto.txt` | [googleapis/googleapis](https://github.com/googleapis/googleapis) (`google/rpc/code.proto`) | `ebd1d23ac613b177828dad42ad8dfb13ba498279` | Apache-2.0 |

---

## OpenAI OpenAPI Specification (`openai-openapi-91cc0564.yaml`)

- Source: <https://github.com/openai/openai-openapi> (revision `91cc0564`, `info.version: 2.3.0`)
- SHA-256: `5f2358ee412d4220e5673068c02fc34c36653cdc60e18f72bddc707caec587ae`
- License: MIT License (declared in `info.license` of the specification)

```text
MIT License

Copyright (c) OpenAI

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## Anthropic OpenAPI Specification (`anthropic-e50cf35b.yml`)

- Source: Anthropic API OpenAPI 3.1.0 specification (snapshot `e50cf35b`; API documentation at <https://platform.claude.com/docs/en/api/overview>)
- SHA-256: `d1d189d791d1b551b33edebe9a60d63836d167070863ef366969e0df1e9c4f55`
- Attribution and terms: Copyright Anthropic, PBC. The upstream OpenAPI document does not carry an embedded open-source license header; this file is retained unmodified solely as a test fixture for validating wire-format interoperability against the published Anthropic API.

---

## AWS botocore Bedrock Runtime Model (`botocore-bedrock-runtime-2023-09-30-service-2.json`)

- Source: <https://github.com/boto/botocore> at commit `e5c8122617a2c5c7e40bd364a835d5e38fd6e038` (`botocore/data/bedrock-runtime/2023-09-30/service-2.json`)
- SHA-256: `618bf3a6f4cb6e4987a01bd8ea2ce1f070e854991c750c67babf03520315dead`
- License: Apache License, Version 2.0 (see repository root [`LICENSE`](../../../../../../LICENSE))

Upstream `NOTICE` attribution (Apache-2.0 Section 4(d), excluding notices for vendorized Python HTTP libraries that do not pertain to the JSON service model):

```text
Botocore
Copyright 2012-2022 Amazon.com, Inc. or its affiliates. All Rights Reserved.
```

---

## Cohere OpenAPI Specification (`cohere-openapi.yaml`)

- Source: <https://github.com/cohere-ai/cohere-developer-experience> at commit `b5d0e3bc0b64e5d9ad3c05b5c364641822593c94` (`cohere-openapi.yaml`)
- SHA-256: `6f64ec87c66df5857f14283d43c816da5d6a729ca98edd25f23807cd4989a599`
- Attribution and terms: Copyright Cohere Inc. The upstream document declares `info.license.name: proprietary` and references <https://cohere.com/terms-of-use>. This file is retained unmodified solely as a test fixture for validating wire-format interoperability against the published Cohere API.

---

## Google Gemini API Specifications (`gemini-interactions-openapi.json`, `gemini-v1beta-discovery-20260923.json`)

- Sources:
  - `gemini-interactions-openapi.json`: <https://ai.google.dev/static/api/interactions.openapi.json> (OpenAPI 3.0.3, `info.version: v1beta`, fetched 2026-11-20; SHA-256 `a85d974f98e66ba177124a84492b44e557dac22fdf35f545c0b9c8ef8803b351`)
  - `gemini-v1beta-discovery-20260923.json`: Google Generative Language API (`generativelanguage`) `v1beta` Discovery Document, revision `20260923` (<https://developers.generativeai.google/api>; SHA-256 `bf9f0aa0b16a6b45ad6ee8647337425c9301e85f631a774f3edb15750b1e36af`)
- Copyright: Google LLC
- License: Apache License, Version 2.0 (see repository root [`LICENSE`](../../../../../../LICENSE)) and [Google Developers Site Policies](https://developers.google.com/terms/site-policies) (CC-BY-4.0 for documentation text, Apache-2.0 for code/schemas)

---

## Google API Improvement Proposal AIP-193 (`google-aip-0193.md`)

- Title: AIP-193: Errors
- Author / Copyright: Google LLC and AIP contributors
- Source: <https://github.com/aip-dev/google.aip.dev> at commit `2739ccfe25b831fb5c67d2815cd8729e495c3738` (`aip/general/0193.md`)
- SHA-256: `d76399f08a3a01256f75f567596e95f57eec9deb6f6f3b28333d80e8f012018a`
- License: Creative Commons Attribution 4.0 International (CC-BY-4.0)
  - Summary: <https://creativecommons.org/licenses/by/4.0/>
  - Full legal code: <https://creativecommons.org/licenses/by/4.0/legalcode>
- Changes: None; reproduced verbatim without modification.

---

## Google `google/rpc/code.proto` (`google-rpc-code.proto.txt`)

- Source: <https://github.com/googleapis/googleapis> at commit `ebd1d23ac613b177828dad42ad8dfb13ba498279` (`google/rpc/code.proto`)
- SHA-256: `83a63185b83cf7332196fc5ead0ec91b93ac207fbe91b3d5bc3d72f461b0bb31`
- Copyright: Copyright 2026 Google LLC (retained verbatim in the file header)
- License: Apache License, Version 2.0 (see repository root [`LICENSE`](../../../../../../LICENSE))
