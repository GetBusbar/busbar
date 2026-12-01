# Verifying a busbar release

Every busbar release can be checked without trusting a registry or this website. Each check
below names the key it relies on and what it proves.

**What protects you, and what doesn't.** These signatures protect you only if you check them. If you
pull `latest` or download a binary without verifying it, you are trusting the registries. The installer, [`install.sh`](../install.sh) (served byte-identical at
`https://getbusbar.com/install.sh`), verifies the cosign signature on `SHA256SUMS` and then the
checksum of the archive, and refuses to install on any mismatch.

## The keys

| Key | Signs | Verification details | Where you get it |
|---|---|---|---|
| **Engine artifacts key** (ECDSA P-256, cosign) | `SHA256SUMS` (bundle `SHA256SUMS.sigstore.json`), the build provenance over it (`busbar-v<V>.provenance.sigstore.json`), and the container images on Docker Hub | The release jobs refuse to sign unless the key's public half equals the committed public key | [`release/engine-artifacts.pub`](../release/engine-artifacts.pub), at the release tag |
| **Plugin root keys** `busbar-offline-root-a` and `busbar-offline-root-b` (ECDSA P-256, each held offline on its own hardware security key) | Plugin **keys documents** only: each names the current plugin release signer, with an expiry and a version that only rises, and carries signed revocations | Use the roots embedded in the production release binary to verify the keys document | **Compiled into the busbar binary** at build time from the `BUSBAR_RELEASE_PUBKEY` build input (a CI variable, not a committed file; [`.cargo/config.toml`](../.cargo/config.toml) says so), embedded verbatim, so `strings busbar \| grep busbar-offline-root-` shows both. Take the list to compare against from the release notes |
| **Plugin release signer** (named by the current keys document) | One **release manifest** per release, listing every first-party plugin artefact (name, version, target, SHA-256) | The signed keys document authorizes the P-256 signer for 90 days. Replacing it needs a new keys document, not a new busbar binary | Inside every plugin tarball, in the keys document a root signed ([design](design/release-trust.md)) |

A stolen copy of the plugin release signer is bounded by its keys document's 90-day expiry and is
revoked by the next keys document a root signs, with no new busbar binary.

Releases up to 1.5.5 trust an older plugin key, `b18395a3…`. 1.6.0
refuses a plugin signed by it. Upgrade rather than keep a 1.5.x binary that trusts it.

## A binary

Releases are served from our own host, `https://getbusbar.com/download/<project>/<tag>/<file>` (for the
engine, `https://getbusbar.com/download/busbar/v<V>/`), not from GitHub Releases; container images are
on Docker Hub only. Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/), then:

```sh
V=1.6.0
base=https://getbusbar.com/download/busbar/v$V
curl -fsSLO "$base/SHA256SUMS" -fsSLO "$base/SHA256SUMS.sigstore.json" -fsSLO "$base/busbar-x86_64-unknown-linux-gnu.tar.gz"
curl -fsSLo engine-artifacts.pub "https://raw.githubusercontent.com/GetBusbar/busbar/v$V/release/engine-artifacts.pub"
cosign verify-blob --key engine-artifacts.pub --bundle SHA256SUMS.sigstore.json SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
```

`Verified OK` from cosign, followed by `OK` for your file, means two things:
- the release key signed this list of digests;
- your download matches the list.

`SHA256SUMS` lists every asset of the release, including the CycloneDX SBOM `busbar-v<V>.cdx.json`,
the admin API document `busbar-openapi-v<V>.json` and the per-crate unsafe-code counts
`busbar-v<V>.unsafe-report.tsv`.

The Windows zip is not code-signed (no Authenticode). Install it with Scoop (see
[getting started](getting-started.md)), and check it against the same cosign-signed `SHA256SUMS`.

## An rc build

An rc build (`1.6.0-rc.N`) is published only on `https://getbusbar.qa/download/busbar/v<V>/`,
for Linux and Windows, and is signed with the Busbar **QA** key, never the release key above. Run the
steps of [A binary](#a-binary) with `base=https://getbusbar.qa/download/busbar/v1.6.0-rc.1` and
`release/engine-artifacts.qa.pub` (from the same tag; the release also lists it as
`busbar-v1.6.0-rc.1.pub`) in place of `engine-artifacts.pub`. An rc build signed by the release
key, or a final release signed by the QA key, is not genuine.

## Build provenance

Each release carries an in-toto SLSA v1 provenance attestation over `SHA256SUMS`, signed with the
same key:

```sh
curl -fsSLO "$base/busbar-v$V.provenance.sigstore.json"
cosign verify-blob-attestation --key engine-artifacts.pub --type slsaprovenance1 \
  --bundle "busbar-v$V.provenance.sigstore.json" SHA256SUMS
```

It names the repository, the commit and the pipeline that built the release.

## A container image

```sh
cosign verify --key engine-artifacts.pub getbusbar/busbar:$V
```

cosign prints the verified image digest. Deploy **by that digest**, in compose and in Helm
(`image.digest`): a tag can be moved by whoever controls the registry, a digest the release key
signed cannot be.

**Kubernetes admission** (sigstore policy-controller):

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata: { name: busbar-release }
spec:
  images: [{ glob: "index.docker.io/getbusbar/busbar**" }]
  authorities:
    - key:
        data: |
          <the contents of release/engine-artifacts.pub>
```

## A plugin

**At load.** Busbar verifies every first-party plugin when it loads it, through its chain: the
plugin's keys document must be signed by a root key compiled into the binary and be no
older than one this deployment has accepted; the release manifest must be signed by the release
signer that keys document names, and must list the plugin, for this binary's target, under its exact
SHA-256. Installation, fetch and update also check expiry on both documents. Booting an already
installed plugin checks signatures, revocations and rollback regardless of expiry. A plugin that is unsigned, tampered with, unlisted, built for another target, revoked, or
signed by any other key is refused, and the refusal names the reason and its audit code
([design](design/release-trust.md)). Nothing is configured for this, and turning on
`plugins.trust.allow_untrusted` is the only way to load an unsigned plugin.

**Offline, before you install,** check the plugin's chain (root -> keys document -> release manifest
-> plugin) with the same code the loader runs:

```sh
busbar-plugin-pack verify <plugin>-1.6.0-x86_64-unknown-linux-gnu.tar.gz \
  --keys "<root key list from the release notes>" \
  --target x86_64-unknown-linux-gnu --name <plugin> --version 1.6.0
```

It prints `VERIFIED` with the plugin's name, version, kind, target and root, or `REFUSED` with the
reason. `busbar-plugin-pack` is built from this repository:

```sh
cargo build --release -p busbar-plugin-loader --features pack --bin busbar-plugin-pack
```

## The transparency log

cosign records each signature above in the public [Rekor](https://search.sigstore.dev) log. Search
by the sha256 of `SHA256SUMS` or by the image digest. If you find a busbar release that has no log
entry, or a log entry signed by our key with no matching release, tell security@getbusbar.com.

## Outside the 1.6.0 verification scope

- **Reproducibility is not proven.** No independent rebuild comparison is published for 1.6.0.
- **The release key is held by the release pipeline.** It signs only in the production release
  jobs; it is not a hardware key.
- **Outbound TLS revocation is not checked.** busbar's TLS client (rustls) does not check OCSP.

## Every contract row, in one run

[`scripts/verify-artifact.py`](../scripts/verify-artifact.py) checks a downloaded release archive
against every row of [`release/artifact-contract.json`](../release/artifact-contract.json) that
applies to its target in [`release/release-targets.json`](../release/release-targets.json): the
embedded plugin key, the quickstart boot, the build evidence and the rest. It reads only the bytes
you downloaded and this repository's public files:

```sh
git clone https://github.com/GetBusbar/busbar && cd busbar && git checkout v$V
python3 scripts/verify-artifact.py --archive busbar-x86_64-unknown-linux-gnu.tar.gz \
  --target x86_64-unknown-linux-gnu --version $V --repo-root . \
  --pubkey "<release public key, 64 hex, from the release notes>"
```

It exits 0 only when every applicable row passed. There is no skip: a row whose input you did not
supply (a plugin tarball, an image, the build evidence, the provenance inventory; `--help` lists
them) fails rather than passing silently.
