# Getting started

Install Busbar, point it at one provider and send the first request. This page follows the
"Run it" section of the [README](../README.md); change them together.

## Install and run

One binary and one YAML file. No interpreter, no database, no sidecar.

> **1.6.0-rc.1 is a release candidate and has its own download host.** Its Linux (x86_64, 64-bit ARM)
> and Windows (x86_64) archives are at `https://getbusbar.qa/download/busbar/v1.6.0-rc.1/`, with
> `SHA256SUMS`, `SHA256SUMS.sigstore.json` and the QA public key `busbar-v1.6.0-rc.1.pub`; verify them
> as in [verify](verify.md#a-release-candidate). There is no macOS archive for a release candidate.
> The installer on `getbusbar.com`, Docker Hub, Helm, Homebrew and Scoop carry final releases only, so
> they do not deliver rc.1 and the commands below install the last final release until 1.6.0 ships.

```bash
curl -fsSL https://getbusbar.com/install.sh | sh      # busbar + providers.yaml into ./

cat > config.yaml <<'EOF'
config_version: 1
listen: "127.0.0.1:8080"          # loopback: serves without TLS (one boot warning)
store: { module: memory }
identity-providers:               # the admin credential: SHA-256 of your admin token
  admin-tokens: { module: admin-tokens, settings: { sha256: "${ADMIN_TOKEN_SHA256}" } }
auth:
  chain: [anonymous]              # an explicit open relay for this trial
  admin_auth: [admin-tokens]
  role_bindings:
    anonymous:
      "*": { allowed_pools: [fast] }
providers:
  anthropic: { api_key: { env: ANTHROPIC_KEY } }   # the NAME of the env var, never the key
pools:
  models:
    claude: { provider: anthropic, upstream_model: claude-sonnet-4-5 }
  fast:
    members:
      - { model: claude, weight: 1 }
EOF

export ANTHROPIC_KEY=sk-ant-...
export ADMIN_TOKEN=$(openssl rand -base64 32)   # send as Authorization: Bearer
export ADMIN_TOKEN_SHA256=$(printf %s "$ADMIN_TOKEN" | openssl dgst -sha256 -r | cut -d' ' -f1)
./busbar --config ./config.yaml --validate
./busbar --config ./config.yaml &

curl -s localhost:8080/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"fast","messages":[{"role":"user","content":"Hello!"}]}'
```

For Docker, make a copy that listens on the container interface and publish the port on host loopback only:

```bash
sed '/^listen:/c\
listen: "0.0.0.0:8080"\
listen_insecure_transport: { accept: [plaintext], reason: "local Docker trial" }
' config.yaml > config.docker.yaml
docker run --rm -p 127.0.0.1:8080:8080 -e ANTHROPIC_KEY -e ADMIN_TOKEN_SHA256 \
  -v "$PWD/config.docker.yaml:/etc/busbar/config.yaml:ro" getbusbar/busbar
```

`ADMIN_TOKEN_SHA256` is the SHA-256 (64 lower-case hex) of your admin token, computed as
above. A configuration with no `auth:` block, or `auth: { chain: [] }`, is refused: name
`anonymous` explicitly for an open relay, or use `chain: [keys]` and mint virtual keys through the
admin API. A listener bound to anything but loopback needs `tls:` or an explicit
`listen_insecure_transport` acceptance; see [operations](operations.md).

Features that keep durable records, such as minted keys and group spend limits, require an explicit Store. Other configurations can omit it. `memory` is compiled in and ephemeral, so
keys, usage counters, ledgers, the audit trail and rate-card history reset on restart, and one
warning at boot says so. For durable state, name a durable Store plugin (Linux only in 1.6.0-rc.1: macOS and Windows have the bundled `memory` Store alone until rc.2); see
[configuration](configuration.md) and [plugins](plugins.md).

## Check a configuration before you boot

`busbar --validate` checks the selected configuration and provider catalog, plugin declarations and
local artifacts, and built-in `env:` and `file:` secret references. It starts no server, opens no
Store and makes no network calls. A pass checks those operator inputs only; it does not promise
that boot, plugin readiness or a backend will succeed. After startup, `GET /readyz` reports
readiness and `GET /livez` liveness; see [operations](operations.md#health--readiness).

## Platforms

Linux (x86_64 and 64-bit ARM), macOS (Apple silicon and x86_64; final releases only), Windows (x86_64 only) and
container images. On ARM Linux there are two builds; the table in
[operations](operations.md) says which instruction-set level each needs.

**Plugins by platform in 1.6.0-rc.1.** Linux loads plugins dropped into `plugins.dir`. macOS and
Windows run the plugins bundled in the binary only, and a plugin tarball in the plugins directory
there refuses the boot, naming the plugin and the platform. The durable Stores, hosted sign-in,
exporters such as Prometheus and the gRPC and WebSocket transports are dropped-in plugins, so they
need Linux until 1.6.0-rc.2. [Plugins](plugins.md#plugins) lists the bundled set.

On Windows, install with Scoop:

```powershell
scoop bucket add busbar https://github.com/GetBusbar/busbar-dist-scoop
scoop install busbar
```

The Windows zip is not Authenticode-signed; check it against the release's cosign-signed `SHA256SUMS`
([verify](verify.md)).

## Next steps

- [Configuration](configuration.md) and [config at a glance](https://getbusbar.com/docs/config-at-a-glance/).
- [Architecture](architecture.md): how a request flows through Busbar.
- [Operations](operations.md): listeners, TLS, health, shutdown and backup.
- [Verify a release](verify.md) before you run it in production.
- Upgrading from 1.5.5: [the migration guide](migration-1.6.md).
