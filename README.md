# kubehz-edge

`space-ingress-render` runs alongside Caddy in each managed kubehz Space proxy pod. It validates routes and configures the local proxy. Caddy handles client traffic in a separate container.

## What runs on a worker

1. The renderer reads a `kubehz.cloud/routes/v1` document and certificate material from read-only volumes. It checks the Space name, hostnames, paths and Service addresses against the configured ranges.
2. It stages the selected certificates and private keys for Caddy and loads a fixed JSON configuration over a Unix socket. The renderer needs no Kubernetes API credentials. Keep the volumes and socket private to the proxy pod.
3. It checks the active configuration and the certificates Caddy serves. When a certificate expires, the affected host loses HTTPS until a valid replacement arrives. An invalid document causes the renderer to withdraw routes.

The controller supplies certificates at runtime. The proxy answers HTTP challenges when configured. Caddy's own certificate issuance is disabled. Neither the ACME account key nor the platform wildcard key belongs in this pod.

| Source | Responsibility |
| --- | --- |
| [cmd/space-ingress-render](cmd/space-ingress-render) | CLI, health listener, startup and shutdown |
| [spaceingress/routes](spaceingress/routes) | Route format and validation |
| [spaceingress/caddycfg](spaceingress/caddycfg) | Caddy configuration and startup command |
| [spaceingress/sidecar](spaceingress/sidecar) | Input reconciliation, certificate staging, reload and readiness |

## Build and inspect

Use Linux with Go 1.27.5. The module uses only the Go standard library.

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=false ./cmd/space-ingress-render
./space-ingress-render --help
./space-ingress-render --print-startup
docker buildx build --load -t kubehz-edge:local .
docker run --rm --network none kubehz-edge:local --print-startup
```

The runtime image contains a single static executable running as UID and GID 65532. The startup configuration has no application routes.

## Test

```sh
go vet ./...
go test -race -count=1 ./...
```

The two live tests require a stock Caddy binary. CI uses Caddy 2.11.9. Run in an isolated Linux environment with a non-loopback IPv4 address and ephemeral ports available. The tests generate temporary certificates and start their own backend and proxy. They need no cluster, public domain or certificate authority account.

```sh
KUBEHZ_TEST_CADDY=/absolute/path/to/caddy go test -v -count=1 -run '^TestLiveCaddy(Renderer)?$' ./spaceingress/sidecar
```

## Probe contract

The proxy pod uses port 9180 for internal probes. Keep this port off the public Service.

- `/healthz` checks the renderer.
- `/readyz` checks that the current configuration has been applied.
- `/caddy-livez` is the Caddy container's liveness probe. A sustained failure triggers a restart into the initial configuration.

## Releases

A version tag such as `v1.2.3` runs tests and builds a single Linux image index for amd64 and arm64. The release workflow signs the index digest with GitHub Actions OIDC and records it in the job summary. Use the exact version and SHA-256 digest from the release you intend to deploy.

```sh
: "${VERSION:?Set VERSION to the v-prefixed release tag}"
: "${DIGEST:?Set DIGEST to the sha256-prefixed index digest}"
image="ghcr.io/kernpilot/kubehz-edge@$DIGEST"
cosign verify \
  --certificate-identity "https://github.com/kernpilot/kubehz-edge/.github/workflows/release.yaml@refs/tags/$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$image"
docker pull "$image"
```

Before deploying, verify that a worker without registry credentials can pull the signed digest. Pin the deployment to that digest.

## License

[MIT](LICENSE)
