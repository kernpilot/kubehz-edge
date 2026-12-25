FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod .
COPY cmd/ cmd/
COPY spaceingress/ spaceingress/
ARG TARGETOS
ARG TARGETARCH
RUN --network=none CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -o /render ./cmd/space-ingress-render

FROM scratch
COPY --from=build /render /space-ingress-render
USER 65532:65532
ENTRYPOINT ["/space-ingress-render"]
