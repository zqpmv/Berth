# syntax=docker/dockerfile:1
# Berth panel — static Go binary on distroless, runs as nonroot (65532).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/panel ./cmd/panel
# Mount points owned by nonroot so named volumes inherit the ownership.
RUN mkdir -p /out/run/caddy /out/caddy-data /out/files /out/backups

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/panel /panel
COPY --from=build --chown=65532:65532 /out/run/caddy /run/caddy
COPY --from=build --chown=65532:65532 /out/caddy-data /caddy-data
COPY --from=build --chown=65532:65532 /out/files /var/lib/caddy-panel/files
COPY --from=build --chown=65532:65532 /out/backups /var/lib/caddy-panel/backups
USER 65532:65532
EXPOSE 8080
LABEL org.opencontainers.image.title="Berth" org.opencontainers.image.description="Web UI for Caddy: container discovery, local CA, backups"
# The panel answers /healthz only while its database is reachable.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 CMD ["/panel", "healthcheck"]
ENTRYPOINT ["/panel"]
