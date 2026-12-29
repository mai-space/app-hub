# Mai Hub – statisch gebautes Go-Binary in einem minimalen Image (ohne Shell).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X github.com/mai-space/app-hub/server/internal/api.Version=${VERSION}" \
    -o /out/mai-hub ./cmd/mai-hub \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="mai-hub" \
      org.opencontainers.image.description="Selbst gehosteter, Ende-zu-Ende-verschlüsselter Sync-Server der Mai-Apps" \
      org.opencontainers.image.source="https://github.com/mai-space/app-hub"
COPY --from=build /out/mai-hub /usr/local/bin/mai-hub
COPY --from=build --chown=65532:65532 /out/data /data
ENV HUB_ADDR=:8080 HUB_DATA_DIR=/data
VOLUME /data
EXPOSE 8080
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["/usr/local/bin/mai-hub", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/mai-hub"]
