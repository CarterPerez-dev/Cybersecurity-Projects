# =============================================================================
# ©AngelaMos | 2026
# canary.prod.dockerfile
# =============================================================================
# Multi-stage build:
#   Stage 1 (builder)   golang:1.26-alpine, CGO_ENABLED=0, trimpath, ldflags
#   Stage 2 (final)     gcr.io/distroless/static:nonroot — no shell, non-root
#
# Build context: ./backend (set by compose.yml)
# Result: /canary single static binary, runs as nonroot user.
# =============================================================================

FROM golang:1.26-alpine AS builder

RUN apk add --no-cache ca-certificates git

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/canary \
    ./cmd/canary

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/healthcheck \
    ./cmd/healthcheck

RUN mkdir /out/data

FROM gcr.io/distroless/static:nonroot AS final

WORKDIR /

COPY --from=builder /out/canary /canary
COPY --from=builder /out/healthcheck /healthcheck
COPY --from=builder /src/config.yaml /config.yaml

# A new volume takes its owner from the directory it is mounted on. Without this
# one it would belong to root, and the backend could not store a database there
COPY --from=builder --chown=nonroot:nonroot /out/data /data

EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/canary"]
CMD ["-config", "/config.yaml"]
