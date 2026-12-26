# ©AngelaMos | 2026
# Dockerfile

FROM nimlang/nim:2.2.0-alpine AS builder

WORKDIR /build
COPY src/ src/
COPY config.nims .
COPY credenum.nimble .

RUN nim c -d:release --opt:size --passL:-static -o:/build/credenum src/harvester.nim && \
    strip -s /build/credenum

# ---------------------------------------------------------------------------

FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y --no-install-recommends openssh-client && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash testuser && \
    chmod 0755 /home/testuser

COPY --from=builder /build/credenum /usr/local/bin/credenum
COPY tests/docker/plant.sh tests/docker/validate.sh /usr/local/bin/

USER testuser
WORKDIR /home/testuser

RUN plant.sh homes

CMD ["validate.sh", "homes"]
