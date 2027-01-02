# syntax=docker/dockerfile:1
# Multi-stage container build for blood-acs (TACACS+ RFC 8907/9887 + RADIUS/RadSec RFC 2865/2866/6614)

FROM debian:bookworm-slim AS builder

ARG BLOOD_VERSION=0.0.30
ARG TARGETARCH=amd64

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates clang-19 curl git libc6-dev lld-19 \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) host="linux-x86_64" ;; \
      arm64) host="linux-arm64" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    archive="blood-${BLOOD_VERSION}-${host}.tar.gz"; \
    base="https://github.com/anomalyco/blood/releases/download/v${BLOOD_VERSION}"; \
    tmp="$(mktemp -d)"; \
    curl -fsSL "${base}/${archive}" -o "${tmp}/${archive}"; \
    curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt"; \
    (cd "${tmp}" && grep "  ${archive}\$" SHA256SUMS.txt > archive.sha256 && sha256sum -c archive.sha256); \
    mkdir -p /opt/blood; \
    tar -xzf "${tmp}/${archive}" -C /opt/blood; \
    rm -rf "${tmp}"

ENV PATH="/opt/blood:${PATH}"
ENV BLOOD_CC="clang-19"
WORKDIR /src
COPY . .

RUN mkdir -p /out \
    && blood pkg fetch \
    && blood check --frozen \
    && blood build --release --frozen blood_acs.main -o /out/blood-acs \
    && /out/blood-acs --version

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 blood-acs \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/blood-acs --create-home --shell /usr/sbin/nologin blood-acs \
    && mkdir -p /etc/blood-acs /var/log/blood-acs \
    && chown -R blood-acs:blood-acs /var/lib/blood-acs /var/log/blood-acs /etc/blood-acs

COPY --from=builder /out/blood-acs /usr/local/bin/blood-acs
COPY examples/blood-acs.toml /etc/blood-acs/blood-acs.toml

USER 10001:10001
WORKDIR /var/lib/blood-acs
VOLUME ["/var/lib/blood-acs"]
EXPOSE 49/tcp 300/tcp 1812/udp 1813/udp 2083/tcp 8080/tcp

ENTRYPOINT ["/usr/local/bin/blood-acs"]
CMD ["--config", "/etc/blood-acs/blood-acs.toml"]
