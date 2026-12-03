# syntax=docker/dockerfile:1
# check=error=true
ARG PYTHON_VERSION=3.14.10
# Base images are named by digest and default to upstream, so a plain
# `docker build` is unchanged. CI overrides these with a byte-identical mirror
# in a registry this organization controls, because buildkit resolves a base
# manifest from the registry on every build and anonymous Docker Hub pulls are
# rate limited per client address, which GitHub runners share. The digests are
# authoritative and recorded in .github/base-image-pins.json; the mirror copies
# manifest bytes verbatim, so either reference denotes the same image.
ARG PYTHON_BASE=docker.io/library/python@sha256:f6a7dec95e6205059dccfcb07faca3ca38729ea35df01231caf1d127bacedec8
ARG KICS_BASE=docker.io/checkmarx/kics@sha256:3e5a268eb8adda2e5a483c9359ddfc4cd520ab856a7076dc0b1d8784a37e2602
FROM ${PYTHON_BASE} AS python-base

FROM ${KICS_BASE} AS kics

FROM docker.io/library/golang@sha256:2a0ba12e116687098780d3ce700f9ce3cb340783779646aafbabed748fa6677c AS kics-build
WORKDIR /kics
COPY images/patches/kics-precompile-leading-whitespace.patch /tmp/kics.patch
RUN git init -q && \
    git fetch --quiet --depth=1 https://github.com/Checkmarx/kics.git e1f23cad9640f55b963f22a116b04906b8c16ac6 && \
    git checkout -q --detach FETCH_HEAD && \
    test "$(git rev-parse HEAD)" = e1f23cad9640f55b963f22a116b04906b8c16ac6 && \
    git apply --whitespace=error /tmp/kics.patch
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go test -mod=readonly -timeout 90s ./pkg/detector/... && \
    go build -mod=readonly -trimpath -buildvcs=false \
      -ldflags="-s -w -X github.com/Checkmarx/kics/v2/internal/constants.Version=v2.1.20 -X github.com/Checkmarx/kics/v2/internal/constants.SCMCommit=e1f23cad9640f55b963f22a116b04906b8c16ac6" \
      -o /usr/local/bin/kics ./cmd/console

# Native static helper preparation is separate from all customer source.
FROM python-base AS inventory-go
WORKDIR /app
COPY cmd/inventory-provider/ /app/cmd/inventory-provider/
COPY scripts/build-inventory-go.py /app/scripts/build-inventory-go.py
COPY LICENSE /app/LICENSE
RUN python scripts/build-inventory-go.py --output /inventory-go

# Based on the smallest published (micro) image: Alpine and a copied virtualenv.
# Wheel-only dependency installs need no compiler or development headers.
FROM python-base AS builder
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY . /app
RUN python scripts/scanner_artifacts.py install --libc musl --group build && \
    python -m build --no-isolation --wheel --outdir /dist && \
    python -m venv /opt/venv && \
    /opt/venv/bin/python scripts/scanner_artifacts.py install --libc musl --group runtime && \
    /opt/venv/bin/python -m pip install --no-cache-dir --no-index --no-deps /dist/*.whl && \
    /opt/venv/bin/python -m pip check && \
    /opt/venv/bin/python -m compileall -q /opt/venv

# Keep the trusted wheels' bytecode: runtime uses this same pinned Python and
# virtualenv path. With runtime bytecode writes disabled, deleting these caches
# makes every CLI invocation recompile dependencies.

# Downloads, extraction tools, build context and wheel files stay in this stage.
FROM python-base AS scanners
RUN apk add --no-cache ca-certificates curl
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
COPY scripts/download_scanners.py .github/scanner-versions.json /tmp/scanners/
RUN python /tmp/scanners/download_scanners.py --pins /tmp/scanners/scanner-versions.json
COPY scripts/prepare-inventory-node.py .github/inventory-runtime-pins.json /tmp/inventory-runtime/
RUN python /tmp/inventory-runtime/prepare-inventory-node.py \
    --pins /tmp/inventory-runtime/inventory-runtime-pins.json --output /tmp/inventory-node
COPY scripts/install-sast-rules.sh /tmp/scanners/
RUN /bin/sh /tmp/scanners/install-sast-rules.sh /usr/local/share/sast-rules

FROM python-base AS runtime
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH"
# npm and pip support project dependency discovery. No curl or build toolchain.
RUN --mount=from=scanners,source=/tmp/inventory-node,target=/tmp/inventory-node \
    apk add --no-cache git openssh-client ca-certificates bash libffi openssl libstdc++ /tmp/inventory-node/*.apk
COPY .github/inventory-runtime-pins.json /usr/local/share/sourcebastion/inventory-runtime-pins.json
COPY --from=inventory-go /inventory-go/sourcebastion-go-source /usr/local/bin/sourcebastion-go-source
COPY --from=inventory-go /inventory-go/manifest.json /usr/local/share/sourcebastion/inventory-go.json
COPY --from=inventory-go /inventory-go/notices/ /usr/local/share/sourcebastion/inventory-go-notices/
COPY third-party-notices/ /usr/local/share/sourcebastion/third-party-notices/
COPY --from=builder /opt/venv /opt/venv
COPY --from=scanners /usr/local/bin/gitleaks /usr/local/bin/grype /usr/local/bin/opengrep /usr/local/bin/
COPY --from=scanners /usr/local/share/sast-rules /usr/local/share/sast-rules
COPY --from=kics-build /usr/local/bin/kics /usr/local/bin/kics
COPY --from=kics /app/bin/assets /usr/local/bin/assets
COPY rules/ /app/rules/
RUN addgroup -S sourcebastion && adduser -S -G sourcebastion sourcebastion && \
    mkdir -p /scan /home/sourcebastion/.cache && \
    chown -R sourcebastion:sourcebastion /home/sourcebastion /scan
USER sourcebastion
ENV HOME=/home/sourcebastion
WORKDIR /scan
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["sourcebastion", "--version"]
ENTRYPOINT ["sourcebastion"]
CMD ["--help"]
