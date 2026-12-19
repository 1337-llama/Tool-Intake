# syntax=docker/dockerfile:1
# intake-tools: the trusted helpers that run inside the sandbox
# (DESIGN.md §4.3): intake-analyze (C1) and intake-sinkhole (C2).
# Build with `make image`; the Go binaries are built on the host first.
FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

# iptables and iproute2 are used only by intake-sinkhole during setup,
# before it drops to uid 65534 with no capabilities.
# An optional extra CA (secret "extra_ca") is for building behind a
# TLS-intercepting proxy; it is used only for this step and not kept (the
# secret is readable only by root, so apt's download sandbox is skipped then).
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    opt=""; \
    if [ -s /run/secrets/extra_ca ]; then \
      opt="-o Acquire::https::CAInfo=/run/secrets/extra_ca -o APT::Sandbox::User=root"; \
      sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources; \
    fi; \
    apt-get $opt update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get $opt install -y -qq --no-install-recommends iptables iproute2 >/dev/null; \
    apt-get clean

COPY bin/linux-amd64/intake-analyze bin/linux-amd64/intake-sinkhole bin/linux-amd64/intake-replay /usr/local/bin/
USER 65534:65534
LABEL org.opencontainers.image.source="https://github.com/1337-llama/tool-intake" \
      org.opencontainers.image.description="Tool Intake sandbox helpers (analyzer, sinkhole, replay)"
