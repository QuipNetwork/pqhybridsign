# CI toolchain image for pqhybridsign: the Rust toolchains, targets and
# components the jobs use, Node, wasm-bindgen-cli, wasm-pack, cargo-deny and
# the Debian packages the jobs used to install on every run.
#
# The `build-toolchain-image` job in `.gitlab-ci.yml` builds this file and
# pushes it as `ci-toolchain:<TOOLCHAIN_TAG>`. TOOLCHAIN_TAG is the first 16
# hex digits of this file's SHA-256, so a change here needs a matching change
# to TOOLCHAIN_TAG in `.gitlab-ci.yml`:
#
#     sha256sum .gitlab/ci-toolchain.Dockerfile | cut -c1-16
#
# The job refuses to run when the two disagree, and it never overwrites a tag
# that already exists. The build context is empty: everything comes from the
# pinned sources below.
#
# Nothing watches these pins for updates. Each version must be at least seven
# days old when it is pinned, the same cooldown Cargo.lock follows.

# trixie-20261123, published 2026-11-24.
FROM debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

# rustup 1.29.3, published 2026-11-03.
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
# rust-toolchain.toml selects the `stable` channel, so the image installs that
# channel and asserts that it resolved to this release (2026-11-27). When
# stable moves on, a rebuild fails here until this line changes.
ARG RUST_STABLE=1.100.1
# The `rust-version` field of the workspace Cargo.toml, for the msrv job.
ARG RUST_MSRV=1.95
# Node 24.22.3, published 2026-11-10.
ARG NODE_VERSION=24.22.3
ARG NODE_SHA256=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb
# Must equal the wasm-bindgen version in Cargo.lock. The wasm-test job checks
# this and installs the right version itself when the two differ.
# wasm-bindgen-cli 0.2.127 was published 2026-08-08.
ARG WASM_BINDGEN_VERSION=0.2.127
# wasm-pack 0.15.1, published 2026-10-30.
ARG WASM_PACK_VERSION=0.15.1
# cargo-deny 0.20.2, published 2026-07-09.
ARG CARGO_DENY_VERSION=0.20.2

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git jq libssl-dev pkg-config \
        python3 python3-dev python3-pip python3-venv xz-utils \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSLo /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
    && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --no-modify-path --profile minimal \
        --default-toolchain stable \
        --component clippy,rustfmt \
        --target wasm32-unknown-unknown,thumbv7em-none-eabi \
    && rm -f /tmp/rustup-init \
    && rustup toolchain install "${RUST_MSRV}" --profile minimal \
    && test "$(rustc +stable --version | cut -d' ' -f2)" = "${RUST_STABLE}"

RUN curl -fsSLo /tmp/node.tar.xz \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && mkdir -p /usr/local/node \
    && tar -xJf /tmp/node.tar.xz -C /usr/local/node --strip-components=1 \
    && rm -f /tmp/node.tar.xz

# --locked builds each tool from the lockfile it was published with, so no
# dependency is newer than the tool itself.
RUN cargo install --locked wasm-bindgen-cli --version "${WASM_BINDGEN_VERSION}" \
    && cargo install --locked wasm-pack --version "${WASM_PACK_VERSION}" \
    && cargo install --locked cargo-deny --version "${CARGO_DENY_VERSION}" \
    && rm -rf "${CARGO_HOME}/registry" "${CARGO_HOME}/git"

# Fail the image build here, not in a CI job.
RUN rustc --version \
    && cargo clippy --version \
    && rustfmt --version \
    && rustup target list --installed \
    && rustc "+${RUST_MSRV}" --version \
    && node --version \
    && npm --version \
    && test "$(node --version)" = "v${NODE_VERSION}" \
    && python3 --version \
    && jq --version \
    && g++ --version \
    && wasm-bindgen --version \
    && wasm-pack --version \
    && cargo deny --version
