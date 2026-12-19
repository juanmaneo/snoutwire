# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: 2026 Snoutwire contributors
# Development and CI image. Plain Dockerfile syntax only, so that docker,
# podman and buildah all build it unchanged:
#   docker  build --target dev -t snoutwire-dev .
#   podman  build --target dev -t snoutwire-dev .
#   buildah bud   --target dev -t snoutwire-dev .
# `cargo xtask dev` wraps the build and the bind-mounted run.

ARG RUST_VERSION=1
FROM docker.io/library/rust:${RUST_VERSION}-slim AS dev

ARG UID=1000
ARG GID=1000
ARG CREUSOT_VERSION=0.14.0


# curl and the packages from opam that serve Creusot's installer: curl fetches
# the SMT solvers, opam builds OCaml and the Why3 platform from source
# (autoconf, m4, patch, rsync, unzip, bzip2) against GMP, zlib and ZeroMQ.
# The tunnel uses OS TUN and UDP; no vendor headers or NIC SDKs are needed.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git make curl \
       opam autoconf m4 patch rsync unzip bzip2 pkg-config libgmp-dev zlib1g-dev libzmq3-dev \
       gcc iproute2 \
    && rm -rf /var/lib/apt/lists/*



# The audit tools are pinned to the versions `cargo xtask` installs on a bare
# host, so the gates run the same tool inside and outside the container;
# cargo-llvm-cov follows the toolchain instead.
RUN rustup component add clippy rustfmt llvm-tools-preview \
    && cargo install --locked cargo-llvm-cov cargo-audit@0.22.2 cargo-deny@0.20.2 \
    && rm -rf "${CARGO_HOME}/registry"

# Same UID/GID as the host user so bind-mounted sources keep their ownership
# on Linux hosts; Docker Desktop and podman machine remap ownership themselves.
# The toolchain directory is handed over too: Creusot's installer adds the
# nightly toolchain it compiles with.
RUN (getent group "${GID}" >/dev/null || groupadd -g "${GID}" dev) \
    && useradd -m -u "${UID}" -g "${GID}" -s /bin/sh dev \
    && chown -R "${UID}:${GID}" "${CARGO_HOME}" "${RUSTUP_HOME}"

USER dev
WORKDIR /work
# Creusot, from the tagged checkout `cargo xtask proof` would install on a
# bare host: opam without a sandbox, since the build already runs in a
# container, and without the Why3 IDE, which needs GTK.
RUN opam init --bare --yes --no-setup --disable-sandboxing \
    && opam --cli=2.1 var --global in-creusot-ci=true \
    && git clone --depth=1 --branch "v${CREUSOT_VERSION}" https://github.com/creusot-rs/creusot /tmp/creusot \
    && cd /tmp/creusot && ./INSTALL \
    && cd / && rm -rf /tmp/creusot "${CARGO_HOME}/registry" "${HOME}/.cache/creusot" \
    && opam clean --all-switches --download-cache --repo-cache --switch-cleanup --logs
CMD ["sh"]

# `--target ci` runs every quality gate on a copy of the sources.
FROM dev AS ci
COPY --chown=dev:dev . /work
RUN cargo xtask ci
