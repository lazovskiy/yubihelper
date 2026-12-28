# syntax=docker/dockerfile:1
#
# Builds the release binary to run on as many Linux machines as possible:
#
#   docker build --output type=local,dest=out .
#
# leaves out/yubihelper. It is built against glibc 2.17 for the baseline
# x86-64 instruction set, with libpcsclite linked in. It still needs glibc
# and, for the dialogs, the graphics libraries of the desktop: those are
# loaded at run time and cannot be linked in, see README.md.
#
# The C compiler and the linker are zig: it has the headers and the symbol
# versions of every glibc, so the version to build against is an argument
# here and not the age of the image.

ARG RUST_IMAGE=rust:1.99-bookworm

FROM ${RUST_IMAGE} AS base
ARG ZIG_VERSION=0.17.1
ARG ZIGBUILD_VERSION=0.25.1
ARG MESON_VERSION=1.13.1
ARG NINJA_VERSION=1.11.1.3
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-venv flex \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/tools \
    && /opt/tools/bin/pip install --no-cache-dir \
        "ziglang==${ZIG_VERSION}" "cargo-zigbuild==${ZIGBUILD_VERSION}" \
        "meson==${MESON_VERSION}" "ninja==${NINJA_VERSION}" \
    && printf '#!/bin/sh\nexec /opt/tools/bin/python -m ziglang "$@"\n' > /opt/tools/bin/zig \
    && chmod +x /opt/tools/bin/zig
ENV PATH=/opt/tools/bin:$PATH
# The oldest glibc the Rust standard library supports. A binary runs with a
# newer glibc than it was built against, never with an older one.
ARG GLIBC=2.17
ENV GLIBC=${GLIBC}

FROM base AS pcsclite
# The client library talks to pcscd in a protocol that changes between
# releases: keep this at the version of pcscd on the machines the binary is
# for. 2.4.1 is what Ubuntu 26.04 has.
ARG PCSC_REPO=https://github.com/LudovicRousseau/PCSC.git
ARG PCSC_TAG=2.4.1
ARG PCSC_COMMIT=5a96d5b1c6a3658c581a793d01f6a00e1a44e360
RUN git clone --depth 1 --branch "${PCSC_TAG}" "${PCSC_REPO}" /pcsc \
    # A tag can be moved; the commit cannot.
    && test "$(git -C /pcsc rev-parse HEAD)" = "${PCSC_COMMIT}"
# Only the client library is built. The daemon and what it needs (udev,
# systemd, polkit, reader drivers) stay out; the socket path is the default
# one, /run/pcscd, which is where the distributions put it.
# `-mcpu=x86_64`: nothing newer than the first x86-64 processors had.
RUN CC="zig cc -target x86_64-linux-gnu.${GLIBC} -mcpu=x86_64" AR="zig ar" \
    meson setup /pcsc/build /pcsc \
        --buildtype=release \
        -Ddefault_library=static \
        -Dlibsystemd=false -Dlibudev=false -Dpolkit=false \
        -Dusb=false -Dserial=false \
    && ninja -C /pcsc/build libpcsclite.a \
    && install -Dm644 /pcsc/build/libpcsclite.a /opt/pcsclite/lib/libpcsclite.a

FROM base AS build
COPY --from=pcsclite /opt/pcsclite /opt/pcsclite
# Read by the build script of the pcsc-sys crate.
ENV PCSC_LIB_DIR=/opt/pcsclite/lib \
    PCSC_LIB_NAME=static=pcsclite
# The baseline instruction set here too. Code that picks a faster path after
# asking the processor at run time is not affected and does not need to be.
ENV RUSTFLAGS="-C target-cpu=x86-64"
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
# The unit files `install` writes are part of the binary.
COPY dist dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo zigbuild --release --locked --target "x86_64-unknown-linux-gnu.${GLIBC}" \
    && cp target/x86_64-unknown-linux-gnu/release/yubihelper /yubihelper
# The point of this build; it fails if the binary turned out otherwise.
RUN set -e; \
    readelf -d /yubihelper | grep NEEDED; \
    if readelf -d /yubihelper | grep -i pcsclite; then exit 1; fi; \
    newest=$(objdump -T /yubihelper | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' \
        | sort -t. -k1,1n -k2,2n -k3,3n | tail -1); \
    echo "newest glibc symbol version: ${newest}"; \
    test "$(printf '%s\n' "${newest}" "${GLIBC}" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)" = "${GLIBC}"

FROM scratch
COPY --from=build /yubihelper /yubihelper
