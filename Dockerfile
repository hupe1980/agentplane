# syntax=docker/dockerfile:1.9
# Build with the minimum supported Rust toolchain.
ARG RUST_VERSION=1.94.1

FROM rust:${RUST_VERSION}-bookworm AS build

# Release builds select the slim or full feature set.
ARG FEATURES=cli

RUN cargo install --locked cargo-auditable --version 0.7.7

WORKDIR /src
COPY . .

# `--locked` so the image is built from the resolved graph the repository tests,
# not from whatever resolved today. A container that drifted from `Cargo.lock`
# would be a second dependency truth.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo auditable build --release --locked --bin agentplane --features "${FEATURES}" \
 && install -Dm755 target/release/agentplane /out/agentplane

# The TLS verifier uses the OS trust store. The binary also needs libgcc.
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

ARG FEATURES
ARG VERSION=0.0.0
ARG REVISION=unknown

LABEL org.opencontainers.image.title="agentplane" \
      org.opencontainers.image.description="Durable, replayable, policy-governed agent runtime — the CLI" \
      org.opencontainers.image.source="https://github.com/hupe1980/agentplane" \
      org.opencontainers.image.documentation="https://hupe1980.github.io/agentplane/" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      io.github.hupe1980.agentplane.features="${FEATURES}"

COPY --from=build /out/agentplane /usr/local/bin/agentplane

# Manifests are mounted here, so the documented command has a short path in it.
WORKDIR /work

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/agentplane"]
CMD ["--help"]
