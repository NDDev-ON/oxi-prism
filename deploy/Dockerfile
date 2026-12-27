# Multi-stage non-root distroless build for oxi-prism (zero shell wrappers).
#   docker build -f deploy/Dockerfile -t oxi-prism:local .
FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder
WORKDIR /build
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends cmake make \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked --bin oxi-prism \
    && install -d -m 0750 /staging/var/lib/oxi-prism /staging/etc/oxi-prism

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=builder --chown=10010:10010 /staging/var/lib/oxi-prism /var/lib/oxi-prism
COPY --from=builder --chown=10010:10010 /staging/etc/oxi-prism /etc/oxi-prism
COPY --from=builder /build/target/release/oxi-prism /usr/local/bin/oxi-prism
USER 10010:10010
WORKDIR /var/lib/oxi-prism
VOLUME ["/var/lib/oxi-prism"]
ENTRYPOINT ["/usr/local/bin/oxi-prism", "serve"]
