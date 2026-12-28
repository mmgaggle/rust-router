# Multi-stage Fedora-based Containerfile for rust-router

ARG FEDORA_IMAGE=registry.fedoraproject.org/fedora:latest

FROM ${FEDORA_IMAGE} AS builder
RUN dnf install -y --setopt=install_weak_deps=False \
        cargo \
        rust \
        gcc \
        binutils \
    && dnf clean all

WORKDIR /work

# 1. Cache dependency compilation separately from application source changes
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src migrations \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf '' > src/lib.rs \
    && cargo build --release \
    && rm -rf src migrations

# 2. Copy real sources and build the stripped release binary
COPY migrations ./migrations
COPY src ./src
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --bin rust-router \
    && strip target/release/rust-router

FROM ${FEDORA_IMAGE} AS runtime
RUN groupadd --system --gid 10001 rust-router \
    && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/rust-router --create-home --shell /usr/sbin/nologin rust-router \
    && mkdir -p /var/lib/rust-router/traces /etc/rust-router \
    && chown -R 10001:10001 /var/lib/rust-router

COPY --from=builder /work/target/release/rust-router /usr/local/bin/rust-router

EXPOSE 8443 3128 9090
VOLUME ["/var/lib/rust-router"]

USER 10001:10001
ENV RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/rust-router"]
CMD ["serve", "--config", "/etc/rust-router/config.toml"]
