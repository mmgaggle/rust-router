# Multi-stage Fedora-based Containerfile producing separate images for:
#   --target runtime-router  (rust-router: LLM TLS pass-through proxy + KV traces)
#   --target runtime-egress  (rust-egress: HTTPS CONNECT splice/bump egress proxy)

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
RUN mkdir -p src/bin migrations \
    && printf 'fn main() {}\n' > src/bin/rust-router.rs \
    && printf 'fn main() {}\n' > src/bin/rust-egress.rs \
    && printf '' > src/lib.rs \
    && cargo build --release \
    && rm -rf src migrations

# 2. Copy real sources and build both stripped release binaries
COPY migrations ./migrations
COPY src ./src
RUN touch src/lib.rs src/bin/rust-router.rs src/bin/rust-egress.rs \
    && cargo build --release --bins \
    && strip target/release/rust-router target/release/rust-egress

# --- Standalone `rust-egress` runtime image ---
FROM ${FEDORA_IMAGE} AS runtime-egress
RUN groupadd --system --gid 10002 rust-egress \
    && useradd --system --uid 10002 --gid 10002 --home-dir /var/lib/rust-egress --create-home --shell /usr/sbin/nologin rust-egress \
    && mkdir -p /var/lib/rust-egress/audit /etc/rust-egress \
    && chown -R 10002:10002 /var/lib/rust-egress

COPY --from=builder /work/target/release/rust-egress /usr/local/bin/rust-egress

EXPOSE 3128 9091
VOLUME ["/var/lib/rust-egress"]

USER 10002:10002
ENV RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/rust-egress"]
CMD ["serve", "--config", "/etc/rust-egress/config.toml"]

# --- Standalone `rust-router` runtime image (default target) ---
FROM ${FEDORA_IMAGE} AS runtime-router
RUN groupadd --system --gid 10001 rust-router \
    && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/rust-router --create-home --shell /usr/sbin/nologin rust-router \
    && mkdir -p /var/lib/rust-router/traces /etc/rust-router \
    && chown -R 10001:10001 /var/lib/rust-router

COPY --from=builder /work/target/release/rust-router /usr/local/bin/rust-router

EXPOSE 8443 9090
VOLUME ["/var/lib/rust-router"]

USER 10001:10001
ENV RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/rust-router"]
CMD ["serve", "--config", "/etc/rust-router/config.toml"]
