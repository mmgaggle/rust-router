RUST_IMAGE ?= docker.io/library/rust:1-bookworm
CARGO_VOL  ?= rust-router-cargo-cache
PODMAN_RUN  = podman run --rm \
	-v $(CURDIR):/work:Z \
	-v $(CARGO_VOL):/usr/local/cargo/registry \
	-w /work \
	$(RUST_IMAGE)

.PHONY: check test clippy fmt build release image-router image-egress images

check:
	$(PODMAN_RUN) cargo check --all-targets

test:
	$(PODMAN_RUN) cargo test -- --nocapture

clippy:
	$(PODMAN_RUN) sh -c 'rustup component add clippy && cargo clippy --all-targets -- -D warnings'

fmt:
	$(PODMAN_RUN) sh -c 'rustup component add rustfmt && cargo fmt --all'

build:
	$(PODMAN_RUN) cargo build --bins

release:
	$(PODMAN_RUN) cargo build --release --bins

image-router:
	podman build --target runtime-router -t rust-router:latest -f Containerfile .

image-egress:
	podman build --target runtime-egress -t rust-egress:latest -f Containerfile .

images: image-router image-egress
