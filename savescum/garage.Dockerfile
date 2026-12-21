# Builds Garage from this checkout, so that simulations exercise the code of the
# git ref under test instead of a published release image.
#
# Build context: repository root.
FROM rust:1.95.0-slim-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Favour build time over peak throughput: no LTO, more codegen units.
ENV CARGO_PROFILE_RELEASE_LTO=off \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=2 \
    CARGO_INCREMENTAL=0

WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY fuzz ./fuzz
COPY src ./src
# The simulated cluster only uses the LMDB engine.
RUN cargo build --locked --release -p garage \
      --no-default-features --features bundled-libs,metrics,lmdb,k2v

FROM debian:bookworm-slim
COPY --from=builder /src/target/release/garage /garage
CMD ["/garage", "server"]
