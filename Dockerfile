# syntax=docker/dockerfile:1
# MOSAIC: one image for every role (authority, node, client, serve, endpoint, demo).
#   docker build -t mosaic .
#   docker run --rm --network host mosaic demo --no-open   # Linux; the browser and SOCKS5 bind 127.0.0.1
# See docs/en/operator-guide.md for production use.

FROM rust:1.88-bookworm AS build
WORKDIR /src
# Build dependencies first so source edits don't rebuild them.
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates crates
RUN cargo build --release --locked -p mosaic-cli \
 && strip target/release/mosaic \
 && mkdir -p /out/var/lib/mosaic/run

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/mosaic /usr/local/bin/mosaic
COPY --from=build --chown=nonroot:nonroot /out/var/lib/mosaic /var/lib/mosaic
# Keys and configs live in a volume owned by the non-root user (uid 65532).
VOLUME ["/var/lib/mosaic"]
WORKDIR /var/lib/mosaic
ENV MOSAIC_STATE_DIR=/var/lib/mosaic/run
# 7000 authority, 7100 node, 9050 SOCKS5, 8118 browser, 9100-9101 metrics
EXPOSE 7000 7100 9050 8118
USER nonroot
ENTRYPOINT ["/usr/local/bin/mosaic"]
CMD ["--help"]
