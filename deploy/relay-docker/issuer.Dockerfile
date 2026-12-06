FROM rust:1.90-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN cargo build --locked --release -p gentle-remote-issuer

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl jq \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/gentle-relay-issuer \
    && touch /var/lib/gentle-relay-issuer/.volume-seed
COPY --chmod=0555 --from=build /src/target/release/gentle-remote-issuer /usr/local/bin/
COPY --chmod=0555 deploy/relay-docker/issuer-entrypoint.sh /usr/local/bin/
USER 10001:10001
ENTRYPOINT ["/bin/sh", "/usr/local/bin/issuer-entrypoint.sh"]
