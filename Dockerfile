FROM rust:1.100.1-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY core core
COPY app app
COPY auth-server auth-server

RUN cargo test --release --locked -p skeptical-auth
RUN cargo build --release --locked -p skeptical-auth

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/skeptical-auth /usr/local/bin/skeptical-auth

WORKDIR /app
ENV PORT=8080
EXPOSE 8080
USER 10001:10001

CMD ["skeptical-auth"]
