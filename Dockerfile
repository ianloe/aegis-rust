FROM rust:1.85-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY templates ./templates
COPY migrations ./migrations
COPY seed-data ./seed-data
COPY static ./static
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates libssl3 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/aegis-rust /usr/local/bin/aegis-rust
COPY migrations ./migrations
COPY seed-data ./seed-data
COPY static ./static
EXPOSE 3000
CMD ["aegis-rust"]
