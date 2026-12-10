FROM rust:bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY tailwind.config.js ./
COPY templates ./templates
COPY migrations ./migrations
COPY seed-data ./seed-data
COPY static ./static
RUN arch=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/') \
    && curl -fsSL "https://github.com/tailwindlabs/tailwindcss/releases/download/v3.4.17/tailwindcss-linux-${arch}" -o /usr/local/bin/tailwindcss \
    && chmod +x /usr/local/bin/tailwindcss \
    && tailwindcss -i static/css/input.css -o static/css/app.css --minify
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
