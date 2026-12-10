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
RUN cargo build --release -j 2

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 10001 aegis \
    && useradd -r -u 10001 -g aegis -d /app -s /sbin/nologin aegis
WORKDIR /app
COPY --from=builder /app/target/release/aegis-rust /usr/local/bin/aegis-rust
COPY migrations ./migrations
COPY seed-data ./seed-data
COPY --from=builder /app/static ./static
RUN mkdir -p /app/uploads && chown -R aegis:aegis /app/uploads && chmod -R a+rX /app/migrations /app/seed-data /app/static
USER aegis
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:3000/api/health || exit 1
CMD ["aegis-rust"]
