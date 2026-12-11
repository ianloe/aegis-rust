FROM rust:bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY tailwind.config.js ./
COPY templates ./templates
COPY migrations ./migrations
COPY seed-data ./seed-data
COPY static ./static
RUN arch=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/') \
    && if [ "$arch" = "x64" ]; then expected_sha="7d24f7fa191d2193b78cd5f5a42a6093e14409521908529f42d80b11fde1f1d4"; \
       elif [ "$arch" = "arm64" ]; then expected_sha="69b1378b8133192d7d2feb12a116fa12d035594f58db3eff215879e4ad8cf39b"; \
       else echo "Unsupported architecture: $arch" >&2; exit 1; fi \
    && curl -fsSL "https://github.com/tailwindlabs/tailwindcss/releases/download/v3.4.17/tailwindcss-linux-${arch}" -o /usr/local/bin/tailwindcss \
    && echo "${expected_sha}  /usr/local/bin/tailwindcss" | sha256sum -c - \
    && chmod +x /usr/local/bin/tailwindcss \
    && tailwindcss -i static/css/input.css -o static/css/app.css --minify
RUN cargo build --release -j 2

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl libssl3 \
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
