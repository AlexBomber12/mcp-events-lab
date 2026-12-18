FROM rust:1.100.1-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* && install -d -o 10001 -g 10001 -m 0700 /data
COPY --from=build /build/target/release/mcp-events-lab /usr/local/bin/lab
USER 10001:10001
ENV LAB_DB=/data/lab.db LAB_BIND=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s CMD curl -fsS http://127.0.0.1:8080/ready || exit 1
ENTRYPOINT ["/usr/local/bin/lab"]
