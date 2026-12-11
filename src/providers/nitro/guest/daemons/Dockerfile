# Multi-stage build for sbx-node-daemon (blob-cache + node-proxy)
# Build context should be this directory: src/providers/nitro/guest/daemons/
FROM public.ecr.aws/docker/library/rust:1.88-trixie AS builder

RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM public.ecr.aws/docker/library/debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/sbx-node-daemon /usr/local/bin/sbx-node-daemon
RUN chmod 0755 /usr/local/bin/sbx-node-daemon
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/sbx-node-daemon"]
