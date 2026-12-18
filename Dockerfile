# file-gateway: multi-stage build, small non-root runtime image.
FROM rust:1-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY proto ./proto
COPY src ./src
RUN cargo build --release --locked && strip target/release/file-gateway

FROM debian:trixie-slim
# poppler-utils: pdftoppm / pdfinfo for rendering. Nothing else is installed.
RUN apt-get update \
 && apt-get install -y --no-install-recommends poppler-utils ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/file-gateway /usr/local/bin/file-gateway
COPY rules /etc/file-gateway/rules
ENV YARA_RULES_DIR=/etc/file-gateway/rules \
    GATEWAY_GRPC_ADDR=0.0.0.0:50051 \
    GATEWAY_HTTP_ADDR=0.0.0.0:8080 \
    WORK_DIR=/tmp/file-gateway
# Never root.
USER 65532:65532
EXPOSE 50051 8080
HEALTHCHECK --interval=30s --timeout=15s --start-period=20s --retries=3 CMD ["file-gateway", "healthcheck"]
ENTRYPOINT ["file-gateway"]
