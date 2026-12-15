# syntax=docker/dockerfile:1.7
# Pathos — build Rust statiquement lié à la glibc, exécution distroless sans shell,
# utilisateur non privilégié (65532), un seul volume /data.

FROM rust:1.96-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml docker-compose.yml .env.example ./
COPY src/ src/
COPY templates/ templates/
COPY static/ static/
COPY migrations/ migrations/
COPY providers/ providers/
COPY deploy/upgrade-2.sh deploy/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && install -D -m 0755 target/release/pathos /out/pathos \
    && install -d -m 0700 /out/data

FROM gcr.io/distroless/cc-debian12:nonroot
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Pathos" \
      org.opencontainers.image.description="Vulnérabilités AWS Inspector des images ECR réellement déployées" \
      org.opencontainers.image.vendor="Apalala srl" \
      org.opencontainers.image.url="https://www.apalala.be" \
      org.opencontainers.image.source="https://github.com/Apalala-sprl/Pathos" \
      org.opencontainers.image.licenses="PolyForm-Shield-1.0.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/pathos /usr/local/bin/pathos
COPY --from=build --chown=65532:65532 /out/data /data
ENV PATHOS_DATA_DIR=/data \
    PATHOS_LISTEN=0.0.0.0:8090
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/pathos", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/pathos"]
CMD ["serve"]
