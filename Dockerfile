# RustyWP — one binary + SQLite. Multi-stage: build in Rust, run slim.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY core/ core/
RUN cd core && cargo build --release && cp target/release/rustywp /rustywp

FROM debian:bookworm-slim
RUN useradd --system --home /data rustywp && mkdir -p /data && chown rustywp /data
COPY --from=build /rustywp /usr/local/bin/rustywp
USER rustywp
WORKDIR /data
ENV PORT=8080 RUSTYWP_BIND=0.0.0.0 RUSTYWP_DB=/data/rustywp.db RUSTYWP_UPLOADS=/data/uploads \
    RUSTYWP_THEMES=/data/themes RUSTYWP_PLUGINS=/data/plugins
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s \
  CMD /usr/local/bin/rustywp status --json >/dev/null || exit 1
ENTRYPOINT ["rustywp"]
