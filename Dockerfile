# atomd-sync-server: build, then a small runtime image.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY migrations migrations
RUN cargo build --release --locked && strip target/release/atomd-sync-server

FROM debian:bookworm-slim
# Certificates for a storage or sign-in service reached over https.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin atomd \
    && mkdir /data && chown atomd /data
COPY --from=build /src/target/release/atomd-sync-server /usr/local/bin/atomd-sync-server
COPY LICENSE /usr/share/doc/atomd-sync-server/LICENSE
LABEL org.opencontainers.image.title="atomd-sync-server" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
USER atomd
ENV ATOMD_LISTEN=0.0.0.0:8787 \
    ATOMD_DATA=/data
EXPOSE 8787
VOLUME /data
ENTRYPOINT ["atomd-sync-server"]
