# SPDX-License-Identifier: AGPL-3.0-only

FROM node:22.23.4-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d AS dependencies
WORKDIR /src
COPY cloudflare/package.json cloudflare/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --include=dev --no-audit --no-fund

FROM dependencies AS runtime
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) workerd_arch=64 ;; \
      arm64) workerd_arch=arm64 ;; \
      *) exit 1 ;; \
    esac \
    && install -Dm0755 "node_modules/@cloudflare/workerd-linux-$workerd_arch/bin/workerd" /out/usr/local/bin/workerd \
    && mkdir -p /out/etc/ssl/certs \
    && node -p 'require("node:tls").rootCertificates.join("\n")' > /out/etc/ssl/certs/ca-certificates.crt \
    && find /out -exec touch -d @0 {} +

FROM dependencies AS application
COPY workerd/relay.capnp workerd/start.sh /out/app/
COPY cloudflare/src ./src
RUN ./node_modules/.bin/esbuild src/index.ts --bundle --format=esm --platform=neutral --main-fields=module,main \
      --external:cloudflare:workers --outfile=/out/app/worker.mjs \
    && chmod 0755 /out/app \
    && chmod 0444 /out/app/relay.capnp \
    && chmod 0555 /out/app/start.sh \
    && find /out -exec touch -d @0 {} +

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --link --from=runtime /out/ /
COPY --link --from=application /out/ /
ARG SOURCE_REVISION
LABEL org.opencontainers.image.source="https://github.com/UniClipboard/relay" \
      org.opencontainers.image.revision="$SOURCE_REVISION" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/start.sh"]
