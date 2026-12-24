# SPDX-License-Identifier: AGPL-3.0-only

FROM node:22.23.4-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d AS build
ARG TARGETARCH
WORKDIR /src
COPY cloudflare/package.json cloudflare/package-lock.json ./
RUN npm ci --include=dev --no-audit --no-fund
COPY cloudflare/src ./src
RUN ./node_modules/.bin/esbuild src/index.ts --bundle --format=esm --platform=neutral --main-fields=module,main \
      --external:cloudflare:workers --outfile=/out/worker.mjs \
    && node -p 'require("node:tls").rootCertificates.join("\n")' > /out/ca-certificates.crt \
    && case "$TARGETARCH" in \
         amd64) workerd_arch=64 ;; \
         arm64) workerd_arch=arm64 ;; \
         *) exit 1 ;; \
       esac \
    && cp "node_modules/@cloudflare/workerd-linux-$workerd_arch/bin/workerd" /out/workerd

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG SOURCE_REVISION
LABEL org.opencontainers.image.source="https://github.com/UniClipboard/relay" \
      org.opencontainers.image.revision="$SOURCE_REVISION" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/workerd /usr/local/bin/workerd
COPY --from=build /out/worker.mjs /app/worker.mjs
COPY --from=build /out/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chmod=0444 workerd/relay.capnp /app/relay.capnp
COPY --chmod=0555 workerd/start.sh /app/start.sh
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/start.sh"]
