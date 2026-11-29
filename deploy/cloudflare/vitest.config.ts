// SPDX-License-Identifier: AGPL-3.0-only

import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        serviceBindings: {
          TEST_CLOUD_VERIFY: async (request) => {
            if (new URL(request.url).pathname !== "/api/relay/v2/keys/verify" ||
                request.method !== "POST" ||
                request.headers.get("Authorization") !== "Bearer test-cloud-secret") {
              return new Response(null, { status: 401 });
            }
            const body = await request.json() as { key_hash?: string; reservation?: { id: string; bytes: number } };
            if (!/^[a-f0-9]{64}$/.test(body.key_hash ?? "")) return new Response(null, { status: 400 });
            if (!body.reservation) return Response.json({ allowed: true });
            if (body.reservation.bytes === 1024) {
              return Response.json({ error: "monthly_quota_exceeded" }, {
                status: 429,
                headers: { "Retry-After": "600" },
              });
            }
            return Response.json({ reserved: true });
          },
        },
        bindings: {
          HYPER_KEEPALIVE_MS: "250",
          S3_ENDPOINT: "https://mock-s3.example",
          S3_REGION: "auto",
          S3_BUCKET: "unic-global-bucket",
          S3_ACCESS_KEY_ID: "AKGLOBAL",
          S3_SECRET_ACCESS_KEY: "SKGLOBAL",
          S3_FORCE_PATH_STYLE: "true",
          S3_KEY_PREFIX: "mailboxes",
          S3_PRESIGN_TTL_SEC: "300",
          S3_CN_ENDPOINT: "https://mock-cos-cn.example",
          S3_CN_REGION: "ap-guangzhou",
          S3_CN_BUCKET: "unic-cn-bucket",
          S3_CN_ACCESS_KEY_ID: "AKCN",
          S3_CN_SECRET_ACCESS_KEY: "SKCN",
          S3_CN_FORCE_PATH_STYLE: "false",
          S3_CN_KEY_PREFIX: "mailboxes",
          S3_CN_PRESIGN_TTL_SEC: "300",
        },
      },
    }),
  ],
  test: {
    include: ["test/**/*.test.ts"],
  },
});
