// SPDX-License-Identifier: AGPL-3.0-only

// Augments Wrangler-generated Env with optional secrets, Cloud verification,
// dual-region S3 object storage configuration, and optional rate limiting that
// are intentionally omitted from top-level version-controlled wrangler.jsonc.
interface Env {
  POSTHOG_API_KEY?: string;
  POSTHOG_HOST?: string;
  POSTHOG_FLUSH_INTERVAL_SEC?: string;
  RELAY_NODE_ID?: string;
  RELAY_REGION?: string;
  RELAY_RUNTIME?: string;
  RELAY_ACCESS_KEY?: string;
  RELAY_MANAGEMENT_KEY?: string;
  RELAY_ALLOW_LEGACY_BOOTSTRAP?: string;
  RELAY_ORIGIN?: string;
  RELAY_ALLOWED_PUBKEYS?: string;

  CLOUD_VERIFY_URL?: string;
  CLOUD_VERIFY_SECRET?: string;
  CLOUD_VERIFY_CACHE_TTL_SEC?: string;
  CLOUD_PROJECTION_SECRET?: string;
  CLOUD_SETTLE_URL?: string;
  QUOTA_SETTLE_DELAY_MS?: string;

  S3_ENDPOINT?: string;
  S3_PUBLIC_ENDPOINT?: string;
  S3_REGION?: string;
  S3_BUCKET?: string;
  S3_ACCESS_KEY_ID?: string;
  S3_SECRET_ACCESS_KEY?: string;
  S3_FORCE_PATH_STYLE?: string;
  S3_KEY_PREFIX?: string;
  S3_PRESIGN_TTL_SEC?: string;

  S3_CN_ENDPOINT?: string;
  S3_CN_SERVICE?: Fetcher;
  S3_CN_PUBLIC_ENDPOINT?: string;
  S3_CN_REGION?: string;
  S3_CN_BUCKET?: string;
  S3_CN_ACCESS_KEY_ID?: string;
  S3_CN_SECRET_ACCESS_KEY?: string;
  S3_CN_FORCE_PATH_STYLE?: string;
  S3_CN_KEY_PREFIX?: string;
  S3_CN_PRESIGN_TTL_SEC?: string;

  RATE_LIMITER?: {
    limit(options: { key: string }): Promise<{ success: boolean }>;
  };

  R2_BUCKET?: R2Bucket;
}
