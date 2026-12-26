// SPDX-License-Identifier: AGPL-3.0-only

import type { Reporter } from "./telemetry";
/**
 * AWS Signature Version 4 (SigV4) client for
 * Cloudflare Workers using Web Crypto. Supports Tencent COS, Cloudflare R2,
 * AWS S3, Aliyun OSS, MinIO, and Backblaze B2.
 */

import { DOMParser, onWarningStopParsing } from "@xmldom/xmldom";
import { readLimited } from "./body";
import { bytesToHex, sha256, utf8Bytes } from "./crypto";

const EMPTY_PAYLOAD_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD";
const DEFAULT_PRESIGN_TTL_SEC = 300;
const MAX_PRESIGN_TTL_SEC = 1800;
const STORAGE_REQUEST_TIMEOUT_MS = 30_000;

export type StorageProfile = "global" | "cn";

export interface S3Config {
  endpoint: string;
  service?: Fetcher;
  publicEndpoint?: string;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle: boolean;
  keyPrefix: string;
  presignTtlSec: number;
}

export interface PresignedURL {
  method: "PUT" | "GET";
  url: string;
  expires_at_ms: number;
}

export interface ObjectMeta {
  size: number;
  etag: string;
}

export class S3Error extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly failure: "storage_http" | "invalid_metadata" | "invalid_copy_result" = "storage_http"
  ) {
    super(message);
  }
}

function objectMeta(size: number, rawETag: string | null): ObjectMeta {
  const etag = rawETag?.trim().replace(/^"(.*)"$/, "$1");
  if (!Number.isSafeInteger(size) || size < 0 || !etag || /["\s]/.test(etag)) {
    throw new S3Error("Invalid S3 object metadata", 200, "invalid_metadata");
  }
  return { size, etag };
}

function validCopyResult(bytes: Uint8Array | null): boolean {
  if (!bytes?.length) return false;
  try {
    const xml = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
    if (xml.includes("<!DOCTYPE")) return false;
    const parser = new DOMParser({ onError: onWarningStopParsing });
    const root = parser.parseFromString(xml, "application/xml").documentElement;
    if (root?.localName !== "CopyObjectResult" || root.getElementsByTagNameNS("*", "Error").length) return false;
    const tags = root.getElementsByTagNameNS("*", "ETag");
    const tag = tags.item(0);
    return tags.length === 1 && tag?.parentNode === root && !!tag.textContent?.trim();
  } catch {
    // XML parser messages can contain provider response data.
    return false;
  }
}

export function parseStorageProfile(raw: string | null | undefined): StorageProfile {
  return raw?.trim().toLowerCase() === "cn" ? "cn" : "global";
}

function loadExactS3ProfileConfig(env: Env, profile: StorageProfile): S3Config | null {
  const isCn = profile === "cn";
  const endpoint = ((isCn ? env.S3_CN_ENDPOINT : env.S3_ENDPOINT) ?? "").trim();
  const bucket = ((isCn ? env.S3_CN_BUCKET : env.S3_BUCKET) ?? "").trim();
  const accessKeyId = ((isCn ? env.S3_CN_ACCESS_KEY_ID : env.S3_ACCESS_KEY_ID) ?? "").trim();
  const secretAccessKey = ((isCn ? env.S3_CN_SECRET_ACCESS_KEY : env.S3_SECRET_ACCESS_KEY) ?? "").trim();
  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
    return null;
  }
  const region = ((isCn ? env.S3_CN_REGION : env.S3_REGION) ?? "").trim() || "auto";
  const publicEndpoint = ((isCn ? env.S3_CN_PUBLIC_ENDPOINT : env.S3_PUBLIC_ENDPOINT) ?? "").trim() || undefined;
  const forcePathStyle = parseBool(isCn ? env.S3_CN_FORCE_PATH_STYLE : env.S3_FORCE_PATH_STYLE);
  const keyPrefix =
    ((isCn ? env.S3_CN_KEY_PREFIX ?? env.S3_KEY_PREFIX : env.S3_KEY_PREFIX) ?? "")
      .trim()
      .replace(/^\/+|\/+$/g, "") || "mailboxes";
  const rawTtl = Number.parseInt(
    ((isCn ? env.S3_CN_PRESIGN_TTL_SEC ?? env.S3_PRESIGN_TTL_SEC : env.S3_PRESIGN_TTL_SEC) ?? "").trim(),
    10
  );
  const presignTtlSec =
    Number.isFinite(rawTtl) && rawTtl > 0
      ? Math.min(rawTtl, MAX_PRESIGN_TTL_SEC)
      : DEFAULT_PRESIGN_TTL_SEC;

  return {
    endpoint,
    service: isCn ? env.S3_CN_SERVICE : undefined,
    publicEndpoint,
    region,
    bucket,
    accessKeyId,
    secretAccessKey,
    forcePathStyle,
    keyPrefix,
    presignTtlSec,
  };
}

export function hasS3Profile(env: Env, profile: StorageProfile): boolean {
  return loadExactS3ProfileConfig(env, profile) !== null;
}

export function configuredStorageProfiles(env: Env): StorageProfile[] {
  const profiles: StorageProfile[] = [];
  if (hasS3Profile(env, "global")) profiles.push("global");
  if (hasS3Profile(env, "cn")) profiles.push("cn");
  return profiles;
}

export function resolveStorageProfile(env: Env, preferred: StorageProfile): StorageProfile {
  if (hasS3Profile(env, preferred)) return preferred;
  const fallback: StorageProfile = preferred === "cn" ? "global" : "cn";
  if (hasS3Profile(env, fallback)) return fallback;
  return preferred;
}

export function loadS3ConfigForProfile(env: Env, profile: StorageProfile = "global"): S3Config | null {
  const exact = loadExactS3ProfileConfig(env, profile);
  if (exact) return exact;
  const fallback: StorageProfile = profile === "cn" ? "global" : "cn";
  return loadExactS3ProfileConfig(env, fallback);
}

export function loadS3ConfigFromEnv(env: Env): S3Config | null {
  return loadS3ConfigForProfile(env, "global");
}

export class S3Client {
  private readonly endpointUrl: URL;
  private readonly publicEndpointUrl: URL;
  private readonly signingKeys = new Map<string, Promise<Uint8Array>>();

  constructor(
    private readonly cfg: S3Config,
    private readonly r2?: R2Bucket,
    private readonly metrics?: Reporter
  ) {
    this.endpointUrl = parseEndpointUrl(cfg.endpoint);
    this.publicEndpointUrl = cfg.publicEndpoint ? parseEndpointUrl(cfg.publicEndpoint) : this.endpointUrl;
  }

  private signingKey(dateStamp: string): Promise<Uint8Array> {
    let cached = this.signingKeys.get(dateStamp);
    if (!cached) {
      cached = deriveSigningKey(this.cfg.secretAccessKey, dateStamp, this.cfg.region, "s3");
      this.signingKeys.set(dateStamp, cached);
    }
    return cached;
  }

  get presignTtlSec(): number {
    return this.cfg.presignTtlSec;
  }

  get hasR2Binding(): boolean {
    return Boolean(this.r2);
  }

  objectKey(mailboxId: string, transferId: string, index: number): string {
    return `${this.cfg.keyPrefix}/${mailboxId}/transfers/${transferId}/chunks/${index}`;
  }

  async presignPut(key: string, ttlSec: number, nowMs = Date.now(), contentLength?: number): Promise<PresignedURL> {
    return this.presign("PUT", key, ttlSec, nowMs, contentLength);
  }

  async presignGet(key: string, ttlSec: number, nowMs = Date.now()): Promise<PresignedURL> {
    return this.presign("GET", key, ttlSec, nowMs);
  }

  private async presign(
    method: "PUT" | "GET", key: string, ttlSec: number, nowMs: number, contentLength?: number
  ): Promise<PresignedURL> {
    const expSec = Math.max(1, Math.min(Math.floor(ttlSec || this.cfg.presignTtlSec), this.cfg.presignTtlSec, MAX_PRESIGN_TTL_SEC));
    const { amzDate, dateStamp } = formatAmzDate(nowMs);
    const scope = `${dateStamp}/${this.cfg.region}/s3/aws4_request`;
    const { scheme, host, canonicalUri } = this.objectAddress(this.publicEndpointUrl, key);
    const signedHeaders = contentLength === undefined ? "host" : "content-length;host";
    const canonicalHeaders = contentLength === undefined
      ? `host:${host}\n`
      : `content-length:${contentLength}\nhost:${host}\n`;

    const queryPairs: Array<[string, string]> = [
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${this.cfg.accessKeyId}/${scope}`],
      ["X-Amz-Date", amzDate],
      ["X-Amz-Expires", String(expSec)],
      ["X-Amz-SignedHeaders", signedHeaders],
    ];
    const canonicalQuery = buildCanonicalQuery(queryPairs);
    const canonicalRequest = [
      method,
      canonicalUri,
      canonicalQuery,
      canonicalHeaders,
      signedHeaders,
      UNSIGNED_PAYLOAD,
    ].join("\n");

    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      scope,
      bytesToHex(await sha256(utf8Bytes(canonicalRequest))),
    ].join("\n");

    const keyBytes = await this.signingKey(dateStamp);
    const sig = bytesToHex(await hmacSha256(keyBytes, utf8Bytes(stringToSign)));
    const url = `${scheme}://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${sig}`;

    return {
      method,
      url,
      expires_at_ms: nowMs + expSec * 1000,
    };
  }

  private async measure<T>(method: string, operation: () => Promise<T>): Promise<T> {
    if (!this.metrics) return operation();
    const start = performance.now();
    try {
      const result = await operation();
      if (result === null) this.metrics.count("storage_err_permanent");
      return result;
    } catch (err) {
      const permanent = err instanceof S3Error && err.status < 500 && ![408,429].includes(err.status);
      this.metrics.count(method === "delete" ? "orphan_cleanup_failed" :
        permanent ? "storage_err_permanent" : "storage_err_transient");
      throw err;
    } finally {
      if (method !== "delete") this.metrics.duration("storage_"+method+"_ms",performance.now()-start);
    }
  }

  async headObject(key: string, nowMs = Date.now()): Promise<ObjectMeta | null> {
    return this.measure("head", async () => {
      if (this.r2) {
        const obj = await this.r2.head(key);
        if (!obj) return null;
        return objectMeta(obj.size, obj.etag);
      }
      const resp = await this.signedFetch("HEAD", key, nowMs);
      if (resp.status === 404) return null;
      if (resp.status !== 200) {
        throw new S3Error(`S3 HEAD failed with status ${resp.status}`, resp.status);
      }
      // Missing metadata must not turn into a zero-byte upload and trigger destructive rejection.
      const length = resp.headers.get("Content-Length") ?? "";
      return objectMeta(/^\d+$/.test(length) ? Number(length) : NaN, resp.headers.get("ETag"));
    });
  }

  async putObject(
    key: string,
    body: Uint8Array,
    digest: Uint8Array,
    nowMs = Date.now(),
    timeoutMs = STORAGE_REQUEST_TIMEOUT_MS
  ): Promise<string> {
    return this.measure("put", async () => {
      if (this.r2) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        const putPromise = this.r2.put(key, body, { sha256: bytesToHex(digest) });
        // Prevent unhandled rejection if r2.put() settles after the deadline has elapsed;
        // callers keep fallback cleanup queued on status 408 to delete any late-created object.
        void putPromise.then(() => undefined, () => undefined);
        try {
          const obj = await Promise.race([
            putPromise,
            new Promise<never>((_, reject) => {
              timer = setTimeout(() => reject(new S3Error("R2 PUT timed out", 408)), timeoutMs);
            }),
          ]);
          if (!obj) {
            throw new S3Error("R2 PUT returned no object", 502);
          }
          return obj.etag.replace(/^"|"$/g, "");
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
      }
      const resp = await this.signedFetch("PUT", key, nowMs, { "x-amz-content-sha256": bytesToHex(digest) }, body, timeoutMs);
      const etag = (resp.headers.get("ETag") ?? "").replace(/^"|"$/g, "");
      await resp.body?.cancel();
      if (!resp.ok) {
        throw new S3Error(`S3 PUT failed with status ${resp.status}`, resp.status);
      }
      return etag;
    });
  }

  async putObjectStream(
    key: string,
    body: ReadableStream<Uint8Array>,
    contentLength: number,
    digestHex: string,
    nowMs = Date.now(),
    timeoutMs = STORAGE_REQUEST_TIMEOUT_MS
  ): Promise<string> {
    return this.measure("put", async () => {
      if (this.r2) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        const putPromise = this.r2.put(key, body, { sha256: digestHex });
        void putPromise.then(() => undefined, () => undefined);
        try {
          const obj = await Promise.race([
            putPromise,
            new Promise<never>((_, reject) => {
              timer = setTimeout(() => reject(new S3Error("R2 PUT timed out", 408)), timeoutMs);
            }),
          ]);
          if (!obj) {
            throw new S3Error("R2 PUT returned no object", 502);
          }
          return obj.etag.replace(/^"|"$/g, "");
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
      }
      const resp = await this.signedFetch(
        "PUT",
        key,
        nowMs,
        {
          "content-length": String(contentLength),
          "x-amz-content-sha256": digestHex,
        },
        body,
        timeoutMs
      );
      const etag = (resp.headers.get("ETag") ?? "").replace(/^"|"$/g, "");
      await resp.body?.cancel();
      if (!resp.ok) {
        throw new S3Error(`S3 PUT failed with status ${resp.status}`, resp.status);
      }
      return etag;
    });
  }

  async deleteObject(key: string, nowMs = Date.now()): Promise<void> {
    return this.measure("delete", async () => {
      if (this.r2) {
        await this.r2.delete(key);
        return;
      }
      const resp = await this.signedFetch("DELETE", key, nowMs);
      if (resp.status === 404 || resp.ok) {
        return;
      }
      throw new S3Error(`S3 DELETE failed with status ${resp.status}`, resp.status);
    });
  }

  async copyObject(sourceKey: string, targetKey: string, etag: string): Promise<void> {
    return this.measure("copy", async () => {
      const resp = await this.signedFetch("PUT", targetKey, Date.now(), {
        "x-amz-copy-source": encodeUriPath(`/${this.cfg.bucket}/${sourceKey}`),
        "x-amz-copy-source-if-match": `"${etag}"`,
        "x-amz-metadata-directive": "REPLACE",
      });
      if (resp.status !== 200) {
        await resp.body?.cancel();
        throw new S3Error(`S3 COPY failed with status ${resp.status}`, resp.status);
      }
      // A 200 can carry an Error document. Parse the entire result before publishing the snapshot.
      if (!validCopyResult(await readLimited(resp.body, 64 * 1024))) {
        throw new S3Error("Invalid S3 copy result", resp.status, "invalid_copy_result");
      }
    });
  }

  async deleteTransfer(
    mailboxId: string, transferId: string, totalChunks: number, committedKeys: string[]
  ): Promise<void> {
    const uploadKeys = Array.from({ length: totalChunks }, (_, i) => this.objectKey(mailboxId, transferId, i));
    await Promise.all(uploadKeys.concat(committedKeys).map((key) =>
      this.deleteObject(key).catch(() => {
        // Best-effort cleanup; bucket lifecycle rule serves as fallback.
      })
    ));
  }

  private async signedFetch(
    method: "HEAD" | "DELETE" | "PUT",
    key: string,
    nowMs: number,
    extraHeaders: Record<string, string> = {},
    body?: Uint8Array | ReadableStream<Uint8Array>,
    timeoutMs = STORAGE_REQUEST_TIMEOUT_MS
  ): Promise<Response> {
    const { amzDate, dateStamp } = formatAmzDate(nowMs);
    const scope = `${dateStamp}/${this.cfg.region}/s3/aws4_request`;
    const { scheme, host, canonicalUri } = this.objectAddress(this.endpointUrl, key);

    const headers: Record<string, string> = {
      "x-amz-content-sha256": EMPTY_PAYLOAD_SHA256,
      "x-amz-date": amzDate,
      ...extraHeaders,
    };
    const headersToSign: Record<string, string> = { host, ...headers };
    const headerNames = Object.keys(headersToSign).sort();
    const canonicalHeaders = headerNames.map((name) => `${name}:${headersToSign[name]}\n`).join("");
    const signedHeaders = headerNames.join(";");
    const canonicalRequest = [
      method,
      canonicalUri,
      "",
      canonicalHeaders,
      signedHeaders,
      headers["x-amz-content-sha256"],
    ].join("\n");

    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      scope,
      bytesToHex(await sha256(utf8Bytes(canonicalRequest))),
    ].join("\n");

    const keyBytes = await this.signingKey(dateStamp);
    const sig = bytesToHex(await hmacSha256(keyBytes, utf8Bytes(stringToSign)));
    const authHeader = `AWS4-HMAC-SHA256 Credential=${this.cfg.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`;

    const url = `${scheme}://${host}${canonicalUri}`;
    const init: RequestInit = {
      method,
      headers: { ...headers, Authorization: authHeader },
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    };
    // Only signed backend operations use the standalone node's fixed COS service.
    return this.cfg.service ? this.cfg.service.fetch(url, init) : fetch(url, init);
  }

  private objectAddress(ep: URL, key: string): { scheme: string; host: string; canonicalUri: string } {
    const scheme = ep.protocol.replace(/:$/, "");
    const basePath = ep.pathname.replace(/\/+$/, "");
    const cleanKey = key.replace(/^\/+/, "");
    const hostname = ep.hostname;
    const isIpOrLocal = hostname === "localhost" || /^[0-9.]+$/.test(hostname) || hostname.includes(":");
    const alreadyVhost = hostname.toLowerCase().startsWith(`${this.cfg.bucket.toLowerCase()}.`);

    if (this.cfg.forcePathStyle || isIpOrLocal || alreadyVhost) {
      const path = alreadyVhost
        ? `${basePath}/${cleanKey}`
        : `${basePath}/${this.cfg.bucket}/${cleanKey}`;
      return {
        scheme,
        host: ep.host,
        canonicalUri: encodeUriPath(path),
      };
    }

    return {
      scheme,
      host: `${this.cfg.bucket}.${ep.host}`,
      canonicalUri: encodeUriPath(`${basePath}/${cleanKey}`),
    };
  }
}

function parseEndpointUrl(raw: string): URL {
  const u = new URL(raw);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("S3 endpoint must use http or https");
  }
  return u;
}

function parseBool(v: string | undefined): boolean {
  if (!v) return false;
  return ["1", "true", "yes", "on"].includes(v.trim().toLowerCase());
}

function formatAmzDate(nowMs: number): { amzDate: string; dateStamp: string } {
  const d = new Date(nowMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  const dateStamp = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}`;
  const timeStamp = `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
  return { amzDate: `${dateStamp}T${timeStamp}Z`, dateStamp };
}

function awsPercentEncode(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function encodeUriPath(path: string): string {
  const normalized = path.startsWith("/") ? path : `/${path}`;
  return normalized
    .split("/")
    .map((seg) => awsPercentEncode(seg))
    .join("/");
}

function buildCanonicalQuery(pairs: Array<[string, string]>): string {
  return pairs
    .map(([k, v]): [string, string] => [awsPercentEncode(k), awsPercentEncode(v)])
    .sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}

async function deriveSigningKey(
  secret: string,
  dateStamp: string,
  region: string,
  service: string
): Promise<Uint8Array> {
  const kDate = await hmacSha256(utf8Bytes(`AWS4${secret}`), utf8Bytes(dateStamp));
  const kRegion = await hmacSha256(kDate, utf8Bytes(region));
  const kService = await hmacSha256(kRegion, utf8Bytes(service));
  return hmacSha256(kService, utf8Bytes("aws4_request"));
}
