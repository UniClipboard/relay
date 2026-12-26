// SPDX-License-Identifier: AGPL-3.0-only

import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const china = process.argv[3] === "--cn";
export const storageBucket = china ? "fixture-chunks-1250000000" : "fixture-chunks";
export const storageRegion = china ? "ap-shanghai" : "auto";
export const storageOrigin = china ? `https://${storageBucket}.cos.accelerate.myqcloud.com` : "https://relay-storage.test";
export const backendOrigin = china ? `https://${storageBucket}.cos.ap-shanghai.myqcloud.com` : storageOrigin;

const algorithm = "AWS4-HMAC-SHA256";
const maxBytes = 2 * 1024 * 1024 + 16;
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
const encode = (part) => encodeURIComponent(part).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const etag = (body) => `"${sha256(body)}"`;

function signedRequest(method, url, headers, secret, timestamp, signed, signature, query, digest) {
  const date = timestamp.slice(0, 8);
  const scope = `${date}/${storageRegion}/s3/aws4_request`;
  const canonicalHeaders = signed.split(";").map((key) =>
    `${key}:${key === "host" ? url.host : headers.get(key)?.trim() ?? ""}\n`
  ).join("");
  const request = [method, url.pathname, query, canonicalHeaders, signed, digest].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${secret}`, date), storageRegion), "s3"), "aws4_request");
  const expected = hmac(key, [algorithm, timestamp, scope, sha256(request)].join("\n"));
  return timingSafeEqual(Buffer.from(signature, "hex"), expected);
}

function validBackend(request, url, access, secret) {
  const h = request.headers;
  const timestamp = h.get("x-amz-date") ?? "";
  const auth = h.get("authorization") ?? "";
  const fields = ["host", ...[...h.keys()].filter(k => k.startsWith("x-amz-"))];
  if (auth.includes("SignedHeaders=content-length;")) fields.push("content-length");
  const signed = fields.sort().join(";");
  const scope = `${timestamp.slice(0, 8)}/${storageRegion}/s3/aws4_request`;
  const prefix = `${algorithm} Credential=${access}/${scope}, SignedHeaders=${signed}, Signature=`;
  const signature = auth.slice(prefix.length);
  return !url.search && /^\d{8}T\d{6}Z$/.test(timestamp) && auth.startsWith(prefix) && /^[a-f0-9]{64}$/.test(signature) &&
    h.has("x-amz-content-sha256") && signedRequest(request.method, url, h, secret, timestamp, signed,
      signature, "", h.get("x-amz-content-sha256"));
}

function validGrant(method, url, headers, access, secret) {
  const q = url.searchParams;
  const timestamp = q.get("X-Amz-Date") ?? "";
  const expires = Number(q.get("X-Amz-Expires"));
  const signed = q.get("X-Amz-SignedHeaders");
  const signature = q.get("X-Amz-Signature") ?? "";
  const expectedHeaders = method === "PUT" ? ["host", "content-length;host"] : ["host"];
  if (q.get("X-Amz-Algorithm") !== algorithm || !expectedHeaders.includes(signed) ||
      !/^\d{8}T\d{6}Z$/.test(timestamp) || !/^[a-f0-9]{64}$/.test(signature) ||
      !Number.isInteger(expires) || expires < 1 || expires > 300) return false;
  const date = timestamp.slice(0, 8);
  const time = Date.parse(`${date.slice(0, 4)}-${date.slice(4, 6)}-${date.slice(6)}T${timestamp.slice(9, 11)}:${timestamp.slice(11, 13)}:${timestamp.slice(13, 15)}Z`);
  const now = Date.now();
  const scope = `${date}/${storageRegion}/s3/aws4_request`;
  if (!Number.isFinite(time) || time - now > 1000 || time + expires * 1000 <= now ||
      q.get("X-Amz-Credential") !== `${access}/${scope}`) return false;
  const query = [...q].filter(([key]) => key !== "X-Amz-Signature")
    .map(([key, value]) => `${encode(key)}=${encode(value)}`).sort().join("&");
  return signedRequest(method, url, headers, secret, timestamp, signed, signature, query, "UNSIGNED-PAYLOAD");
}

export function storageFixture(access, secret, backend = backendOrigin) {
  const objects = new Map();
  const requests = { client_put: 0, client_get: 0, backend_head: 0, backend_copy: 0, backend_put: 0, backend_delete: 0 };
  const put = { armed: false, waiting: false, started: 0, completed: 0, discarded: 0 };
  let resume;
  const pathOK = (path) => path.startsWith(china ? "/mailboxes/" : `/${storageBucket}/mailboxes/`);
  let fault = "none";

  async function write(path, body, staged) {
    if (staged) {
      put.started++;
      if (put.armed) {
        put.armed = false;
        put.waiting = true;
        const store = await new Promise((resolve) => { resume = resolve; });
        if (!store) {
          put.discarded++;
          return new Response(null, { status: 503 });
        }
      }
    }
    objects.set(path, body);
    if (staged) put.completed++;
    return new Response(null, { headers: { etag: etag(body) } });
  }

  return {
    fault(name) {
      if (!["none", "head", "no-size", "no-etag", "copy", "embedded", "truncated", "oversized", "corrupt", "slow"].includes(name)) return false;
      fault = name;
      return true;
    },
    arm() {
      if (put.armed || put.waiting) return false;
      put.armed = true;
      return true;
    },
    release(store = true) {
      if (!resume) return false;
      const release = resume;
      resume = undefined;
      put.waiting = false;
      release(store);
      return true;
    },
    state() {
      const keys = [...objects.keys()];
      const snapshots = keys.filter((key) => key.includes("/committed/")).length;
      return { objects: { total: keys.length, staged: keys.length - snapshots, snapshots }, put: { ...put }, requests: { ...requests } };
    },
    async publicRequest(method, url, headers, readBody) {
      if (url.origin !== storageOrigin || !pathOK(url.pathname) || !["PUT", "GET"].includes(method) ||
          [...headers.keys()].some((name) => name === "authorization" || name.startsWith("x-unic-")) ||
          !validGrant(method, url, headers, access, secret)) return new Response(null, { status: 403 });
      if (method === "PUT") {
        requests.client_put++;
        const body = await readBody(maxBytes);
        if (body === null) return new Response(null, { status: 413 });
        return write(url.pathname, body, true);
      }
      requests.client_get++;
      const value = objects.get(url.pathname);
      if (fault === "corrupt" && value) return new Response(Buffer.alloc(value.length));
      return value ? new Response(value, { headers: { etag: etag(value) } }) : new Response(null, { status: 404 });
    },
    async workerRequest(request) {
      const url = new URL(request.url);
      if (url.origin !== backend || !pathOK(url.pathname) || !validBackend(request, url, access, secret)) {
        return new Response(null, { status: 403 });
      }
      const object = objects.get(url.pathname);
      if (request.method === "HEAD") {
        requests.backend_head++;
        if (fault === "head") return new Response(null, { status: 403 });
        if (!object) return new Response(null, { status: 404 });
        const headers = new Headers({ "Content-Length": String(object.length), etag: etag(object) });
        if (fault === "no-size") headers.delete("Content-Length");
        if (fault === "no-etag") headers.delete("ETag");
        return new Response(null, { headers });
      }
      if (request.method === "DELETE") {
        requests.backend_delete++;
        objects.delete(url.pathname);
        return new Response(null, { status: 204 });
      }
      if (request.method !== "PUT") return new Response(null, { status: 405 });
      const copySource = request.headers.get("x-amz-copy-source");
      if (copySource) {
        requests.backend_copy++;
        if (fault === "copy") return new Response("<Error><Code>AccessDenied</Code></Error>", { status: 403 });
        if (fault === "embedded") return new Response("<Error><Code>InternalError</Code><!-- <CopyObjectResult/> --></Error>");
        if (fault === "truncated") return new Response("<CopyObjectResult><ETag>partial</ETag>");
        if (fault === "oversized") return new Response(`<CopyObjectResult><ETag>${"x".repeat(65536)}</ETag></CopyObjectResult>`);
        if (fault === "slow") await new Promise((resolve) => setTimeout(resolve, 4500));
        const source = objects.get(china ? copySource.slice(storageBucket.length + 1) : copySource);
        if (!source) return new Response(null, { status: 404 });
        if (request.headers.get("x-amz-copy-source-if-match") !== etag(source)) return new Response(null, { status: 412 });
        objects.set(url.pathname, source);
        const namespace = china ? "" : ' xmlns="http://s3.amazonaws.com/doc/2006-03-01/"';
        return new Response(`<CopyObjectResult${namespace}><ETag>${etag(source)}</ETag></CopyObjectResult>`);
      }
      requests.backend_put++;
      const body = Buffer.from(await request.arrayBuffer());
      if (body.length > maxBytes || request.headers.get("x-amz-content-sha256") !== sha256(body)) {
        return new Response(null, { status: 400 });
      }
      return write(url.pathname, body, true);
    },
  };
}
