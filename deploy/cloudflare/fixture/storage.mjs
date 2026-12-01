// SPDX-License-Identifier: AGPL-3.0-only

import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const storageOrigin = "https://relay-storage.test";
export const storageBucket = "fixture-chunks";
export const storageRegion = "auto";

const algorithm = "AWS4-HMAC-SHA256";
const maxBytes = 2 * 1024 * 1024 + 16;
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
const encode = (part) => encodeURIComponent(part).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const etag = (body) => `"${sha256(body)}"`;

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
  const canonicalHeaders = signed.split(";").map((key) =>
    `${key}:${key === "host" ? url.host : headers.get(key)?.trim() ?? ""}\n`
  ).join("");
  const request = [method, url.pathname, query, canonicalHeaders, signed, "UNSIGNED-PAYLOAD"].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${secret}`, date), storageRegion), "s3"), "aws4_request");
  const expected = hmac(key, [algorithm, timestamp, scope, sha256(request)].join("\n"));
  return timingSafeEqual(Buffer.from(signature, "hex"), expected);
}

export function storageFixture(access, secret) {
  const objects = new Map();
  const put = { armed: false, waiting: false, started: 0, completed: 0, discarded: 0 };
  let resume;
  const pathOK = (path) => path.startsWith(`/${storageBucket}/mailboxes/`);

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
      return { objects: { total: keys.length, staged: keys.length - snapshots, snapshots }, put: { ...put } };
    },
    async publicRequest(method, url, headers, readBody) {
      if (!pathOK(url.pathname) || !["PUT", "GET"].includes(method) ||
          [...headers.keys()].some((name) => name === "authorization" || name.startsWith("x-unic-")) ||
          !validGrant(method, url, headers, access, secret)) return new Response(null, { status: 403 });
      if (method === "PUT") {
        const body = await readBody(maxBytes);
        if (body === null) return new Response(null, { status: 413 });
        return write(url.pathname, body, true);
      }
      const value = objects.get(url.pathname);
      return value ? new Response(value, { headers: { etag: etag(value) } }) : new Response(null, { status: 404 });
    },
    async workerRequest(request) {
      const url = new URL(request.url);
      if (url.origin !== storageOrigin || !pathOK(url.pathname)) return new Response(null, { status: 403 });
      const object = objects.get(url.pathname);
      if (request.method === "HEAD") {
        return !object ? new Response(null, { status: 404 }) : new Response(null, {
          headers: { "Content-Length": String(object.length), etag: etag(object) },
        });
      }
      if (request.method === "DELETE") {
        objects.delete(url.pathname);
        return new Response(null, { status: 204 });
      }
      if (request.method !== "PUT") return new Response(null, { status: 405 });
      const copySource = request.headers.get("x-amz-copy-source");
      if (copySource) {
        const source = objects.get(copySource);
        if (!source) return new Response(null, { status: 404 });
        if (request.headers.get("x-amz-copy-source-if-match") !== etag(source)) return new Response(null, { status: 412 });
        objects.set(url.pathname, source);
        return new Response("<CopyObjectResult></CopyObjectResult>");
      }
      const body = Buffer.from(await request.arrayBuffer());
      if (body.length > maxBytes || request.headers.get("x-amz-content-sha256") !== sha256(body)) {
        return new Response(null, { status: 400 });
      }
      return write(url.pathname, body, true);
    },
  };
}
