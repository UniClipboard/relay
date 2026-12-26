// SPDX-License-Identifier: AGPL-3.0-only
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import WebSocket from "ws";
import { base64UrlEncode, concatBytes, deriveMailboxId, ownerAuthPayload, sha256, tokenHashHex, utf8Bytes } from "../../src/crypto.ts";
import { operations, requestBody, requestPath, response, mustReject, requireThat } from "./schema.mjs";

export async function connect({ origin, key }, ttl, trace) {
  const owner = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", owner.publicKey));
  const token = randomUUID();
  const mailbox_id = await deriveMailboxId(origin, pub);
  const other = randomUUID();
  const hashes = [await tokenHashHex(token), await tokenHashHex(other)];
  const instance = key ? { "X-Unic-Relay-Key": key } : {};

  async function sign(method, path, body) {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = randomUUID();
    const payload = ownerAuthPayload(origin, method, path, ts, nonce, await sha256(body ?? new Uint8Array()));
    const sig = await crypto.subtle.sign("Ed25519", owner.privateKey, concatBytes(utf8Bytes("unic/relay-auth/v1\0"), payload));
    return { "X-Unic-PubKey": base64UrlEncode(pub), "X-Unic-Timestamp": ts, "X-Unic-Nonce": nonce, "X-Unic-Sig": base64UrlEncode(new Uint8Array(sig)) };
  }

  async function call(id, opts = {}) {
    const op = operations.get(id);
    let path = requestPath(op, { mailbox_id, token_hash: hashes[opts.other ? 1 : 0], transfer_id: opts.id, index: opts.index });
    if (opts.badIndex) path = path.replace("/chunks/0", "/chunks/4096");
    const headers = { ...(op.security && !opts.noKey ? instance : {}), ...opts.headers };
    let body;
    if (opts.body !== undefined) {
      const type = opts.type ?? "application/json";
      headers["Content-Type"] = type;
      requestBody(op, type, opts.body);
      body = opts.type ? opts.body : Buffer.from(JSON.stringify(opts.body));
    } else requireThat(!op.requestBody?.required, id + " missing request");
    if (op.security && !opts.unsigned) {
      if (opts.sender || op.security[0].Delivery) headers.Authorization = "Bearer " + (opts.other ? other : token);
      else Object.assign(headers, opts.reuse ?? await sign(op.method, path, body));
    }
    const res = await fetch(origin + path, { method: op.method, headers, body, redirect: "error", signal: AbortSignal.timeout(5000) });
    const bytes = Buffer.from(await res.arrayBuffer());
    const data = !bytes.length ? undefined : res.headers.get("content-type")?.startsWith("application/json") ? JSON.parse(bytes) : bytes;
    response(id, res.status, res.headers, data, ttl);
    requireThat(opts.error ? res.status === opts.error[0] && data.error === opts.error[1] : res.ok, id + " unexpected HTTP outcome " + res.status);
    trace.push([id, res.status, data?.error ?? data?.upload_mode ?? ""]);
    return { data, headers: res.headers, signed: headers };
  }

  async function subscribe(after) {
    const path = requestPath(operations.get("subscribe"), { mailbox_id }) + "?inline=1";
    const headers = { ...instance, ...await sign("GET", path) };
    if (after) headers["Last-Event-ID"] = after;
    const ws = new WebSocket(origin.replace(/^http/, "ws") + path, { headers, handshakeTimeout: 5000 });
    const frames = [];
    ws.on("message", bytes => frames.push(bytes.toString()));
    ws.on("error", () => ws.terminate());
    try {
      const [upgrade] = await once(ws, "upgrade");
      const h = new Headers(upgrade.headers);
      response("subscribe", upgrade.statusCode, h, undefined, ttl);
      const withoutCache = new Headers(h);
      withoutCache.delete("Cache-Control");
      mustReject("cache policy", () => response("subscribe", 101, withoutCache, undefined, ttl));
      const subscription = h.get("X-Unic-Relay-Subscription-ID");
      requireThat(subscription, "missing subscription ID");
      trace.push(["subscribe", 101, ""]);
      return {
        ws, subscription,
        async next() {
          if (!frames.length) await once(ws, "message", { signal: AbortSignal.timeout(5000) });
          return frames.shift();
        },
      };
    } catch (err) {
      ws.terminate();
      throw err;
    }
  }
  async function legacyEvents(sse) {
    const path = requestPath(operations.get("subscribe"), { mailbox_id });
    const res = await fetch(origin + path, {
      headers: { ...instance, ...await sign("GET", path) }, signal: AbortSignal.timeout(5000),
    });
    if (sse) {
      await res.body.cancel();
      requireThat(res.status === 200 && res.headers.get("content-type")?.startsWith("text/event-stream"), "SSE");
    } else {
      requireThat(res.status === 426 &&
        (await res.json()).error === "upgrade_required", "WebSocket required");
    }
  }
  return { call, subscribe, legacyEvents };
}
