// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync, writeFileSync } from "node:fs";
import { once } from "node:events";
import { createHash, randomBytes } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { setTimeout as wait } from "node:timers/promises";
import { base64UrlEncode, encodeSingleFrame, sha256 } from "../../src/crypto.ts";
import { withRelay, workerHash } from "./lab.mjs";
import { connect } from "./driver.mjs";
import { catalog, ContractError, envelope, event, operations, requireThat, mustReject, response, vector } from "./schema.mjs";

const { common } = catalog;
const mime = mode => `application/vnd.unic.relay-${mode}-v1`;
const denied = [401, "unauthorized"];
const missing = [404, "not_found"];
let stage;
const hash = path => createHash("sha256").update(readFileSync(path)).digest("hex");
const report = {
  revision: process.env.RELAY_REVISION,
  sha256: {
    openapi: hash("api/relay/openapi.yaml"), scenarios: hash("api/relay/scenarios.yaml"),
    go: hash(process.env.HYPER_BINARY), worker: workerHash,
  },
  complete: false, runs: [],
};

// As in the transport fixtures, the relay treats the E2EE fields as opaque.
// Use the existing v1 vector shape with fresh metadata and ciphertext hashes.
async function sample(chunks, ttl) {
  const now = Date.now();
  const value = {
    ...vector, transfer_id: randomBytes(16).toString("hex"), created_ms: now, expires_ms: now + ttl * 1000,
    chunk_size: chunks[0].length - 16, total_chunks: chunks.length,
    total_ciphertext_bytes: chunks.reduce((n, c) => n + c.length, 0),
    chunk_hashes: await Promise.all(chunks.map(async c => base64UrlEncode(await sha256(c)))),
  };
  envelope(value);
  return value;
}

async function exercise(lab, fixture, trace, provider) {
  const ttl = fixture.advertised_s;
  const { call, subscribe, legacyEvents } = await connect(lab, ttl, trace);
  const list = async () => (await call("listTransfers")).data.transfers;
  stage = "retention";
  const health = await call("getHealth");
  const head = await call("headHealth");
  requireThat(head.headers.get("content-type")?.startsWith("application/json"), "HEAD content type");
  const enabled = id => catalog.extensions.find(e => e.id === id).providers.includes(provider);
  for (const result of [health, head]) {
    requireThat(result.headers.get("X-Unic-Relay-Shared-Version") === (enabled("shared-upload") ? "1" : null), "shared discovery");
    for (const bad of [null, "0", String(ttl * 1000)]) {
      const headers = new Headers(result.headers);
      if (bad === null) headers.delete("X-Unic-Relay-TTL");
      else headers.set("X-Unic-Relay-TTL", bad);
      mustReject("retention", () => response("headHealth", 200, headers, undefined, ttl));
    }
  }
  if (enabled("health-details")) {
    requireThat(health.data.runtime === "cloudflare-workers" && health.data.storage_profiles.includes("global"), "storage profile");
  } else requireThat(!("runtime" in health.data || "storage_profiles" in health.data), "undeclared health extension");
  await legacyEvents(enabled("legacy-sse"));
  stage = "admission";
  if (lab.key) await call("listTransfers", { noKey: true, error: denied });
  await call("listTransfers", { unsigned: true, error: denied });
  const reg = await call("registerSender", { body: { max_bytes: 1048576 } });
  await call("registerSender", { body: { max_bytes: 1048576 }, reuse: reg.signed, error: denied });

  stage = "events";
  const socket = await subscribe();
  let cursor;
  try {
    socket.ws.send("ping");
    requireThat(await socket.next() === "pong", "heartbeat");
    for (const mode of ["inline", "direct"]) {
      stage = mode;
      const bytes = randomBytes(1024);
      const env = await sample([bytes], ttl);
      const id = env.transfer_id;
      const { data } = await call("createTransfer", { type: mime(mode), body: encodeSingleFrame(env, bytes) });
      requireThat(data.upload_mode === mode && data.transfer_id === id && data.expires_at_ms === env.expires_ms, "create result");
      const frame = JSON.parse(await socket.next());
      event(frame);
      requireThat(frame.event === "transfer_announced" && frame.data.transfer_id === id && isDeepStrictEqual(frame.data.envelope, env), "announcement");
      const invalid = structuredClone(frame);
      delete invalid.data.envelope;
      mustReject("announcement without envelope", () => event(invalid));
      cursor = frame.id;
      if (mode === "inline") {
        requireThat(frame.data.inline_chunk_b64 === base64UrlEncode(bytes), "inline ciphertext");
        const raw = await call("downloadChunk", { id, index: 0, headers: { Accept: "application/octet-stream" } });
        requireThat(raw.headers.get("cache-control") === "no-store" && bytes.equals(raw.data), "inline download");
      } else {
        const ready = JSON.parse(await socket.next());
        event(ready);
        requireThat(ready.event === "chunk_ready" && ready.data.transfer_id === id && ready.data.chunk_index === 0, "ready event");
      }
      const rows = await list();
      requireThat(rows.length === 1 && rows[0].expires_at_ms === env.expires_ms && rows[0].available_bitmap === "AQ", "listing");
      await call("ackTransfer", { id });
      await call("ackTransfer", { id });
      await call("downloadChunk", { id, index: 0, error: missing });
    }
    const closed = once(socket.ws, "close", { signal: AbortSignal.timeout(5000) });
    await call("unsubscribe", { body: { subscription_id: socket.subscription } });
    await closed;
  } finally {
    socket.ws.terminate();
  }
  stage = "replay";
  const replay = await subscribe(cursor);
  try {
    const frame = JSON.parse(await replay.next());
    event(frame, true);
    mustReject("replayed ciphertext", () => event({ ...frame, data: { ...frame.data, inline_chunk_b64: "AA" } }, true));
    requireThat(frame.event === "chunk_ready" && Number(frame.id) > Number(cursor), "replay cursor");
  } finally {
    replay.ws.terminate();
  }

  stage = "malformed-frames";
  for (const mode of ["inline", "direct"]) {
    await call("createTransfer", { type: mime(mode), body: Buffer.from([0, 1]), error: [400, "invalid_" + mode + "_frame"] });
  }
  requireThat(!(await list()).length, "invalid frame persisted");

  await call("downloadChunk", { id: vector.transfer_id, index: 0, badIndex: true, error: [400, "invalid_chunk_index"] });
  mustReject("unexpected error status", () => response("downloadChunk", 201, new Headers(), undefined, ttl));

  stage = "presigned-round-trip";
  const chunks = [randomBytes(262144 + 16), randomBytes(48)];
  const env = await sample(chunks, ttl);
  const id = env.transfer_id;
  const { data } = await call("createTransfer", { body: env });
  requireThat(data.upload_mode === "presigned" && data.transfer_id === id && data.upload_urls.length === 2, "initial grants");
  await call("commitChunk", { id, index: 0, error: [404, "chunk_not_uploaded"] });
  requireThat((await list())[0].available_bitmap === "AA", "premature availability");
  for (const [index, bytes] of chunks.entries()) {
    const put = (await call("refreshUpload", { id, index })).data;
    const headers = new Headers(put.headers);
    headers.set("Content-Length", String(bytes.length));
    const upload = await lab.storage.publicRequest("PUT", new URL(put.url), headers, async () => bytes);
    requireThat(upload.ok, "invalid PUT grant");
    await call("commitChunk", { id, index });
    const get = (await call("downloadChunk", { id, index })).data;
    const download = await lab.storage.publicRequest("GET", new URL(get.url), new Headers(get.headers), async () => null);
    requireThat(download.ok && get.size === bytes.length && bytes.equals(Buffer.from(await download.arrayBuffer())), "GET integrity");
  }
  requireThat((await list())[0].available_bitmap === "Aw", "completed bitmap");
  await call("registerSender", { other: true });
  await call("deleteTransfer", { id, sender: true, other: true, error: [403, "forbidden"] });
  await call("deleteTransfer", { id, sender: true });
  await call("downloadChunk", { id, index: 0, error: missing });
  stage = "expiry";
  const long = await sample(chunks, fixture.max_s + 120);
  const before = Date.now() + fixture.max_s * 1000;
  const clamped = await call("createTransfer", { body: long });
  requireThat(clamped.data.expires_at_ms >= before && clamped.data.expires_at_ms <= Date.now() + fixture.max_s * 1000, "server TTL cap");
  await call("deleteTransfer", { id: long.transfer_id });
  if (fixture.default_s === 600 && !lab.key) {
    const short = await sample(chunks, 2);
    const created = await call("createTransfer", { body: short });
    requireThat(created.data.expires_at_ms === short.expires_ms, "short signed expiry");
    await wait(2100);
    requireThat(!(await list()).length, "expired listing");
    await call("downloadChunk", { id: short.transfer_id, index: 0, error: missing });
  }
  await call("revokeSender");
  await call("createTransfer", { body: env, error: [403, "forbidden"] });
  requireThat(!(await list()).length, "pending transfer after deletion");
  for (let i = 0; i < 40 && lab.storage.state().objects.total; i++) await wait(50);
  requireThat(lab.storage.state().objects.total === 0, "object cleanup");
}

async function main() {
  envelope(vector);
  requireThat(isDeepStrictEqual(common.providers, ["go-standalone", "worker-standalone"]), "both providers required");
  requireThat(isDeepStrictEqual(common.instanceAdmission, ["anonymous-instance", "shared-key"]), "both admission modes required");
  const fixtures = common.cases.find(c => c.id === "retention").fixtures;
  requireThat(fixtures.some(f => f.default_s === 600 && f.max_s === 1800) &&
    fixtures.some(f => f.default_s > f.max_s && f.max_s > 604800), "default and extended TTL coverage");
  for (const fixture of fixtures) {
    requireThat(Math.min(fixture.default_s, fixture.max_s) === fixture.advertised_s, "invalid retention fixture");
    for (const admission of common.instanceAdmission) {
      let baseline;
      for (const provider of common.providers) {
        const trace = [];
        stage = "startup";
        const row = { provider, admission, ...fixture, trace, passed: false };
        report.runs.push(row);
        await withRelay(provider, fixture, admission === "shared-key", lab => exercise(lab, fixture, trace, provider));
        const covered = new Set(trace.filter(([, status]) => status < 300).map(([id]) => id));
        for (const id of operations.keys()) requireThat(covered.has(id), "uncovered " + id);
        if (baseline) requireThat(isDeepStrictEqual(trace, baseline), "provider trace mismatch");
        baseline = trace;
        row.passed = true;
        console.log(provider, admission, fixture.advertised_s, "seconds:", covered.size, "operations passed");
      }
    }
  }
}

try {
  await main();
  report.complete = true;
} catch (err) {
  report.failure = { stage, reason: err instanceof ContractError ? err.message : err.name };
  console.error("FAILED", report.runs.at(-1)?.provider, report.failure);
  process.exitCode = 1;
} finally {
  writeFileSync(process.env.RELAY_REPORT, JSON.stringify(report, null, 2) + "\n");
}
