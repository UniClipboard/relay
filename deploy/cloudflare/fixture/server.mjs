// SPDX-License-Identifier: AGPL-3.0-only

import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer as httpServer } from "node:http";
import { createServer as httpsServer } from "node:https";
import { join, resolve } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { convertV4MiniflareOptions, coupleWebSocket, Log, LogLevel, Miniflare } from "miniflare";
import { WebSocketServer } from "ws";
import { storageBucket, storageFixture, storageOrigin, storageRegion, china } from "./storage.mjs";

const relayOrigin = china ? "https://relay.unic.z2blog.com" : "https://relay.uniclipboard.app";
const cnConfig = china ? Object.fromEntries(readFileSync(new URL("../../workerd/relay.env.example", import.meta.url), "utf8")
  .split(/\r?\n/).filter((line) => /^S3_CN_(ENDPOINT|PUBLIC_ENDPOINT|REGION|FORCE_PATH_STYLE)=/.test(line))
  .map((line) => line.split("="))) : {};
const cloudOrigin = "https://relay-cloud.test";
const loopback = "127.0.0.1";
const maxQuota = 1024 * 1024 * 1024;
const subject = "fixture-account";
const token = () => randomBytes(32).toString("hex");
const digest = (data) => createHash("sha256").update(data).digest("hex");
const monthStart = () => {
  const now = new Date();
  return Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1);
};
const reply = (status, error) => Response.json({ error }, { status });

const directoryArg = process.argv[2];
if (!directoryArg || process.argv.length !== (china ? 4 : 3)) {
  console.error("Usage: node fixture/server.mjs PRIVATE_EMPTY_DIRECTORY [--cn]");
  process.exit(2);
}
process.umask(0o077);
const directory = resolve(directoryArg);
mkdirSync(directory, { recursive: true, mode: 0o700 });
const directoryInfo = lstatSync(directory);
if (!directoryInfo.isDirectory() || directoryInfo.uid !== process.getuid() || directoryInfo.mode & 0o077) {
  console.error("The fixture directory must belong to the current user and have mode 0700.");
  process.exit(2);
}
const tlsDir = join(directory, "tls");
mkdirSync(tlsDir, { mode: 0o700 });
const socket = join(directory, "control.sock");
const readyFile = join(directory, "ready.json");

function makeTLS() {
  const openssl = (...args) => execFileSync("openssl", args, { cwd: tlsDir, stdio: "ignore" });
  const names = [relayOrigin, storageOrigin].map((origin) => `DNS:${new URL(origin).hostname}`).join(",");
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-sha256", "-subj",
    "/CN=Local Relay Fixture CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext",
    "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash", "-keyout", "ca.key", "-out", "ca.pem");
  openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Local Relay Fixture",
    "-keyout", "leaf.key", "-out", "leaf.csr");
  writeFileSync(join(tlsDir, "leaf.ext"), `subjectAltName=${names}\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid:always\n`);
  openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
    "-days", "2", "-sha256", "-extfile", "leaf.ext", "-out", "leaf.pem");
  const tls = { key: readFileSync(join(tlsDir, "leaf.key")), cert: readFileSync(join(tlsDir, "leaf.pem")) };
  renameSync(join(tlsDir, "ca.pem"), join(directory, "ca.pem"));
  rmSync(tlsDir, { recursive: true });
  return tls;
}

function cloudFixture(secret) {
  const rows = new Map();
  let verifyCalls = 0;
  let settleCalls = 0;
  return {
    state() {
      const entries = [...rows.values()];
      return { verify_calls: verifyCalls, settle_calls: settleCalls, settled_count: entries.length,
        settled_bytes: entries.reduce((total, entry) => total + entry.bytes, 0), entries };
    },
    async request(request) {
      const url = new URL(request.url);
      if (url.origin !== cloudOrigin || request.method !== "POST" ||
          request.headers.get("Authorization") !== `Bearer ${secret}`) return reply(403, "forbidden");
      if (url.pathname === "/api/relay/v2/keys/verify") {
        verifyCalls++;
        return reply(503, "fixture_cloud_verification_disabled");
      }
      if (url.pathname !== "/api/relay/v2/quota/settle") return reply(404, "not_found");
      settleCalls++;
      const { entries } = await request.json();
      const results = entries.map(({ reservation_id, subject: owner, month_start_ms, bytes }) => {
        const previous = rows.get(reservation_id);
        if (owner !== subject || !Number.isSafeInteger(bytes) || bytes <= 0 ||
            !Number.isSafeInteger(month_start_ms) ||
            (previous && (previous.month_start_ms !== month_start_ms || previous.bytes !== bytes))) {
          return { reservation_id, status: "conflict" };
        }
        rows.set(reservation_id, { reservation_id, month_start_ms, bytes });
        return { reservation_id, status: "settled" };
      });
      return Response.json({ results });
    },
  };
}

const tls = makeTLS();
const [{ text: script }] = (await build({
  entryPoints: [fileURLToPath(new URL("worker.mjs", import.meta.url))],
  bundle: true, format: "esm", platform: "neutral", mainFields: ["module", "main"],
  external: ["cloudflare:workers"], write: false,
})).outputFiles;

let active;
let generation = 0;
let resetting = false;

async function makeTrial(quotaBytes) {
  const access = token();
  const secret = token();
  const cloudSecret = token();
  const projectionSecret = token();
  const storage = storageFixture(access, secret);
  const cloud = cloudFixture(cloudSecret);
  const accountKey = `uc_fixture_${token()}`;
  const mf = new Miniflare(convertV4MiniflareOptions({
    host: loopback, port: 0, modules: true, script, cf: false,
    compatibilityDate: china ? "2026-11-23" : "2026-11-26", compatibilityFlags: ["nodejs_compat"],
    log: new Log(LogLevel.NONE), logRequests: false, telemetry: { enabled: false },
    durableObjects: Object.fromEntries([
      ["ACCOUNT_DO", "AccountDurableObject"], ["AUTHORITY_DO", "QuotaAuthorityDurableObject"],
      ["CREDENTIAL_DO", "CredentialDurableObject"], ["MAILBOX_DO", "MailboxDurableObject"],
    ].map(([name, className]) => [name, { className, useSQLite: true }])),
    bindings: {
      RELAY_ORIGIN: relayOrigin, CLOUD_VERIFY_URL: `${cloudOrigin}/api/relay/v2/keys/verify`,
      CLOUD_VERIFY_SECRET: cloudSecret, CLOUD_PROJECTION_SECRET: projectionSecret, QUOTA_SETTLE_DELAY_MS: "50",
      ...(china ? {
        ...cnConfig, S3_CN_BUCKET: storageBucket, S3_CN_ACCESS_KEY_ID: access, S3_CN_SECRET_ACCESS_KEY: secret,
      } : {
        S3_ENDPOINT: storageOrigin, S3_REGION: storageRegion, S3_BUCKET: storageBucket,
        S3_ACCESS_KEY_ID: access, S3_SECRET_ACCESS_KEY: secret, S3_FORCE_PATH_STYLE: "true", S3_PRESIGN_TTL_SEC: "300",
      }),
    },
    serviceBindings: {
      CLOUD_VERIFY_SERVICE: (request) => cloud.request(request),
      ...(china && { S3_CN_SERVICE: (request) => storage.workerRequest(request) }),
    },
    // Only the dedicated service can reach the regional bucket on the China node.
    outboundService: (request) => china ? reply(403, "private_destination") : storage.workerRequest(request),
  }));
  try {
    const month = monthStart();
    for (const [path, body] of [
      ["/_internal/authority/prepare", { target_mode: "relay", authority_epoch: 1, month_start_ms: month,
        expected_accounts: 1, expected_credentials: 1 }],
      ["/_internal/projection", { handoff_epoch: 1, events: [
        { kind: "account", subject, quota_bytes: quotaBytes, used_bytes: 0, revision: 1, handoff_epoch: 1, month_start_ms: month },
        { kind: "credential", key_hash: digest(accountKey), subject, scope: "relay",
          expires_at_ms: null, max_transfer_bytes: null, revoked: false, revision: 1 },
      ] }],
      ["/_internal/authority/activate", { target_mode: "relay", authority_epoch: 1 }],
    ]) {
      const response = await mf.dispatchFetch(relayOrigin + path, { method: "POST", headers: {
        Authorization: `Bearer ${projectionSecret}`, "Content-Type": "application/json",
      }, body: JSON.stringify(body) });
      await response.body?.cancel();
      if (!response.ok) throw new Error("projection_failed");
    }
    const ns = await mf.getDurableObjectNamespace("ACCOUNT_DO");
    return { trial: { mf, storage, cloud, account: ns.get(ns.idFromName(subject)), generation: ++generation }, accountKey };
  } catch (error) {
    await mf.dispose();
    throw error;
  }
}

async function readBody(req, maxBytes) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

async function control(req) {
  if (req.method === "POST" && req.url === "/reset") {
    let quotaBytes;
    try {
      const body = await readBody(req, 4096);
      quotaBytes = body && JSON.parse(body).quota_bytes;
    } catch {
      return reply(400, "invalid_quota");
    }
    if (!Number.isSafeInteger(quotaBytes) || quotaBytes < 1 || quotaBytes > maxQuota) return reply(400, "invalid_quota");
    if (resetting) return reply(409, "reset_in_progress");
    resetting = true;
    try {
      const { trial, accountKey } = await makeTrial(quotaBytes);
      const previous = active;
      active = trial;
      previous?.storage.release(false);
      await previous?.mf.dispose();
      return Response.json({ generation: trial.generation, quota_bytes: quotaBytes, access_key: accountKey },
        { headers: { "Cache-Control": "no-store" } });
    } finally {
      resetting = false;
    }
  }
  if (!active || resetting) return reply(503, "trial_unavailable");
  const trial = active;
  if (req.method === "GET" && req.url === "/state") {
    return Response.json({
      generation: trial.generation,
      ...(await trial.account.fixtureBalance(monthStart())),
      ...trial.storage.state(),
      cloud: trial.cloud.state(),
    });
  }
  if (req.method === "POST" && req.url === "/put/arm") {
    return trial.storage.arm() ? Response.json({ armed: true }) : reply(409, "barrier_busy");
  }
  if (req.method === "POST" && req.url === "/put/release") {
    return trial.storage.release() ? Response.json({ released: true }) : reply(409, "no_blocked_put");
  }
  if (req.method === "POST" && req.url.startsWith("/fault/")) {
    return trial.storage.fault(req.url.slice(7)) ? Response.json({ changed: true }) : reply(400, "invalid_fault");
  }
  return reply(404, "not_found");
}

const hop = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
  "trailer", "transfer-encoding", "upgrade"]);
async function publicRequest(req, signal) {
  if (!active || resetting) return reply(503, "trial_unavailable");
  if (!req.url?.startsWith("/") || req.url.startsWith("//")) return reply(400, "invalid_path");
  const trial = active;
  const host = req.headers.host;
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value !== undefined && !hop.has(name)) headers.set(name, Array.isArray(value) ? value.join(", ") : value);
  }
  if (host === new URL(storageOrigin).host) {
    return trial.storage.publicRequest(req.method, new URL(storageOrigin + req.url), headers, (limit) => readBody(req, limit));
  }
  if (host !== new URL(relayOrigin).host) return reply(421, "unknown_host");
  const url = new URL(relayOrigin + req.url);
  if (url.pathname !== "/healthz" && !url.pathname.startsWith("/v1/relay/")) return reply(404, "not_found");
  const hasBody = req.method !== "GET" && req.method !== "HEAD";
  return trial.mf.dispatchFetch(url.href, {
    method: req.method, headers, signal,
    ...(hasBody && { body: Readable.toWeb(req), duplex: "half" }),
  });
}

function bridge(handler) {
  return async (req, res) => {
    const abort = new AbortController();
    res.on("close", () => abort.abort());
    try {
      const response = await handler(req, abort.signal);
      for (const [name, value] of response.headers) {
        if (!hop.has(name)) res.setHeader(name, value);
      }
      res.statusCode = response.status;
      res.flushHeaders();
      if (response.body) await pipeline(Readable.fromWeb(response.body), res);
      else res.end();
    } catch (error) {
      if (abort.signal.aborted) return;
      if (handler === control) {
        console.error("Fixture control request failed", error?.name, error?.code ?? "");
      }
      if (res.headersSent) res.destroy();
      else res.writeHead(502).end();
      // Avoid printing transport exceptions. They can contain signed URLs or headers.
    }
  };
}

const unix = httpServer(bridge(control));
const https = httpsServer(tls, bridge(publicRequest));
const sockets = new WebSocketServer({ noServer: true });
https.on("upgrade", async (req, socket, head) => {
  try {
    if (!active || resetting || req.headers.host !== new URL(relayOrigin).host ||
        !/^\/v1\/relay\/mailboxes\/[a-z2-7]{32}\/events(\?|$)/.test(req.url)) return socket.destroy();
    const response = await active.mf.dispatchFetch(relayOrigin + req.url, { headers: req.headers });
    if (response.status !== 101 || !response.webSocket) return socket.destroy();
    sockets.handleUpgrade(req, socket, head, (ws) => {
      coupleWebSocket(ws, response.webSocket).catch(() => ws.terminate());
    });
  } catch {
    socket.destroy();
  }
});
unix.listen(socket);
https.listen(0, loopback);
await Promise.all([once(unix, "listening"), once(https, "listening")]);
const metadata = { relay_origin: relayOrigin, storage_origin: storageOrigin,
  tls_address: `${loopback}:${https.address().port}`, ca_file: join(directory, "ca.pem"), control_socket: socket,
  worker_bundle_sha256: digest(script) };
writeFileSync(readyFile + ".tmp", JSON.stringify(metadata) + "\n", { flag: "wx" });
renameSync(readyFile + ".tmp", readyFile);
console.log("Relay HTTP fixture ready.");

async function stop() {
  for (const ws of sockets.clients) ws.terminate();
  active?.storage.release(false);
  unix.close();
  unix.closeAllConnections();
  https.close();
  https.closeAllConnections();
  await active?.mf.dispose();
  rmSync(readyFile, { force: true });
  process.exit(0);
}
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
