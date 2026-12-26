// SPDX-License-Identifier: AGPL-3.0-only
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { setTimeout as wait } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Log, LogLevel, Miniflare } from "miniflare";
import { storageBucket, storageFixture, storageOrigin, storageRegion } from "../storage.mjs";

const [{ text: script }] = (await build({
  entryPoints: [fileURLToPath(new URL("../../src/index.ts", import.meta.url))],
  bundle: true, format: "esm", platform: "neutral", mainFields: ["module", "main"],
  external: ["cloudflare:workers"], write: false,
})).outputFiles;

export const workerHash = createHash("sha256").update(script).digest("hex");

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}

// Go makes real backend HTTP requests. workerd uses the same signed S3 fixture
// through its outbound binding. Both use the same public grants and object checks.
export async function withRelay(provider, fixture, shared, run) {
  const key = shared ? randomUUID() : "";
  const config = {
    RELAY_ACCESS_KEY: key, S3_BUCKET: storageBucket, S3_REGION: storageRegion,
    S3_FORCE_PATH_STYLE: "true", S3_ACCESS_KEY_ID: randomUUID(), S3_SECRET_ACCESS_KEY: randomUUID(),
  };
  const { default_s: ttl, max_s: max } = fixture;
  if (provider === "worker-standalone") {
    const storage = storageFixture(config.S3_ACCESS_KEY_ID, config.S3_SECRET_ACCESS_KEY);
    const mf = new Miniflare(convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, modules: true, script, cf: false, compatibilityDate: "2026-11-26",
      log: new Log(LogLevel.NONE), logRequests: false, telemetry: { enabled: false },
      durableObjects: { MAILBOX_DO: { className: "MailboxDurableObject", useSQLite: true } },
      bindings: { ...config, S3_ENDPOINT: storageOrigin, HYPER_DEFAULT_TTL_SEC: String(ttl), HYPER_MAX_TTL_SEC: String(max) },
      outboundService: request => storage.workerRequest(request),
    }));
    try {
      await run({ origin: (await mf.ready).origin, storage, key });
    } finally {
      await mf.dispose();
    }
    return;
  }
  if (provider !== "go-standalone") throw new Error("Unknown provider");
  const server = createServer(async (req, res) => {
    try {
      const body = req.method === "PUT" ? await Array.fromAsync(req) : null;
      const reply = await storage.workerRequest(new Request(backend + req.url, {
        method: req.method, headers: req.headers, body: body && Buffer.concat(body),
      }));
      res.writeHead(reply.status, Object.fromEntries(reply.headers));
      res.end(Buffer.from(await reply.arrayBuffer()));
    } catch {
      res.writeHead(500).end();
    }
  });
  const backend = await listen(server);
  const storage = storageFixture(config.S3_ACCESS_KEY_ID, config.S3_SECRET_ACCESS_KEY, backend);
  const port = createServer();
  const origin = await listen(port);
  await new Promise(resolve => port.close(resolve));
  const child = spawn(process.env.HYPER_BINARY, [], {
    stdio: "ignore",
    env: { ...config, HYPER_ADDR: new URL(origin).host, HYPER_ORIGIN: origin,
      S3_ENDPOINT: backend, S3_PUBLIC_ENDPOINT: storageOrigin,
      HYPER_DEFAULT_TTL: ttl + "s", HYPER_MAX_TTL: max + "s" },
  });
  const exited = once(child, "exit");
  try {
    for (let attempt = 0; attempt < 100; attempt++) {
      if (child.exitCode !== null) throw new Error("Go startup failed");
      const response = await fetch(origin + "/healthz", { method: "HEAD", signal: AbortSignal.timeout(500) }).catch(() => null);
      if (response) break;
      await wait(30);
    }
    await run({ origin, storage, key });
  } finally {
    child.kill();
    await exited;
    server.close();
  }
}
