// SPDX-License-Identifier: AGPL-3.0-only
// HTTPS reverse proxy and COS stand-in for the isolated Docker network.
import { readFileSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { createServer } from "node:https";
import { backendOrigin, storageFixture, storageOrigin } from "./storage.mjs";

const relay = "relay.unic.z2blog.com";
const storage = storageFixture(process.env.S3_CN_ACCESS_KEY_ID, process.env.S3_CN_SECRET_ACCESS_KEY);
const local = (req) => req.socket.remoteAddress === "127.0.0.1";
const host = (req) => req.headers.host === req.socket.servername ? req.headers.host : "";
const tls = { key: readFileSync("leaf.key"), cert: readFileSync("leaf.pem") };
const transport = { connects: 0, tls_ok: 0, tls_error: 0, sni_ok: 0, host_ok: 0 };
const record = () => writeFileSync("/tmp/state.json", JSON.stringify({ ...storage.state(), transport }));

function proxy(req, client) {
  const upstream = request({
    hostname: "relay", port: 8080, method: req.method, path: req.url,
    headers: { ...req.headers, "x-forwarded-proto": "https" },
  });
  upstream.on("error", () => client.destroy());
  return upstream;
}

const server = createServer(tls, async (req, res) => {
  try {
    if (host(req) === relay && local(req)) {
      const upstream = proxy(req, res);
      upstream.on("response", (response) => {
        res.writeHead(response.statusCode, response.headers);
        response.pipe(res);
      });
      return req.pipe(upstream);
    }
    // The probe connects on loopback. Only Workerd crosses the private bridge.
    const origin = local(req) ? storageOrigin : backendOrigin;
    if (host(req) !== new URL(origin).host) return res.writeHead(421).end();
    if (!local(req)) transport.host_ok++;
    const url = new URL(req.url, origin);
    const headers = new Headers(req.headers);
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const response = local(req)
      ? await storage.publicRequest(req.method, url, headers, async (limit) => body.length <= limit ? body : null)
      : await storage.workerRequest(new Request(url, { method: req.method, headers, body: body.length ? body : null }));
    record();
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch {
    res.destroy();
  }
});
server.on("connection", socket => {
  if (socket.remoteAddress !== "127.0.0.1") {
    transport.connects++;
    record();
  }
});
server.on("tlsClientError", () => {
  transport.tls_error++;
  record();
});
server.on("secureConnection", socket => {
  if (socket.remoteAddress === "127.0.0.1") return;
  transport.tls_ok++;
  if (socket.servername === new URL(backendOrigin).host) transport.sni_ok++;
  record();
});
server.on("upgrade", (req, client, head) => {
  if (!local(req) || host(req) !== relay) return client.destroy();
  const upstream = proxy(req, client);
  upstream.on("response", () => client.destroy());
  upstream.on("upgrade", (response, socket, data) => {
    client.on("error", () => socket.destroy());
    socket.on("error", () => client.destroy());
    client.write("HTTP/1.1 101 Switching Protocols\r\n");
    for (const [k, v] of Object.entries(response.headers)) client.write(k + ": " + v + "\r\n");
    client.write("\r\n");
    client.write(data);
    socket.write(head);
    client.pipe(socket).pipe(client);
  });
  upstream.end();
});
server.listen(443, "0.0.0.0");
