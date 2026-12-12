// SPDX-License-Identifier: AGPL-3.0-only

import { DurableObject } from "cloudflare:workers";
import { clearCloudVerifyCache, verifyAccessKey } from "./auth";
import { sha256, utf8Bytes } from "./crypto";

interface NodeRegistration {
  node_id: string;
  cloud_url: string;
  origin: string;
}

export interface OfficialRelayNode extends NodeRegistration {
  node_credential: string;
  enabled: boolean;
  draining: boolean;
  revision: number;
}

interface StoredNode extends NodeRegistration {
  credential: ArrayBuffer;
  iv: Uint8Array<ArrayBuffer>;
  revision: number;
  enabled: boolean;
  draining: boolean;
}

const REGISTRATION_KEY = "registration";
const MAX_MANAGEMENT_BODY = 4096;

function httpsOrigin(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 512) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password &&
      url.pathname === "/" && !url.search && !url.hash && !url.hostname.endsWith(".")
      ? url.origin
      : null;
  } catch {
    return null;
  }
}

function encryptionContext(node: NodeRegistration): Uint8Array<ArrayBuffer> {
  return new Uint8Array(utf8Bytes(
    `unic/relay-node-registration/v1\0${node.node_id}\0${node.origin}\0${node.cloud_url}`
  ));
}

export class NodeRegistrationDurableObject extends DurableObject<Env> {
  private node: OfficialRelayNode | null = null;
  private awaitingFirstState = true;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const stored = await ctx.storage.get<StoredNode>(REGISTRATION_KEY);
      if (!stored) return;
      // A lifecycle revision prevents legacy admission even when decryption fails.
      this.awaitingFirstState = stored.revision === 0;
      try {
        const credential = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: stored.iv, additionalData: encryptionContext(stored) },
          await this.credentialKey(),
          stored.credential
        );
        this.node = {
          node_id: stored.node_id, origin: stored.origin, cloud_url: stored.cloud_url,
          enabled: stored.enabled, draining: stored.draining, revision: stored.revision,
          node_credential: new TextDecoder().decode(credential),
        };
      } catch {
        // Fail closed until the operator repeats registration after changing the management key.
      }
    });
  }

  private async credentialKey(): Promise<CryptoKey> {
    const secret = this.env.RELAY_MANAGEMENT_KEY?.trim();
    if (!secret || secret.length < 32) throw new Error("node_registration_unavailable");
    const material = await sha256(utf8Bytes(`unic/relay-node-secret/v1\0${secret}`));
    return crypto.subtle.importKey("raw", new Uint8Array(material), "AES-GCM", false, ["encrypt", "decrypt"]);
  }

  getNode(): OfficialRelayNode | null {
    return this.node;
  }

  getAdmissionState() {
    return { node: this.node, awaitingFirstState: this.awaitingFirstState };
  }

  async register(requested: NodeRegistration & { node_credential: string }): Promise<boolean> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const credential = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encryptionContext(requested) },
      await this.credentialKey(),
      new Uint8Array(utf8Bytes(requested.node_credential))
    );
    return this.ctx.blockConcurrencyWhile(async () => {
      const previous = await this.ctx.storage.get<StoredNode>(REGISTRATION_KEY);
      if (previous && (previous.node_id !== requested.node_id || previous.origin !== requested.origin ||
          previous.cloud_url !== requested.cloud_url)) return false;
      const { node_id, origin, cloud_url } = requested;
      const state = {
        enabled: previous?.enabled ?? false, draining: previous?.draining ?? false, revision: previous?.revision ?? 0,
      };
      await this.ctx.storage.put<StoredNode>(REGISTRATION_KEY, { node_id, origin, cloud_url, credential, iv, ...state });
      this.node = { ...requested, ...state };
      return true;
    });
  }

  async updateState(id: string, enabled: boolean, draining: boolean, revision: number): Promise<boolean> {
    return this.ctx.blockConcurrencyWhile(async () => {
      if (!this.node || this.node.node_id !== id) return false;
      const stored = await this.ctx.storage.get<StoredNode>(REGISTRATION_KEY);
      if (!stored) return false;
      if (revision < stored.revision) return true;
      if (revision === stored.revision) return enabled === stored.enabled && draining === stored.draining;
      await this.ctx.storage.put(REGISTRATION_KEY, { ...stored, enabled, draining, revision });
      this.awaitingFirstState = false;
      this.node = { ...this.node, enabled, draining, revision };
      return true;
    });
  }
}

export function getNodeRegistry(env: Env) {
  const service = env.NODE_REGISTRATION_DO;
  return service.get(service.idFromName("official-node"));
}

export async function handleNodeRegistration(request: Request, env: Env, update: boolean): Promise<Response> {
  const replyError = (status: number, error: string) => Response.json({ error }, { status });
  const expected = env.RELAY_MANAGEMENT_KEY?.trim();
  if (!expected || expected.length < 32) return replyError(404, "not_found");
  if (request.method !== "POST") return replyError(405, "method_not_allowed");
  const authorization = request.headers.get("Authorization") ?? "";
  if (!authorization.startsWith("Bearer ") || !await verifyAccessKey(authorization.slice(7), expected)) {
    return replyError(401, "unauthorized");
  }

  if (Number(request.headers.get("Content-Length")) > MAX_MANAGEMENT_BODY) {
    return replyError(413, "invalid_request");
  }
  let body: Record<string, unknown>;
  try {
    let received = 0;
    const raw = await new Response(request.body?.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        received += chunk.byteLength;
        if (received > MAX_MANAGEMENT_BODY) controller.error(new Error("management_body_too_large"));
        else controller.enqueue(chunk);
      },
    }))).text();
    body = JSON.parse(raw) as typeof body;
  } catch {
    return replyError(400, "invalid_request");
  }
  if (!body || typeof body.node_id !== "string" || !/^[a-z0-9][a-z0-9_-]{2,63}$/.test(body.node_id)) {
    return replyError(400, "invalid_request");
  }

  const registry = getNodeRegistry(env);
  if (update) {
    if (typeof body.enabled !== "boolean" || typeof body.draining !== "boolean" ||
        typeof body.revision !== "number" || !Number.isSafeInteger(body.revision) || body.revision < 1) {
      return replyError(400, "invalid_request");
    }
    if (!await registry.updateState(body.node_id, body.enabled, body.draining, body.revision)) {
      return replyError(409, "registration_conflict");
    }
    clearCloudVerifyCache();
    return Response.json({ updated: true });
  }

  const origin = httpsOrigin(body.origin);
  const cloudUrl = httpsOrigin(body.cloud_url);
  if (!origin || !cloudUrl || origin !== httpsOrigin(env.RELAY_ORIGIN ?? new URL(request.url).origin) ||
      typeof body.node_credential !== "string" || !/^[A-Za-z0-9_-]{32,256}$/.test(body.node_credential)) {
    return replyError(400, "invalid_request");
  }
  if (!await registry.register({
    node_id: body.node_id, origin, cloud_url: cloudUrl, node_credential: body.node_credential,
  })) {
    return replyError(409, "registration_conflict");
  }
  clearCloudVerifyCache();
  return Response.json({ registered: true });
}
