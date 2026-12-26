// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from "node:fs";
import Ajv from "ajv/dist/2020.js";
import formats from "ajv-formats";
import { parse } from "yaml";

const root = new URL("../../../../", import.meta.url);
const read = path => readFileSync(new URL(path, root), "utf8");
export const spec = parse(read("api/relay/openapi.yaml"));
export const catalog = parse(read("api/relay/scenarios.yaml"));
export const vector = JSON.parse(read(spec["x-relay"].fixture)).transfer.envelope;
export const operations = new Map();
export class ContractError extends Error {}

export function requireThat(condition, message) {
  if (!condition) throw new ContractError(message);
}

for (const [path, item] of Object.entries(spec.paths)) {
  for (const [method, op] of Object.entries(item)) {
    if (method === "parameters") continue;
    const id = op.operationId;
    requireThat(id && !operations.has(id), "Missing or duplicate operationId");
    operations.set(id, { ...op, path, method: method.toUpperCase(), parameters: [...(item.parameters ?? []), ...(op.parameters ?? [])] });
  }
}

const ajv = new Ajv({ strictTypes: false, strictRequired: false, strictSchema: false });
formats(ajv);
ajv.addSchema({ components: spec.components }, "urn:relay:contract");
const validators = new Map();
function validate(schema, value, label) {
  const key = JSON.stringify(schema);
  if (!validators.has(key)) {
    const qualified = JSON.parse(key, (name, val) => name === "$ref" ? "urn:relay:contract" + val : val);
    validators.set(key, ajv.compile(qualified));
  }
  const check = validators.get(key);
  // No input values, raw paths, URLs or secret headers in failures.
  if (!check(value)) throw new ContractError(label + " violates " + check.errors[0].keyword);
}

const resolve = value => value.$ref ? value.$ref.slice(2).split("/").reduce((obj, name) => obj[name], spec) : value;
export function event(frame, replay = false) {
  validate({ $ref: operations.get("subscribe")["x-relay-event"] }, frame, "event");
  requireThat(!replay || (!("download_grant" in frame.data) && !("inline_chunk_b64" in frame.data)), "live data on replay");
}
export function envelope(value) {
  validate({ $ref: "#/components/schemas/Envelope" }, value, "envelope");
  requireThat(value.chunk_hashes.length === value.total_chunks && value.created_ms < value.expires_ms, "envelope invariants");
}

export function requestPath(op, params) {
  let path = op.path;
  for (const p of op.parameters.map(resolve)) {
    if (p.in !== "path") continue;
    validate(p.schema, params[p.name], op.operationId + " " + p.name);
    path = path.replace("{" + p.name + "}", params[p.name]);
  }
  return path;
}
export function requestBody(op, type, body) {
  const schema = op.requestBody?.content[type]?.schema;
  requireThat(schema, op.operationId + " unexpected request media type");
  if (schema.format !== "binary") validate(schema, body, op.operationId + " request");
}

export function response(id, status, headers, body, ttl) {
  const op = operations.get(id);
  const entry = op.responses[status] ?? op.responses[Math.floor(status / 100) + "XX"];
  requireThat(entry, id + " unexpected status " + status);
  const rule = resolve(entry);
  const allowed = new Set(Object.keys(rule.headers ?? {}).map(name => name.toLowerCase()));
  if (id === "getHealth" || id === "headHealth") allowed.add("x-unic-relay-shared-version");
  for (const name of headers.keys()) {
    if (name.startsWith("x-unic-") && status < 400) requireThat(allowed.has(name), id + " unknown protocol header");
  }
  for (const [name, ref] of Object.entries(rule.headers ?? {})) {
    const field = resolve(ref);
    const value = headers.get(name);
    if (field.required || value !== null) validate(field.schema, value, id + " " + name);
  }
  if (status < 400) {
    requireThat(headers.get("X-Unic-Relay-TTL") === String(ttl), id + " effective retention");
  }
  if (!rule.content) {
    requireThat(body === undefined, id + " unexpected body");
    return;
  }
  const type = headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  const schema = rule.content[type]?.schema;
  requireThat(schema, id + " unexpected response media type");
  if (schema.format === "binary") requireThat(Buffer.isBuffer(body), id + " binary body");
  else validate(schema, body, id + " response");
}

// Exercise the gate against mutations of real observations, including failures
// that otherwise look identical when both providers regress together.
export function mustReject(label, check) {
  try {
    check();
  } catch (err) {
    if (err instanceof ContractError) return;
    throw err;
  }
  throw new ContractError("Undetected mutation: " + label);
}
