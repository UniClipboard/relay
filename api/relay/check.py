# SPDX-License-Identifier: AGPL-3.0-only
# /// script
# requires-python = ">=3.11"
# dependencies = ["openapi-spec-validator==0.7.2", "PyYAML==6.0.2"]
# ///
"""Check OpenAPI, public dispatcher inventories, the compatibility floor and docs."""
import argparse
import re
import subprocess
from pathlib import Path

import yaml
from openapi_spec_validator import validate

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PREFIX = "/v1/relay/mailboxes/{mailbox_id}/"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def read(path):
    return (ROOT / path).read_text()


def inventory(worker):
    """Read the literal segment guards of the two hand-written dispatchers.

    A router refactor must update this extractor and still pass live coverage.
    Variable slots compare by position. Public names come from OpenAPI.
    """
    if worker:
        edge = read("deploy/cloudflare/src/index.ts")
        code = read("deploy/cloudflare/src/mailbox-do.ts")
        dispatch = code.split("private async routeRequest(", 1)[1].split("private async handlePutSender(", 1)[0]
        guard = r"(?m)^    if \(parts\.length === (\d+) && "
        method = r'request\.method [!=]== "([A-Z]+)"'
    else:
        edge = read("internal/hyper/server.go")
        dispatch = edge.split("mailboxID := parts[0]", 1)[1].split("func parseChunkIndex", 1)[0]
        guard = r"(?m)^\s*case len\(parts\) == (\d+) && "
        method = r"http\.Method(\w+)"
    top = set(re.findall(r'(?:URL\.Path|url\.pathname) ==+ "(/[^"]*)"', edge))
    require({p for p in top if not p.startswith("/_internal/")} == {"/healthz"}, "Review top-level Relay routes")
    health = edge.split('"/healthz"', 1)[1].split("method_not_allowed", 1)[0]
    routes = {m.upper() + " /healthz" for m in re.findall(method, health)}
    guards = list(re.finditer(guard, dispatch))
    for i, match in enumerate(guards):
        end = guards[i + 1].start() if i + 1 < len(guards) else len(dispatch)
        block = dispatch[match.end():end]
        parts = ["{}"] * int(match[1])
        for index, value in re.findall(r'parts\[(\d+)\] ==+ "([^"]+)"', block):
            parts[int(index)] = value
        path = "/v1/relay/mailboxes/" + "/".join(parts)
        methods = re.findall(method, block)
        require(methods, f"No methods detected for {path}")
        routes.update(m.upper() + " " + path for m in methods)
    if worker:
        shared = code.split("private async routeSharedRequest(", 1)[1].split("private async handleSharedCreate(", 1)[0]
        require(re.findall(method, shared) == ["POST"] and 'parts[1] === "shared-transfers"' in dispatch,
                "Review shared transfer methods")
        prefix = "POST /v1/relay/mailboxes/{}/shared-transfers"
        if "parts.length === 2" in shared:
            routes.add(prefix)
        for index, segment in re.findall(r'parts\[(\d+)\] === "([^"]+)"', shared):
            require(index in ("3", "5"), "Review shared transfer path")
            routes.add(prefix + ("/{}/" if index == "3" else "/{}/chunks/{}/") + segment)
    return routes


def canonical(route):
    return re.sub(r"\{\w+\}", "{}", route)


def compatibility(old, new, path):
    """Conservative additive policy. Incompatible shapes need a versioned API."""
    if isinstance(old, dict):
        require(isinstance(new, dict), f"Changed shape at {path}")
        for key, value in old.items():
            if key in ("description", "summary", "example", "examples"):
                continue
            require(key in new, f"Removed {path}/{key}")
            compatibility(value, new[key], f"{path}/{key}")
        for key in new.keys() - old.keys():
            if key in ("required", "enum", "const", "pattern", "minimum", "maximum",
                       "minLength", "maxLength", "minItems", "maxItems", "oneOf",
                       "allOf", "anyOf", "not", "security", "parameters", "requestBody"):
                raise SystemExit(f"Review new constraint {path}/{key}")
    else:
        require(old == new, f"Changed contract at {path}")


def compare_base(base, spec, catalog):
    if not base:
        return
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True)
    require(re.fullmatch("[0-9a-f]{40}", base), "Use a full base commit SHA")
    if not git("ls-tree", base, "--", "api/relay/openapi.yaml"):
        print("Initial contract adoption on this base")
        return
    old = yaml.safe_load(git("show", base + ":api/relay/openapi.yaml"))
    for name in ("paths", "components", "x-relay"):
        compatibility(old[name], spec[name], name)
    previous = yaml.safe_load(git("show", base + ":api/relay/scenarios.yaml"))
    for section in ("extensions", "common"):
        before = previous["common"]["cases"] if section == "common" else previous[section]
        after = catalog["common"]["cases"] if section == "common" else catalog[section]
        require({c["id"] for c in before} <= {c["id"] for c in after}, "Removed " + section)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    spec = yaml.safe_load((HERE / "openapi.yaml").read_text())
    catalog = yaml.safe_load((HERE / "scenarios.yaml").read_text())
    validate(spec)
    compare_base(args.base, spec, catalog)
    routes = set()
    ids = set()
    table = ["| Method & path | Operation | Authentication | Success |", "|---|---|---|---|"]
    for path, item in spec["paths"].items():
        for method, op in item.items():
            if method == "parameters":
                continue
            route = method.upper() + " " + path
            routes.add(canonical(route))
            ids.add(op["operationId"])
            auth = " or ".join("Bearer" if "Delivery" in a else "Owner" for a in op.get("security", []))
            success = ", ".join(c for c in op["responses"] if c[0] in "12")
            table.append(f'| `{route}` | `{op["operationId"]}` | {auth or "None"} | {success} |')
    cases = catalog["common"]["cases"]
    require(ids == {op for c in cases for op in c["operations"]}, "Scenario inventory differs from OpenAPI")
    for worker in (False, True):
        backend = "worker" if worker else "go"
        expected = routes.copy()
        for ext in catalog["extensions"]:
            require(ext["providers"] and ext["selector"] and ext["other"], "Incomplete extension")
            if any(p.startswith(backend + "-") for p in ext["providers"]):
                for entry in ext.get("routes", []):
                    method, suffix = entry.split()
                    expected.add(canonical(method + " " + PREFIX + suffix))
        actual = inventory(worker)
        require(actual == expected, f"{backend} routing mismatch: {sorted(actual ^ expected)}")
        print(f"{backend}: {len(routes)} common and {len(expected - routes)} extension routes")
    doc = ROOT / "docs/hyper-api-v2.md"
    start, end = "<!-- relay-api:start -->", "<!-- relay-api:end -->"
    prefix, rest = doc.read_text().split(start)
    _, suffix = rest.split(end)
    generated = prefix + start + "\n" + "\n".join(table) + "\n" + end + suffix
    if args.write:
        doc.write_text(generated)
    require(generated == doc.read_text(), "Refresh the endpoint table with check.py --write")


if __name__ == "__main__":
    main()
