#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the packaged China Worker against a private HTTPS bucket on an internal Docker network."""

from contextlib import ExitStack
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy/workerd"
NODE = "node:22.23.4-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d"
BUCKET = "fixture-chunks-1250000000"
REGIONAL = BUCKET + ".cos.ap-shanghai.myqcloud.com"
PUBLIC = BUCKET + ".cos.accelerate.myqcloud.com"
RELAY = "relay.unic.z2blog.com"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=120).strip()


def check_startup(image, env_file):
    failures = {}
    for case, override, addresses in [
        ("public_dns", None, ["192.0.2.1"]),
        ("mixed_dns", None, ["10.0.0.10", "192.0.2.1"]),
        ("other_link_local", None, ["169.254.0.48"]),
        ("mixed_metadata", None, ["169.254.0.47", "169.254.169.254"]),
        ("invalid_bucket", "S3_CN_BUCKET=fixture.invalid-1250000000", ["10.0.0.10"]),
        ("wrong_region", "S3_CN_REGION=ap-guangzhou", ["10.0.0.10"]),
        ("accelerated_backend", "S3_CN_ENDPOINT=https://cos.accelerate.myqcloud.com", ["10.0.0.10"]),
        ("regional_grants", "S3_CN_PUBLIC_ENDPOINT=https://cos.ap-shanghai.myqcloud.com", ["10.0.0.10"]),
        ("path_style", "S3_CN_FORCE_PATH_STYLE=true", ["10.0.0.10"]),
    ]:
        hosts = [f"--add-host={REGIONAL}:{addr}" for addr in addresses]
        name = "relay-guard-" + secrets.token_hex(6)
        try:
            result = subprocess.run(["docker", "run", "--network=none", "--read-only", "--pull=never",
                                     "--name", name, "--env-file", env_file, *hosts,
                                     *(["--env", override] if override else []), image], capture_output=True, timeout=10)
            expected = b"Check the Shanghai COS bucket" if override else b"Shanghai COS must resolve"
            if result.returncode != 1 or expected not in result.stderr:
                raise RuntimeError("Unexpected startup result for " + case)
            failures[case] = "rejected"
        finally:
            docker("rm", "--force", name)
    return failures


def run_case(root, image, network, mode):
    with ExitStack() as stack:
        def start(*args):
            cid = docker("run", "-d", "--network", network, "--pull=never", "--read-only", "--log-driver=none",
                         "--env-file", str(root / "relay.env"), *args)
            stack.callback(docker, "rm", "--force", cid)
            return cid

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, stderr=subprocess.DEVNULL, check=True)

        names = [RELAY, PUBLIC] + ([] if mode == "wrong-certificate" else [REGIONAL])
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Relay Local CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", "ca.key", "-out", "ca.pem")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Relay Fixture",
                "-keyout", "leaf.key", "-out", "leaf.csr")
        (root / "leaf.ext").write_text("subjectAltName=" + ",".join("DNS:" + n for n in names) + "\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-days", "1", "-sha256", "-extfile", "leaf.ext", "-out", "leaf.pem")
        (root / "ca.pem").chmod(0o644)
        sidecar = start("--network-alias", REGIONAL, "--tmpfs", "/tmp", "-v", f"{root}:/fixture:ro", "-w", "/fixture",
                        NODE, "node", "cos.mjs", "/fixture", "--cn")
        overrides = []
        if mode == "no-binding":
            overrides = ["-v", f"{root}/unbound.capnp:/app/relay.capnp:ro"]
        start("--network-alias", "relay", "--cap-drop=ALL", "--security-opt", "no-new-privileges:true",
              "--tmpfs", "/var/lib/unic-relay:mode=0700,uid=65532,gid=65532",
              "-v", f"{root}/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro", *overrides, image)
        for _ in range(30):
            ready = docker("exec", sidecar, "node", "-e",
                           'fetch("http://relay:8080/healthz").then(r=>console.log(r.status)).catch(()=>{})')
            if ready == "200":
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Isolated Workerd did not start")
        trial = subprocess.run(["docker", "exec", sidecar, "./probe", "/fixture", "cn",
                                "matrix" if mode == "bound" else "once"], capture_output=True, timeout=110)
        checks = json.loads(trial.stdout)["checks"]
        bad = [c for c in checks if not c["ok"]]
        state = json.loads(docker("exec", sidecar, "cat", "/tmp/state.json"))
        transport = state["transport"]
        if mode == "bound":
            expected = {"client_put": 8, "client_get": 16, "backend_head": 8, "backend_copy": 8,
                        "backend_put": 0, "backend_delete": 16}
            if (trial.returncode or bad or state["objects"]["total"] or state["requests"] != expected or
                    not (transport["connects"] == transport["tls_ok"] == transport["sni_ok"] > 0) or
                    transport["tls_error"] or transport["host_ok"] != 32):
                raise RuntimeError(f"Private COS transfer failed: {bad}, {state}")
            if not all(sum(c["stage"] == stage for c in checks) == count for stage, count in
                       [("commit", 8), ("integrity", 5), ("ack", 5), ("snapshot_cleanup", 8)]):
                raise RuntimeError("Incomplete private COS matrix")
        elif (trial.returncode != 1 or len(bad) != 1 or bad[0]["stage"] != "commit" or bad[0].get("status") != 502
              or not bad[0].get("storage_error") or not any(c["stage"] == "unpublished" for c in checks)
              or state["requests"]["backend_head"] != 0 or state["requests"]["client_put"] != 1
              or (mode == "no-binding" and transport["connects"] != 0)
              or (mode == "wrong-certificate" and (not transport["tls_error"] or transport["tls_ok"]))):
            raise RuntimeError(f"Unexpected negative control result: {mode}, {bad}, {state}")
        return {"checks": checks, **state}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--subnet", help="Unused private Docker subnet if the default address pool is full")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="relay-cos-", dir="/tmp") as tmp, ExitStack() as stack:
        root = Path(tmp)
        network = "relay-cos-" + secrets.token_hex(6)
        docker("network", "create", "--internal", *(["--subnet", args.subnet] if args.subnet else []), network)
        stack.callback(docker, "network", "rm", network)
        arch = docker("image", "inspect", "--format", "{{.Architecture}}", NODE)
        subprocess.run(["go", "build", "-o", root / "probe", "./e2e/relay-monitor"], cwd=ROOT,
                       env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=arch), check=True)
        shutil.copyfile(ROOT / "deploy/cloudflare/fixture/storage.mjs", root / "storage.mjs")
        shutil.copyfile(Path(__file__).with_name("cos.mjs"), root / "cos.mjs")
        config = (DEPLOY / "relay.capnp").read_text()
        (root / "unbound.capnp").write_text("".join(l for l in config.splitlines(True) if "S3_CN_SERVICE" not in l))
        (root / "unbound.capnp").chmod(0o644)
        settings = dict(line.split("=", 1) for line in (DEPLOY / "relay.env.example").read_text().splitlines()
                        if line.startswith("S3_CN_"))
        settings.update(RELAY_ORIGIN="https://" + RELAY, RELAY_ACCESS_KEY=secrets.token_hex(32), S3_CN_BUCKET=BUCKET,
                        S3_CN_ACCESS_KEY_ID=secrets.token_hex(16), S3_CN_SECRET_ACCESS_KEY=secrets.token_hex(32))
        (root / "key").write_text(settings["RELAY_ACCESS_KEY"])
        (root / "relay.env").write_text("".join(f"{k}={v}\n" for k, v in settings.items()))
        (root / "ready.json").write_text(json.dumps({"relay_origin": settings["RELAY_ORIGIN"],
                                                    "storage_origin": "https://" + PUBLIC, "tls_address": "127.0.0.1:443"}))
        image = docker("image", "inspect", "--format", "{{.Id}}", args.image)
        digests = docker("run", "--rm", "--network=none", "--pull=never", "--entrypoint", "sha256sum", image,
                         "/app/relay.capnp", "/app/start.sh", "/app/worker.mjs")
        hashes = {Path(path).name: digest for digest, path in (line.split() for line in digests.splitlines())}
        for name in ("relay.capnp", "start.sh"):
            if hashes[name] != hashlib.sha256((DEPLOY / name).read_bytes()).hexdigest():
                raise RuntimeError("Rebuild the image with the current " + name)
        result = {"image_id": image, "sha256": hashes, "startup": check_startup(image, root / "relay.env")}
        for mode in ("bound", "no-binding", "wrong-certificate"):
            result[mode] = run_case(root, image, network, mode)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
