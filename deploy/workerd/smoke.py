#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the standalone Compose stack with generated credentials and temporary SQLite."""

import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time


ORIGIN = "relay.unic.z2blog.com"
HEALTH = {
    "status": "ok",
    "service": "hyper-relay",
    "runtime": "cloudflare-workers",
    "storage": "s3-direct",
    "storage_profiles": ["cn"],
}


def docker(*args, env=None):
    return subprocess.check_output(["docker", *args], env=env, text=True).strip()


def request(port, path, key=None, payload=None):
    headers = {"Host": ORIGIN, "X-Forwarded-Proto": "https"}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        if payload is None:
            conn.request("GET", path, headers=headers)
        else:
            headers["Authorization"] = f"Bearer {key}"
            headers["Content-Type"] = "application/json"
            conn.request("POST", path, body=json.dumps(payload), headers=headers)
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def expect(actual, expected, label):
    if actual != expected:
        raise RuntimeError(f"{label}: expected HTTP {expected[0]} with the expected body, got HTTP {actual[0]}")


def await_health(port):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        try:
            expect(request(port, "/healthz"), (200, HEALTH), "China health")
            return
        except (OSError, http.client.HTTPException):
            time.sleep(0.25)
    raise RuntimeError("China health endpoint did not respond")


def run(image, previous_image):
    config = Path(__file__).with_name("compose.yaml")
    key = secrets.token_hex(32)
    project = f"relay-cn-smoke-{secrets.token_hex(6)}"
    with tempfile.TemporaryDirectory(prefix="relay-cn-smoke-") as scratch:
        root = Path(scratch)
        shutil.copyfile(config, root / "compose.yaml")
        (root / "state").mkdir()
        env_file = root / "relay.env"
        env_file.touch(mode=0o600)
        values = dict(line.split("=", 1) for line in config.with_name("relay.env.example").read_text().splitlines()
                      if line and not line.startswith("#"))
        values.update(RELAY_MANAGEMENT_KEY=key, S3_CN_BUCKET="fixture-1250000000",
                      S3_CN_ACCESS_KEY_ID=secrets.token_hex(16), S3_CN_SECRET_ACCESS_KEY=secrets.token_hex(32))
        env_file.write_text("".join(f"{name}={value}\n" for name, value in values.items()))
        # Exercise the private DNS startup guard without consulting the public resolver.
        override = root / "fixture.yaml"

        def set_address(address):
            override.write_text("services:\n  relay:\n    extra_hosts:\n"
                                f'      fixture-1250000000.cos.ap-shanghai.myqcloud.com: "{address}"\n')

        set_address("10.0.0.10")
        compose_args = ("compose", "--env-file", "/dev/null", "--project-name", project,
                        "-f", str(root / "compose.yaml"), "-f", str(override))
        env = dict(os.environ, RELAY_CN_ORIGIN=f"https://{ORIGIN}", RELAY_CN_PORT="0")

        def compose(ref, *args):
            return docker(*compose_args, *args, env=dict(env, RELAY_CN_IMAGE=ref))

        def state_directory(*args):
            docker("run", "--rm", "--pull=never", "--user", "0", "--network", "none",
                   "-v", f"{root / 'state'}:/state", "--entrypoint", args[0], image, *args[1:])

        def start(ref):
            if compose(ref, "config", "--services") != "relay":
                raise RuntimeError("Expected a single relay service")
            compose(ref, "up", "-d", "--no-build", "--pull", "never", "--force-recreate")
            container = compose(ref, "ps", "-q", "relay")
            image_id = docker("image", "inspect", "--format", "{{.Id}}", ref)
            if docker("inspect", "--format", "{{.Image}} {{.Config.User}}", container) != f"{image_id} 65532:65532":
                raise RuntimeError("Unexpected image or user in the running container")
            settings = json.loads(docker("inspect", "--format", "{{json .Config.Env}}", container))
            if not {"S3_CN_ENDPOINT=https://cos.ap-shanghai.myqcloud.com", "S3_CN_REGION=ap-shanghai",
                    "S3_CN_PUBLIC_ENDPOINT=https://cos.accelerate.myqcloud.com",
                    "S3_CN_FORCE_PATH_STYLE=false"}.issubset(settings):
                raise RuntimeError("Check the Shanghai backend and accelerated client grants")
            ports = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", container))
            bindings = ports.get("8080/tcp") or []
            if len(bindings) != 1 or bindings[0]["HostIp"] != "127.0.0.1":
                raise RuntimeError("Expected one loopback port for the running relay container")
            port = int(bindings[0]["HostPort"])
            await_health(port)
            return container, port, image_id

        try:
            state_directory("/usr/bin/install", "-d", "-m", "700", "-o", "65532", "-g", "65532", "/state/workerd")
            before, port, previous_id = start(previous_image)
            registration = {
                "node_id": "relay-cn-smoke",
                "origin": f"https://{ORIGIN}",
                "cloud_url": "https://cloud.example.invalid",
                "node_credential": secrets.token_urlsafe(32),
            }
            endpoint = "/_internal/registration"
            expect(request(port, endpoint, "invalid", registration), (401, {"error": "unauthorized"}), "management authorization")
            expect(request(port, endpoint, key, registration), (200, {"registered": True}), "register node")

            set_address("169.254.0.47")
            after, port, image_id = start(image)
            if before == after:
                raise RuntimeError("Expected container replacement")
            node = {"node_id": registration["node_id"], "enabled": False, "draining": False, "revision": 1}
            expect(request(port, endpoint + "/state", key, node), (200, {"updated": True}), "update persisted node")
            mailbox = "/v1/relay/mailboxes/" + "0" * 64 + "/transfers"
            expect(request(port, mailbox), (503, {"error": "relay_unavailable"}), "disabled node gate")
            platform = docker("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image)
            revision = docker("image", "inspect", "--format",
                              '{{index .Config.Labels "org.opencontainers.image.revision"}}', image)
            return {
                "health": HEALTH,
                "cos_backend": "ap-shanghai",
                "cos_client": "accelerate",
                "image_id": image_id,
                "image_platform": platform,
                "source_revision": revision,
                "previous_image_id": previous_id,
                "workerd": docker("run", "--rm", "--pull=never", "--entrypoint", "workerd", image, "--version"),
                "management_auth": "pass",
                "registration_after_replacement": "pass",
                "disabled_node_gate": "pass",
            }
        finally:
            try:
                compose(image, "down", "--timeout", "5")
            finally:
                state_directory("/bin/rm", "-rf", "/state/workerd")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--previous-image", help="Populate SQLite using a locally available predecessor image")
    args = parser.parse_args()
    print(json.dumps(run(args.image, args.previous_image or args.image), indent=2))
