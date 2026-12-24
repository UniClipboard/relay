#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise both Worker profiles and deliver real Prometheus alerts to a private local receiver."""

from contextlib import ExitStack
from datetime import datetime, timezone
import argparse
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode, urlparse

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "deploy/monitoring"
FIXTURE = ROOT / "deploy/cloudflare/fixture/server.mjs"
LOCAL = "127.0.0.1"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def require(ok, stage):
    if not ok:
        raise RuntimeError(stage)


def wait_for(ready, stage, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := ready():
            return result
        time.sleep(2 if seconds > 100 else 0.2)
    raise RuntimeError("Timed out waiting for " + stage)


def port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def launch(stack, *args):
    proc = subprocess.Popen(args, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    stack.callback(stop, proc)
    return proc


def get(port, path):
    conn = http.client.HTTPConnection(LOCAL, port, timeout=2)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        if response.status == 200:
            return response.read()
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


class Fixture:
    def __init__(self, scratch, stack, name):
        self.name = name
        self.directory = scratch / name
        self.binary = scratch / "probe"
        self.port = port()
        self.stack = stack
        self.directory.mkdir()
        proc = launch(stack, "node", FIXTURE, self.directory, *(["--cn"] if name == "cn" else []))
        ready = self.directory / "ready.json"
        wait_for(lambda: ready.exists() or proc.poll() is not None, name + " fixture", 15)
        require(ready.exists(), "Fixture startup failed. Install the locked Worker dependencies.")
        self.cfg = json.loads(ready.read_text())
        key = self.control("/reset", {"quota_bytes": 64 << 20})["access_key"]
        (self.directory / "key").write_text(key)

    def control(self, path, body=None):
        conn = http.client.HTTPConnection("fixture", timeout=10)
        conn.sock = socket.socket(socket.AF_UNIX)
        conn.sock.settimeout(10)
        conn.sock.connect(self.cfg["control_socket"])
        try:
            conn.request("GET" if path == "/state" else "POST", path, json.dumps(body) if body else None)
            response = conn.getresponse()
            require(response.status == 200, "Fixture control failed")
            return json.loads(response.read())
        finally:
            conn.close()

    def health(self):
        # Preserve the public Host and SNI without looking up a public address.
        ctx = ssl.create_default_context(cafile=self.cfg["ca_file"])
        host = urlparse(self.cfg["relay_origin"]).hostname
        address, number = self.cfg["tls_address"].split(":")
        require(address == LOCAL, "Non-local fixture")
        conn = http.client.HTTPConnection(host, timeout=3)
        conn.sock = ctx.wrap_socket(socket.create_connection((LOCAL, int(number)), 3), server_hostname=host)
        try:
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            require(resp.status == 200 and self.name in json.loads(resp.read())["storage_profiles"], "Bad health")
            return resp.status
        finally:
            conn.close()

    def start(self):
        self.probe = launch(self.stack, self.binary, self.directory, self.name, str(self.port))

    def clean_state(self, seconds=20):
        # Stopping the scheduler can leave a scrape finishing its bounded cleanup.
        def settled():
            state = self.control("/state")
            if state["objects"]["total"] == 0 and state["held_bytes"] == 0:
                return state

        return wait_for(settled, self.name + " storage and quota cleanup", seconds)

    def run(self, fault="none"):
        self.control("/fault/" + fault)
        matrix = fault == "none"
        trial = subprocess.run([self.binary, self.directory, self.name, "matrix" if matrix else "once"],
                               stdout=subprocess.PIPE, timeout=100)
        checks = json.loads(trial.stdout)["checks"]
        failures = [c for c in checks if not c["ok"]]
        if matrix:
            require(trial.returncode == 0 and not failures, "Matrix failure: " + str(failures))
            for flow, count, size in [("inline", 0, 128), ("png_small", 1, 16 << 10), ("png_large", 1, 1 << 20),
                                      ("file_small", 1, 32 << 10), ("file_large", 5, 5 << 20)]:
                stages = [c["stage"] for c in checks if c["flow"] == flow]
                for stage in ["put", "commit", "get", "snapshot_cleanup"]:
                    require(stages.count(stage) == count, flow + " " + stage)
                for stage in ["receive", "integrity", "ack", "cleanup"]:
                    require(stages.count(stage) == 1, flow + " " + stage)
                actual = next(c["bytes"] for c in checks if c["flow"] == flow and c["stage"] == "integrity")
                require(size <= actual <= size + (2048 if flow.startswith("png") else 0), flow + " payload size")
        else:
            require(trial.returncode == 1 and len(failures) == 1, "Unexpected fault result")
            failed = failures[0]
            require(failed["flow"] == "object", "Wrong failing flow")
            if fault == "corrupt":
                require(failed["stage"] == "integrity", "Corruption accepted")
            else:
                require(failed["stage"] == "commit" and failed["status"] == 502 and failed["storage_error"],
                        "Commit failure was hidden")
                require(any(c["stage"] == "unpublished" and c["ok"] for c in checks),
                        "Failed commit exposed a download")
            require(not any(c["stage"] == "ack" and c["flow"] == "object" for c in checks), "ACK after failure")
        state = self.control("/state")
        require(state["objects"]["total"] == 0 and state["held_bytes"] == 0, "Leaked fixture storage or quota")
        if matrix:
            require(state["requests"] == {"client_put": 8, "client_get": 16, "backend_head": 8,
                                          "backend_copy": 8, "backend_put": 0, "backend_delete": 16},
                    "Unexpected storage requests: " + str(state["requests"]))
        return {"checks": checks, "objects": state["objects"], "held_bytes": state["held_bytes"],
                **({"requests": state["requests"]} if matrix else {})}


def receiver(stack, evidence, secret):
    class Sink(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            require(self.headers.get("Authorization") == "Bearer " + secret, "Unauthenticated notice")
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            require(payload["receiver"] == "relay-on-call", "Unexpected receiver")
            require(urlparse(payload["externalURL"]).hostname == "localhost", "Alertmanager leaked its address")
            group = payload["groupLabels"]
            require(set(group) == {"node", "flow", "stage", "severity"}, "Unexpected grouping")
            for alert in payload["alerts"]:
                labels = alert["labels"]
                require(all(labels[k] == v for k, v in group.items()), "Mixed notification group")
                require(urlparse(alert["generatorURL"]).hostname == "localhost", "Prometheus leaked its address")
                require(set(labels) <= {"node", "alertname", "stage", "flow", "job", "instance", "severity"},
                        "Unexpected alert label")
                require(labels.get("instance", labels["node"]) == labels["node"], "Address in alert")
                evidence.append({"at": now(), "name": labels["alertname"], "status": alert["status"],
                                 "severity": labels["severity"],
                                 "node": labels["node"], "flow": labels["flow"], "stage": labels["stage"]})
            self.send_response(200)
            self.end_headers()

    httpd = http.server.HTTPServer((LOCAL, 0), Sink)
    stack.callback(httpd.server_close)
    stack.callback(httpd.shutdown)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd.server_port


def monitor(scratch, stack, fixtures, notices, full):
    bearer = secrets.token_hex(32)
    sink = receiver(stack, notices, bearer)
    prom, manager = port(), port()
    (scratch / "oncall-url").write_text(f"http://{LOCAL}:{sink}/relay")
    (scratch / "oncall-bearer").write_text(bearer)
    # Only replace local endpoints and (in fast mode) intervals.
    def config(name, edits):
        text = (CONFIG / name).read_text()
        for old, new in edits:
            require(old in text, "Config changed: " + name)
            text = text.replace(old, new, 1) if old == ":9467" else text.replace(old, new)
        (scratch / name).write_text(text)
        return scratch / name

    config("relay.rules.yml", [] if full else [("11m", "17s"), ("30m", "48s"), ("6m", "10s"), ("8m", "20s")])
    probe_config = config("prometheus.yml", [
        (":9093", f":{manager}"), (":9467", f":{fixtures['cn'].port}"), (":9467", f":{fixtures['global'].port}"),
    ] + ([] if full else [("30s", "1s"), ("5m", "8s"), ("90s", "7s")]))
    manager_config = config("alertmanager.yml", [("/etc/relay-monitor/", str(scratch) + "/")] +
                            ([] if full else [("30s", "1s"), ("2m", "2s")]))
    launch(stack, "alertmanager", f"--config.file={manager_config}", f"--storage.path={scratch}/alerts",
           f"--web.listen-address={LOCAL}:{manager}", f"--web.external-url=http://localhost:{manager}",
           "--cluster.listen-address=", "--data.retention=120h")
    wait_for(lambda: get(manager, "/-/ready"), "Alertmanager", 12)
    scheduler = launch(stack, "prometheus", f"--config.file={probe_config}", f"--storage.tsdb.path={scratch}/metrics",
                       f"--web.listen-address={LOCAL}:{prom}", f"--web.external-url=http://localhost:{prom}")
    wait_for(lambda: get(prom, "/-/ready"), "Prometheus", 15)

    def query(expr):
        data = get(prom, "/api/v1/query?" + urlencode({"query": expr}))
        if not data:
            return []
        return [float(item["value"][1]) for item in json.loads(data)["data"]["result"]]

    wait_for(lambda: query('sum(relay_probe_completed)') == [2] and query('min(relay_probe_success)') == [1],
             "both healthy probes", 420 if full else 25)
    return scheduler, query


def exercise(scratch, stack, fixtures, result, full):
    cn = fixtures["cn"]
    notices = result["notices"] = []
    actions = result["actions"] = []
    for fixture in fixtures.values():
        fixture.start()
    scheduler, query = monitor(scratch, stack, fixtures, notices, full)
    require(not notices, "Alert during startup")

    def change(action):
        actions.append({"at": now(), "action": action, "health": cn.health()})
        print(now(), action, file=sys.stderr, flush=True)
        if action == "stop":
            stop(cn.probe)
        elif action == "restart":
            cn.start()
        else:
            cn.control("/fault/" + action)

    def alarm(rule, status, stage="commit", since=None):
        after = since or actions[-1]["at"]
        wait_for(lambda: any(n["name"] == rule and n["node"] == "cn" and n["status"] == status
                             and n["stage"] == stage and n["at"] > after for n in notices),
                 rule + " " + status, 2100 if full else 75)
        print(now(), rule, status, file=sys.stderr, flush=True)
        require(cn.health() == 200, "Relay process stopped")
        require(query('min(relay_probe_success{node="global"})') == [1], "Global control affected")

    change("embedded")
    alarm("RelayProbeFailed", "firing")
    alarm("RelayProbeErrorRatio", "firing")
    require(query('min(relay_probe_success{node="cn",flow="inline"})') == [1], "Inline control affected")
    for name in ("http_502", "storage_error"):
        ratio = query('relay_probe:' + name + '_ratio{node="cn",stage="commit"}')
        require(ratio and ratio[0] >= 0.2, "Missing failure ratio")
        result[name + "_ratio"] = ratio[0]
    # Keep a stable incident across more than two group intervals to catch duplicate notifications.
    before = len(notices)
    time.sleep(245 if full else 5)
    require(len(notices) == before, "Duplicate notice during a stable incident")
    change("none")
    alarm("RelayProbeFailed", "resolved")
    # Exercise warning delivery while the earlier page is still in its rolling window.
    restored = actions[-1]["at"]
    change("slow")
    alarm("RelayProbeSlow", "firing")
    change("none")
    alarm("RelayProbeSlow", "resolved")
    alarm("RelayProbeErrorRatio", "resolved", since=restored)
    change("stop")
    alarm("RelayProbeMissing", "firing", "heartbeat")
    require(query('up{node="cn"}') == [0], "Heartbeat fired while the probe was running")
    change("restart")
    alarm("RelayProbeMissing", "resolved", "heartbeat")
    require(all(n["node"] == "cn" for n in notices), "Unexpected alert on the control node")
    require(sum(n["name"] == "RelayProbeMissing" and n["status"] == "firing" for n in notices) == 1,
            "Duplicate heartbeat notice")
    require(query('min(relay_probe_success)') == [1], "Incomplete recovery")
    stop(scheduler)
    for name, fixture in fixtures.items():
        state = fixture.clean_state()
        result["nodes"][name]["final_objects"] = state["objects"]
        result["nodes"][name]["final_held_bytes"] = state["held_bytes"]


def run():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--production-timing", action="store_true", help="keep all production time intervals on loopback")
    full = parser.parse_args().production_timing
    result = {"started_at": now(), "environment": "isolated", "production_timing": full, "nodes": {}}
    with tempfile.TemporaryDirectory(prefix="relay-monitor-", dir="/tmp") as name, ExitStack() as stack:
        scratch = Path(name)
        subprocess.run(["go", "build", "-o", scratch / "probe", "./e2e/relay-monitor"], cwd=ROOT, check=True)
        fixtures = {n: Fixture(scratch, stack, n) for n in ("cn", "global")}
        for n, fixture in fixtures.items():
            result["nodes"][n] = {"bundle_sha256": fixture.cfg["worker_bundle_sha256"], "matrix": fixture.run()}
        faults = ("head", "no-size", "no-etag", "copy", "embedded", "truncated", "oversized", "corrupt")
        result["faults"] = {fault: fixtures["cn"].run(fault) for fault in faults}
        fixtures["cn"].control("/fault/none")
        result["config_sha256"] = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in CONFIG.glob("*.yml")}
        exercise(scratch, stack, fixtures, result, full)
    result["completed_at"] = now()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    run()
