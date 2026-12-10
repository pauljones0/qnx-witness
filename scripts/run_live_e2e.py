#!/usr/bin/python3
"""Build, execute, and package the complete live QNX Witness evidence matrix."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from qnx_witness.approval import ApprovalStore  # noqa: E402
from qnx_witness.bundle import (create_manifest, load_json, replay_bundle,  # noqa: E402
                                sha256_file, verify_bundle, write_json)
from qnx_witness.mcp_server import TOOLS  # noqa: E402
from qnx_witness.spec import canonical_hash  # noqa: E402

RUNS = ["rawrecv1", "rawrecv2", "rawrecv3", "rawrecv4", "rawrecv5", "stall1",
        "resmgr1", "resmgr2", "resmgr3", "resmgr_stall1", "crash1", "safe1"]
ROBOT = "workloads/robot-safe-stop/workload.witness.json"
VAULT = "workloads/vault-resmgr/workload.witness.json"
SENSOR = "examples/sensor_echo/workload.witness.json"


class McpClient:
    def __init__(self, scratch: Path, ports: dict[str, int]):
        env = os.environ.copy()
        env.pop("LD_LIBRARY_PATH", None)
        env.update({
            "PYTHONPATH": str(REPO), "WIT_RUN": str(scratch / "run"),
            "WIT_BUILD": str(scratch / "build"), "WIT_SSH_KEY": str(scratch / "ssh" / "id_ed25519"),
            "WIT_IMAGE": str(scratch / "image" / "qnx-witness" / "output"),
            "WIT_SSH_PORT": str(ports["ssh"]), "WIT_QCONN_PORT": str(ports["qconn"]),
            "WIT_PDEBUG_PORT": str(ports["pdebug"]), "WIT_FAST_TRACE": "1",
            "WIT_SECPOL": "no", "QNX_ROOT": os.environ.get("QNX_ROOT", str(Path.home() / "qnx800")),
        })
        self.proc = subprocess.Popen(["/usr/bin/python3", "-m", "qnx_witness.mcp_server"],
                                     cwd=REPO, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=None, text=True, bufsize=1)
        self.next_id = 1
        self.calls = []
        self.successful_calls = []
        self.refused_calls = []

    def send(self, message: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message, ensure_ascii=True) + "\n")
        self.proc.stdin.flush()

    def call(self, method: str, params: dict | None = None, *, expect_error: bool = False) -> dict:
        request_id = self.next_id
        self.next_id += 1
        request = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            request["params"] = params
        self.send(request)
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP server closed during {method}")
        response = json.loads(line)
        if response.get("id") != request_id:
            raise RuntimeError("JSON-RPC response ID mismatch")
        if expect_error:
            if response.get("error", {}).get("code") != -32602:
                raise RuntimeError(f"protected action was not refused with -32602: {response}")
            return response
        if "error" in response:
            raise RuntimeError(f"{method}: {response['error']['message']}")
        return response["result"]

    def tool(self, name: str, arguments: dict | None = None, *, expect_error: bool = False):
        result = self.call("tools/call", {"name": name, "arguments": arguments or {}},
                           expect_error=expect_error)
        self.calls.append(name)
        if expect_error:
            self.refused_calls.append(name)
            return result
        self.successful_calls.append(name)
        return result["structuredContent"]

    def close(self) -> None:
        if self.proc.poll() is None:
            self.call("shutdown")
            self.send({"jsonrpc": "2.0", "method": "exit"})
            assert self.proc.stdin is not None
            self.proc.stdin.close()
            self.proc.wait(timeout=60)
        if self.proc.returncode != 0:
            raise RuntimeError(f"MCP server exit status {self.proc.returncode}")


def check_ports(ports: dict[str, int]) -> None:
    listeners = []
    for port in ports.values():
        sock = socket.socket()
        try:
            sock.bind(("127.0.0.1", port))
            listeners.append(sock)
        except OSError as exc:
            for open_sock in listeners:
                open_sock.close()
            sock.close()
            raise RuntimeError(f"assigned port {port} is unavailable") from exc
        sock.close()


def run_command(arguments: list[str], *, cwd: Path = REPO) -> subprocess.CompletedProcess:
    return subprocess.run(arguments, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=900, shell=False)


def approve(scratch: Path, plan: dict, scopes: list[str]) -> str:
    spec_path = scratch / "specs" / f"{plan['run']}.json"
    spec_path.parent.mkdir(exist_ok=True)
    write_json(spec_path, plan["experiment_spec"])
    command = [str(REPO / "bin" / "qnx-witness"), "approve", "--spec", str(spec_path),
               "--spec-hash", plan["spec_hash"], "--out", str(scratch / "run" / "approval.json"),
               "--ttl", "1800"]
    for scope in scopes:
        command += ["--scope", scope]
    result = run_command(command)
    if result.returncode != 0:
        raise RuntimeError("approval CLI failed")
    return json.loads(result.stdout)["approval_token"]


def mutation(manifest: str, run: str, plan: dict, token: str, sandbox: str | None = None) -> dict:
    value = {"manifest": manifest, "run": run, "spec": plan["experiment_spec"],
             "spec_hash": plan["spec_hash"], "approval_token": token}
    if sandbox is not None:
        value["sandbox"] = sandbox
    return value


def sanitize_file(path: Path, scratch: Path) -> None:
    if path.suffix not in (".txt", ".json", ".jsonl", ".log", ".svg"):
        return
    text = path.read_text(encoding="utf-8", errors="strict")
    scratch_marker = "&lt;scratch&gt;" if path.suffix == ".svg" else "<scratch>"
    repository_marker = "&lt;repository&gt;" if path.suffix == ".svg" else "<repository>"
    text = text.replace(str(scratch), scratch_marker).replace(str(REPO), repository_marker)
    path.write_text(text, encoding="utf-8")


def package_evidence(scratch: Path, destination: Path, client: McpClient,
                     plans: dict, summary: dict) -> None:
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    (destination / "logs").mkdir()
    run = scratch / "run"
    root_patterns = ("*.witness.json", "*.kev.gz", "*.gdb.log", "kev_scan_report.json",
                     "witness_diff.json", "demo_*.json", "witness_card*", "witness.pcapng",
                     "export_report.json", "crash1.core.gz")
    copied = set()
    for pattern in root_patterns:
        for source in run.glob(pattern):
            if source.is_file():
                shutil.copyfile(source, destination / source.name)
                copied.add(source.name)
    for source in (run / "logs").iterdir():
        if source.is_file() and source.suffix in (".txt", ".json", ".jsonl", ".log"):
            shutil.copyfile(source, destination / "logs" / source.name)
    console = run / "qemu_console_mcp.log"
    if console.exists():
        shutil.copyfile(console, destination / "logs" / "qemu_console_mcp.log")
    for name in ("build_dualarch.txt", "image_build.txt"):
        source = scratch / "logs" / name
        if source.exists():
            shutil.copyfile(source, destination / "logs" / name)
    public = ApprovalStore(scratch / "run" / "approval.json").public_receipt()
    write_json(destination / "logs" / "approval_receipt.json", public)
    write_json(destination / "logs" / "mcp_client_summary.json", summary)
    write_json(destination / "experiment_specs.json", {name: {
        "spec_hash": plan["spec_hash"], "spec": plan["experiment_spec"]}
        for name, plan in plans.items() if name != "structural1"})
    verify = verify_bundle(destination) if (destination / "SHA256SUMS").exists() else None
    report = load_json(destination / "kev_scan_report.json")
    timing = load_json(destination / "demo_timing.json")
    live_summary = {
        "schema": "qnx-witness-live-e2e-v1", "verdict": "PASS",
        "target": "QNX 8.0.0 x86_64", "qemu": {"accel": "tcg,thread=single", "cpu": "max", "smp": 1, "ram_mb": 512},
        "captures": len(report["files"]), "witness_records": len(report["finds"]),
        "trace_dropped": report["total_control_dropped"], "mcp_tools": sorted(TOOLS),
        "mcp_tool_calls": len(client.calls), "mcp_successful_tool_calls": len(client.successful_calls),
        "mcp_intentional_refusals": len(client.refused_calls),
        "crash_exit": 139, "safe_exit": 0, "safe_marker": "ACTUATOR_SAFE torque=0.0",
        "bundle_seconds": timing["end_to_end_seconds"], "offline_qemu_required": False,
    }
    write_json(destination / "live_summary.json", live_summary)
    replay = replay_bundle_without_manifest(destination)
    write_json(destination / "logs" / "offline_replay.json", replay)
    final_files = ["safe1.kev.gz", "safe1.witness.json", "safe1.gdb.log", "witness_diff.json",
                   "witness_card.svg", "witness_card.png", "demo_timing.json", "witness.pcapng"]
    write_json(destination / "demo_bundle.json", {"schema": "qnx-witness-final-files-v1",
               "files": {name: sha256_file(destination / name) for name in final_files}})
    for path in destination.rglob("*"):
        if path.is_file():
            sanitize_file(path, scratch)
    manifest = create_manifest(destination)
    verified = verify_bundle(destination)
    replayed = replay_bundle(destination)
    print(json.dumps({"package": str(destination), "manifest": manifest,
                      "verify": verified, "replay_events": len(replayed["events"])}, indent=2))


def replay_bundle_without_manifest(root: Path) -> dict:
    from qnx_witness.oracle import evaluate_oracle
    report = load_json(root / "kev_scan_report.json")
    events = []
    for run_name in RUNS:
        record = load_json(root / f"{run_name}.witness.json")
        oracle = evaluate_oracle(record, record.get("expectation", "transport"))
        if oracle["verdict"] != record["verdict"]:
            raise ValueError(f"replay oracle mismatch for {run_name}")
        witness = next(item for item in report["finds"] if item["run"] == run_name)
        events.append({"run": run_name, "verdict": record["verdict"],
                       "client_verdict": record["client_verdict"], "witness_offset": witness["offset"],
                       "witness_sha256": witness["record_sha256"]})
    return {"schema": "qnx-witness-replay-v1", "verdict": "PASS", "events": events,
            "qemu_required": False}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scratch", required=True)
    parser.add_argument("--artifacts", default=str(REPO / "artifacts" / "live-e2e"))
    parser.add_argument("--ssh-port", type=int, default=2231)
    parser.add_argument("--qconn-port", type=int, default=8031)
    parser.add_argument("--pdebug-port", type=int, default=48031)
    args = parser.parse_args()
    scratch = Path(args.scratch).resolve()
    destination = Path(args.artifacts).resolve()
    ports = {"ssh": args.ssh_port, "qconn": args.qconn_port, "pdebug": args.pdebug_port}
    check_ports(ports)
    (scratch / "logs").mkdir(parents=True, exist_ok=True)
    (scratch / "ssh").mkdir(exist_ok=True)
    build = run_command([str(REPO / "scripts" / "build_targets.sh"), str(scratch)])
    (scratch / "logs" / "build_dualarch.txt").write_text(build.stdout, encoding="utf-8")
    if build.returncode != 0:
        raise RuntimeError("dual-architecture build failed")
    key = scratch / "ssh" / "id_ed25519"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True, shell=False)
    image = run_command([str(REPO / "scripts" / "build_qemu_image.sh"), str(scratch), str(key) + ".pub"])
    (scratch / "logs" / "image_build.txt").write_text(image.stdout, encoding="utf-8")
    if image.returncode != 0:
        raise RuntimeError("QEMU image build failed")
    if (scratch / "run").exists():
        shutil.rmtree(scratch / "run")
    if (scratch / "specs").exists():
        shutil.rmtree(scratch / "specs")

    client = McpClient(scratch, ports)
    plans = {}
    summary = {"schema": "qnx-witness-mcp-client-v1"}
    try:
        summary["initialize"] = client.call("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "qnx-witness-e2e", "version": "1.0.0"}})
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = client.call("tools/list")["tools"]
        if {tool["name"] for tool in tools} != set(TOOLS):
            raise RuntimeError("tools/list does not expose exactly nine required tools")
        summary["tools"] = [tool["name"] for tool in tools]
        summary["resources"] = client.call("resources/list")
        client.call("resources/read", {"uri": "witness://experiments/current"})
        summary["probe"] = client.tool("witness_probe")
        summary["sensor_structural"] = client.tool("witness_index", {
            "workspace": "examples/sensor_echo", "secpol": "secure"})
        if summary["sensor_structural"]["mode"] != "STRUCTURAL":
            raise RuntimeError("sensor secure-policy gate did not fail closed")
        for workspace in ("workloads/robot-safe-stop", "workloads/vault-resmgr"):
            if client.tool("witness_index", {"workspace": workspace, "secpol": "no"})["mode"] != "SUPPORTED":
                raise RuntimeError(f"workspace is not indexable: {workspace}")
        for run_name in RUNS + ["structural1"]:
            manifest = ROBOT if run_name in RUNS[:6] + ["crash1", "safe1"] else (VAULT if run_name != "structural1" else SENSOR)
            plan = client.tool("witness_plan", {"manifest": manifest, "run": run_name})
            plans[run_name] = plan
        if run_name == "structural1" and (plan["execution_permitted"] or not plan["fail_closed"]):
            raise RuntimeError("structural plan incorrectly permits execution")
        missing = run_command([str(REPO / "bin" / "qnx-witness"), "approve",
                               "--spec", str(scratch / "specs" / "crash1.json"),
                               "--out", str(scratch / "unused-approval.json"), "--scope", "run:crash1"])
        if missing.returncode == 0:
            raise RuntimeError("approval CLI accepted a missing spec hash")
        (scratch / "run" / "logs" / "approval_refusal.txt").write_text(
            f"missing --spec-hash exit={missing.returncode}\n{missing.stdout}", encoding="utf-8")
        invalid_token = "A" * 43
        refusal = client.tool("witness_run", mutation(ROBOT, "crash1", plans["crash1"], invalid_token),
                              expect_error=True)
        with (scratch / "run" / "logs" / "approval_refusal.txt").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(refusal, sort_keys=True) + "\n")

        results = {}
        for run_name in RUNS[:10]:
            manifest = ROBOT if run_name in RUNS[:6] else VAULT
            token = approve(scratch, plans[run_name], [f"run:{run_name}"])
            results[run_name] = client.tool("witness_run", mutation(manifest, run_name, plans[run_name], token))
            if results[run_name]["verdict"] != "PASS":
                raise RuntimeError(f"boundary experiment failed: {run_name}")
            print(f"LIVE {run_name} PASS", flush=True)
        repair_token = approve(scratch, plans["crash1"],
                               ["run:crash1", "apply_patch", "rebuild_upload", "run:safe1"])
        results["crash1"] = client.tool("witness_run", mutation(ROBOT, "crash1", plans["crash1"], repair_token))
        if results["crash1"]["verdict"] != "FAIL" or results["crash1"]["client_verdict"]["exit"] != 139:
            raise RuntimeError("organic crash oracle did not return FAIL/139")
        summary["observation"] = client.tool("witness_observe", {"run": "crash1", "limit": 1})
        summary["patch"] = client.tool("witness_apply_patch", mutation(
            ROBOT, "crash1", plans["crash1"], repair_token, "work/repair"))
        summary["rebuild"] = client.tool("witness_rebuild_upload", mutation(
            ROBOT, "crash1", plans["crash1"], repair_token, "work/repair"))
        results["safe1"] = client.tool("witness_run", mutation(ROBOT, "safe1", plans["safe1"], repair_token))
        if (results["safe1"]["verdict"] != "PASS" or results["safe1"]["client_verdict"]["exit"] != 0
                or results["safe1"]["bundle_timing"]["end_to_end_seconds"] >= 15.0):
            raise RuntimeError("repaired run or timing gate failed")
        summary["diff"] = client.tool("witness_diff", {"baseline": "crash1", "repaired": "safe1"})
        summary["export"] = client.tool("witness_export")
        summary["runs"] = results
        client.call("resources/read", {"uri": "witness://evidence/index"})
        summary["verdict"] = "PASS"
    finally:
        client.close()
    package_evidence(scratch, destination, client, plans, summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
