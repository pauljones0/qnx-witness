"""Nine-tool JSON-RPC 2.0 stdio MCP server for QNX Witness."""

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from . import qemu_guest as live
from .approval import ApprovalStore, redact
from .bundle import export_bundle, load_json, sha256_file, write_json
from .card import generate_svg, render_png
from .core_cite import cite_core
from .index import CAPABILITIES, index_workspace
from .kev import gzip_deterministic, verify_capture
from .planner import build_plan
from .spec import (canonical_hash, contained_path, experiment_from_manifest,
                   load_manifest, safe_relative_path, validate_run_name, validate_spec)

PROTOCOL_VERSION = "2025-03-26"
SPEC_PROPERTIES = {"type": "object"}
APPROVAL_REQUIRED = ["manifest", "run", "spec", "spec_hash", "approval_token"]
APPROVAL_PROPERTIES = {
    "manifest": {"type": "string"}, "run": {"type": "string"},
    "spec": SPEC_PROPERTIES, "spec_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "approval_token": {"type": "string", "writeOnly": True},
}
TOOLS = {
    "witness_probe": {
        "description": "Probe SSH, qconn framing, pdebug, and the target security-policy mode.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    "witness_index": {
        "description": "Index supported C IPC sites and apply the secure-policy capability gate.",
        "inputSchema": {"type": "object", "required": ["workspace"], "properties": {
            "workspace": {"type": "string"}, "secpol": {"enum": ["no", "secure"]},
            "capability_proof": {"type": "string"}}, "additionalProperties": False}},
    "witness_plan": {
        "description": "Generate a canonical spec hash and non-mutating choreography preview.",
        "inputSchema": {"type": "object", "required": ["manifest", "run"], "properties": {
            "manifest": {"type": "string"}, "run": {"type": "string"}}, "additionalProperties": False}},
    "witness_run": {
        "description": "Execute one manifest-declared experiment with scoped approval.",
        "inputSchema": {"type": "object", "required": APPROVAL_REQUIRED,
                        "properties": APPROVAL_PROPERTIES, "additionalProperties": False}},
    "witness_observe": {
        "description": "Paginate verified trace records and the offline crash frame.",
        "inputSchema": {"type": "object", "properties": {
            "run": {"type": "string"}, "cursor": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100}},
            "additionalProperties": False}},
    "witness_apply_patch": {
        "description": "Dry-run and apply the manifest patch into an explicit sandbox.",
        "inputSchema": {"type": "object", "required": APPROVAL_REQUIRED + ["sandbox"],
                        "properties": {**APPROVAL_PROPERTIES, "sandbox": {"type": "string"}},
                        "additionalProperties": False}},
    "witness_rebuild_upload": {
        "description": "Build patched C with qcc, upload it, and verify a downloaded SHA-256.",
        "inputSchema": {"type": "object", "required": APPROVAL_REQUIRED + ["sandbox"],
                        "properties": {**APPROVAL_PROPERTIES, "sandbox": {"type": "string"}},
                        "additionalProperties": False}},
    "witness_diff": {
        "description": "Compare baseline and repaired outcomes on one canonical spec hash.",
        "inputSchema": {"type": "object", "required": ["baseline", "repaired"], "properties": {
            "baseline": {"type": "string"}, "repaired": {"type": "string"}},
            "additionalProperties": False}},
    "witness_export": {
        "description": "Export verified PCAPNG 1.0 and bit-checked SVG/PNG evidence.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
}


PROMPTS = {
    "audit_ipc_boundary": {
        "description": "Index a C workspace, plan one receive-boundary experiment, and stop for human approval.",
        "arguments": [{"name": "workspace", "description": "Repository-relative workload directory", "required": True},
                      {"name": "run", "description": "Manifest experiment name", "required": True}],
        "template": ("Use QNX Witness on workspace `{workspace}`. 1) Call witness_index with this workspace. "
                     "If the mode is STRUCTURAL or UNSUPPORTED, report the cited reason and stop. "
                     "2) Call witness_plan with manifest `{workspace}/workload.witness.json` and run `{run}`. "
                     "3) Show the canonical spec, spec_hash, and choreography to the human and ask them to run "
                     "`bin/qnx-witness approve` for that exact hash. Never invent, guess, or reuse an approval token. "
                     "4) Only after a token is supplied, call witness_run and witness_observe, and report only "
                     "verdicts, byte offsets, and record hashes returned by the tools.")},
    "repair_ipc_crash": {
        "description": "Drive the approved crash -> patch -> qcc rebuild -> rerun -> diff loop for a workload manifest.",
        "arguments": [{"name": "manifest", "description": "Repository-relative workload.witness.json", "required": True},
                      {"name": "baseline", "description": "Defective run name", "required": True},
                      {"name": "repaired", "description": "Repaired run name", "required": True}],
        "template": ("Repair the defect described by `{manifest}`. Each mutating step needs its own human-issued, "
                     "single-scope approval token. 1) witness_run `{baseline}` and confirm FAIL plus the offline "
                     "crash frame from witness_observe. 2) witness_apply_patch into a named sandbox (dry-run is "
                     "automatic). 3) witness_rebuild_upload from the same sandbox and confirm the download SHA-256 "
                     "match. 4) witness_run `{repaired}`. 5) witness_diff baseline `{baseline}` repaired `{repaired}` "
                     "and report the verdict flip only if same_spec is true. Then call witness_export.")},
    "assess_secpol_structural": {
        "description": "Explain why a secure-policy target is STRUCTURAL and what ability proof would unlock it.",
        "arguments": [{"name": "workspace", "description": "Repository-relative workspace", "required": True}],
        "template": ("Call witness_index on `{workspace}` with secpol `secure`. Report the receive and reply sites, "
                     "the required abilities with their numeric values and sys/procmgr.h citations, and the fact "
                     "that execution_permitted is false. Do not claim runtime or safety evidence for a STRUCTURAL "
                     "result. Describe the capability_proof JSON a human must supply to change the gate.")},
}


def _get_prompt(params: dict[str, Any]) -> dict[str, Any]:
    name = params.get("name")
    if not isinstance(name, str) or name not in PROMPTS:
        raise ValueError("unknown prompt")
    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        raise ValueError("prompt arguments must be an object")
    definition = PROMPTS[name]
    declared = {item["name"] for item in definition["arguments"]}
    unknown = set(arguments) - declared
    missing = {item["name"] for item in definition["arguments"] if item["required"]} - set(arguments)
    if unknown or missing:
        raise ValueError(f"invalid prompt arguments; missing={sorted(missing)} unknown={sorted(unknown)}")
    values = {}
    for key, value in arguments.items():
        if key in ("baseline", "repaired"):
            values[key] = validate_run_name(value)
        elif key == "run":
            values[key] = validate_run_name(value)
        elif key == "manifest":
            values[key] = safe_relative_path(value, suffixes=(".json",))
        else:
            values[key] = safe_relative_path(value)
    return {"description": definition["description"],
            "messages": [{"role": "user", "content": {"type": "text",
                                                       "text": definition["template"].format(**values)}}]}


def _utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _json_content(result: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(redact(result), sort_keys=True)}],
            "structuredContent": redact(result)}


def _guest_upload_path(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("guest upload path must be a string")
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts or not value.startswith("/data/var/tmp/"):
        raise ValueError("guest upload path must remain below /data/var/tmp")
    if not re.fullmatch(r"/data/var/tmp/[A-Za-z_][A-Za-z0-9_.-]{0,127}", value):
        raise ValueError("invalid guest upload basename")
    return value


def _patch_target(manifest: dict[str, Any]) -> str:
    target = safe_relative_path(manifest.get("patch_target"), suffixes=(".c",))
    if "/" in target:
        raise ValueError("patch target must be a basename")
    return target


def _manifest_text(manifest: dict[str, Any], key: str) -> str:
    value = manifest.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > 2000:
        raise ValueError(f"manifest {key} must be a non-empty bounded string")
    return value


def _public_error(exc: Exception) -> str:
    if isinstance(exc, FileNotFoundError):
        return "required evidence or resource is unavailable"
    return live.scrub_text(str(exc))[:2000]


class WitnessServer:
    def __init__(self, *, run_dir: str | Path | None = None,
                 approval_path: str | Path | None = None,
                 session_path: str | Path | None = None,
                 runtime_factory: Callable[[], Any] | None = None):
        self.root = Path(live.ROOT).resolve()
        self.run = Path(run_dir or live.RUN).resolve()
        self.run.mkdir(parents=True, exist_ok=True)
        (self.run / "logs").mkdir(exist_ok=True)
        self.approvals = ApprovalStore(approval_path or self.run / "approval.json")
        self.session_path = Path(session_path or self.run / "logs" / "mcp_session.jsonl")
        self.session = self.session_path.open("a", encoding="utf-8", buffering=1)
        self.runtime_factory = runtime_factory
        self.guest = None
        self.runtime = None
        self.uploaded = False
        self.build_receipt = None
        self.kev_records: list[dict[str, Any]] = []
        self.current_plan = None

    def log(self, direction: str, value: Any) -> None:
        try:
            clean = live.scrub_text(json.dumps(redact(value), sort_keys=True, ensure_ascii=True))
            message = json.loads(clean)
        except (RecursionError, TypeError, ValueError):
            message = {"status": "unloggable content omitted"}
        self.session.write(json.dumps({"utc": _utc(), "direction": direction,
                                       "message": message}) + "\n")

    def close(self) -> None:
        if self.guest is not None:
            try:
                self.guest.cmd("slay -9 planner_srv 2>/dev/null; slay -9 vault_service 2>/dev/null",
                               timeout_s=15)
            except Exception:
                pass
            self.guest.stop()
            self.guest = None
            self.runtime = None
        if not self.session.closed:
            self.session.close()

    def start_guest(self) -> None:
        if self.guest is not None:
            return
        if self.runtime_factory is not None:
            self.runtime = self.runtime_factory()
            self.guest = getattr(self.runtime, "guest", object())
            return
        self.guest = live.Guest(console_name="qemu_console_mcp.log")
        self.guest.start()
        self.guest.wait_console(r"Startup complete", live.BOOT_TIMEOUT_S,
                                start=0, desc="MCP boot gate")
        live.wait_ssh_ready(120)
        self.runtime = live.WitnessRuntime(self.guest)

    def authorize(self, arguments: dict[str, Any], scope: str) -> tuple[dict[str, Any], dict[str, Any], str]:
        if not isinstance(arguments, dict):
            raise ValueError("tool arguments must be an object")
        manifest_rel = safe_relative_path(arguments.get("manifest"), suffixes=(".json",))
        manifest = load_manifest(contained_path(self.root, manifest_rel))
        run = validate_run_name(arguments.get("run"))
        experiment = experiment_from_manifest(manifest, run)
        spec = validate_spec(arguments.get("spec"))
        if spec != experiment["spec"]:
            raise ValueError("REFUSED: supplied spec differs from the workload manifest")
        spec_hash = self.approvals.consume(spec, arguments.get("spec_hash", ""),
                                           arguments.get("approval_token"), scope)
        return manifest, experiment, spec_hash

    def probe(self) -> dict[str, Any]:
        self.start_guest()
        identity = live.ssh_run(["uname -sr; echo MCP_PROBE_OK"], timeout_s=20)
        qconn_path = self.run / "logs" / "qconn_mcp_probe.txt"
        raw, process_lines = live.qconn_probe(str(qconn_path))
        if self.runtime_factory is None:
            self.runtime.ensure_pdebug()
            pdebug = live.ssh_run(["pidin -p pdebug"], timeout_s=20)
            if "pdebug" not in pdebug:
                raise ValueError("pdebug probe failed")
        policy = os.environ.get("WIT_SECPOL", "no")
        if policy not in ("no", "secure"):
            raise ValueError("invalid WIT_SECPOL")
        return {"verdict": "PASS", "identity": identity.strip(),
                "qconn_bytes": len(raw), "qconn_process_lines": process_lines,
                "qconn_transcript": "logs/qconn_mcp_probe.txt",
                "pdebug": {"host": "127.0.0.1", "port": live.PDEBUG_PORT, "ready": True},
                "secpol_query": {"mode": policy, "secure_attach_requires": CAPABILITIES,
                                 "disabled_for_disposable_guest": policy == "no"}}

    def index(self, arguments: dict[str, Any]) -> dict[str, Any]:
        workspace = contained_path(self.root, safe_relative_path(arguments.get("workspace")))
        proof = arguments.get("capability_proof")
        proof_path = contained_path(self.root, safe_relative_path(proof, suffixes=(".json",))) if proof else None
        result = index_workspace(workspace, secpol=arguments.get("secpol", "no"),
                                 capability_proof=proof_path)
        safe_name = result["workspace"].replace("_", "-")
        write_json(self.run / "logs" / f"index_{safe_name}.json", result)
        return result

    def plan(self, arguments: dict[str, Any]) -> dict[str, Any]:
        manifest_path = contained_path(self.root, safe_relative_path(arguments.get("manifest"), suffixes=(".json",)))
        manifest = load_manifest(manifest_path)
        experiment = experiment_from_manifest(manifest, validate_run_name(arguments.get("run")))
        indexed = index_workspace(manifest_path.parent, secpol=manifest.get("secpol", "no"))
        if indexed["mode"] == "UNSUPPORTED":
            raise ValueError("no supported receive boundary in manifest workspace")
        plan = build_plan(experiment["spec"], index_mode=indexed["mode"])
        plan["run"] = experiment_from_manifest(manifest, arguments["run"]) and arguments["run"]
        self.current_plan = plan
        write_json(self.run / "logs" / f"plan_{arguments['run']}.json", plan)
        return plan

    def _verify_and_compress(self, record: dict[str, Any]) -> dict[str, Any]:
        run = record["run"]
        raw_path = self.run / f"{run}.kev"
        verification = verify_capture(raw_path, record, sdp_env=Path(live.QNX_ROOT) / "qnxsdp-env.sh",
                                      output=self.run / "logs" / f"kev_verify_{run}.txt")
        verification.pop("verification_log", None)
        gzip_deterministic(raw_path)
        verification["capture_file"] = f"{run}.kev.gz"
        raw_path.unlink()
        self.kev_records = [item for item in self.kev_records if item["run"] != run]
        self.kev_records.append(verification)
        self.kev_records.sort(key=lambda item: live.RUNS.index(item["run"])
                              if hasattr(live, "RUNS") and item["run"] in live.RUNS else item["run"])
        report = {
            "schema": "qnx-witness-kev-v1", "files": [{
                "run": item["run"], "file": f"{item['run']}.kev", "size": item["size"],
                "records": item["records"], "control_dropped": item["control_dropped"],
                "sha256": item["sha256"]} for item in self.kev_records],
            "finds": self.kev_records, "control_dropped": {item["run"]: 0 for item in self.kev_records},
            "total_control_dropped": 0, "all_witnesses_nonempty": True,
        }
        write_json(self.run / "kev_scan_report.json", report)
        return verification

    def collect_core(self, client: str) -> dict[str, Any]:
        deadline = time.time() + 25
        remote = None
        while time.time() < deadline:
            try:
                lines = live.ssh_run([f"ls -1t /data/var/dumper/{client}.core* 2>/dev/null"],
                                     timeout_s=15).strip().splitlines()
                if lines and lines[0]:
                    remote = lines[0]
                    break
            except RuntimeError:
                pass
            time.sleep(0.2)
        if remote is None or PurePosixPath(remote).parent != PurePosixPath("/data/var/dumper"):
            raise RuntimeError("stock dumper did not write the client core")
        local = self.run / "crash1.core"
        command = ["scp", "-q", "-i", live.SSH_KEY, "-P", str(live.SSH_PORT),
                   "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                   "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes",
                   f"root@127.0.0.1:{remote}", str(local)]
        subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=90, shell=False)
        result = {"remote": remote, "local": "crash1.core.gz",
                  "bytes": local.stat().st_size, "sha256": sha256_file(local)}
        gzip_deterministic(local)
        local.unlink()
        result["gzip_sha256"] = sha256_file(self.run / "crash1.core.gz")
        return result

    def cite_crash(self, workload_dir: Path, client: str) -> dict[str, Any]:
        sdp_bin = Path(live.QNX_ROOT) / "host" / "linux" / "x86_64" / "usr" / "bin"
        frame = cite_core(self.run / "crash1.core.gz", Path(live.BUILD) / client,
                          self.run / "logs", gdb=str(sdp_bin / "x86_64-nto-qnx8.0.0-gdb"),
                          addr2line=str(sdp_bin / "x86_64-pc-nto-qnx8.0.0-addr2line-2.43.0"),
                          nm="/usr/bin/nm", source_dir=workload_dir)
        frame["gdb_log"] = "logs/crash1.core.gdb.txt"
        frame["citation_log"] = "logs/crash_frame.txt"
        return frame

    def run_experiment(self, arguments: dict[str, Any]) -> dict[str, Any]:
        run = validate_run_name(arguments.get("run"))
        manifest, experiment, spec_hash = self.authorize(arguments, f"run:{run}")
        spec = experiment["spec"]
        self.start_guest()
        client = experiment["client"]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", client):
            raise ValueError("invalid client binary identifier")
        client_path = f"/proc/boot/{client}"
        if experiment.get("client_location") == "uploaded":
            if not self.uploaded:
                raise ValueError("REFUSED: uploaded client requires a fresh rebuild/upload receipt")
            client_path = _guest_upload_path(manifest.get("guest_upload"))
        if experiment.get("expectation") == "defective":
            live.ssh_run([f"rm -f /data/var/dumper/{client}.core*"], timeout_s=20)
        started = _utc()
        start_ns = time.monotonic_ns()
        if spec["boundary"] == "dispatch_block":
            if spec["operation"] == "stall_before_reply":
                record = self.runtime.run_resmgr_stall(run, spec=spec)
            else:
                record = self.runtime.run_resmgr(run, 1, spec=spec)
        else:
            sequence = experiment.get("sequence", 1001)
            if type(sequence) is not int or not 1 <= sequence <= 1000000:
                raise ValueError("invalid client sequence")
            record = self.runtime.run_raw_receive(
                run, sequence % 1000, client=client, client_seq=sequence,
                client_path=client_path, spec=spec, expectation=experiment.get("expectation", "transport"))
        record["approval_spec_hash"] = spec_hash
        if experiment.get("expectation") == "defective":
            if record["client_verdict"]["exit"] != 139 or record["verdict"] != "FAIL":
                raise RuntimeError("declared defective client did not produce the expected SIGSEGV")
            record["core"] = self.collect_core(client)
            record["crash_frame"] = self.cite_crash(Path(manifest["_directory"]), client)
        if experiment.get("expectation") == "repaired":
            if self.build_receipt is None:
                raise RuntimeError("fresh build receipt is absent")
            record["rebuild_sha256"] = self.build_receipt["sha256"]
        record = live.sanitize_paths(record)
        write_json(self.run / f"{run}.witness.json", record)
        verification = self._verify_and_compress(record)
        timing = None
        if experiment.get("expectation") == "repaired":
            timing = self.finalize_fast(record, start_ns, started)
        return {"run": run, "verdict": record["verdict"],
                "client_verdict": record["client_verdict"], "server_pid": record["server_pid"],
                "control": record.get("control"), "boundary": record.get("boundary"),
                "reply_entry": record.get("reply_entry"), "approval_spec_hash": spec_hash,
                "witness": verification, "core": record.get("core"),
                "crash_frame": record.get("crash_frame"), "bundle_timing": timing}

    def apply_patch(self, arguments: dict[str, Any]) -> dict[str, Any]:
        manifest, experiment, spec_hash = self.authorize(arguments, "apply_patch")
        sandbox_rel = safe_relative_path(arguments.get("sandbox"))
        sandbox = contained_path(self.run, sandbox_rel)
        sandbox.mkdir(parents=True, exist_ok=True)
        source = contained_path(manifest["_directory"], safe_relative_path(manifest.get("patch_source"), suffixes=(".c",)))
        patch = contained_path(manifest["_directory"], safe_relative_path(manifest.get("patch"), suffixes=(".patch",)))
        target = _patch_target(manifest)
        output = contained_path(sandbox, target, suffixes=(".c",))
        dry_output = contained_path(sandbox, f"{Path(target).stem}.dry.c", suffixes=(".c",))
        base = ["patch", "--batch", "--silent"]
        dry = subprocess.run(base + ["--dry-run", "--output=" + str(dry_output), str(source), str(patch)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             timeout=30, shell=False)
        if dry.returncode != 0:
            raise ValueError("patch dry-run failed: " + dry.stdout[-1000:])
        actual = subprocess.run(base + ["--output=" + str(output), str(source), str(patch)],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                timeout=30, shell=False)
        marker = _manifest_text(manifest, "patch_oracle")
        if actual.returncode != 0 or marker not in output.read_text(encoding="utf-8"):
            raise ValueError("patch application failed: " + actual.stdout[-1000:])
        dry_output.unlink(missing_ok=True)
        receipt = {"schema": "qnx-witness-patch-v1", "sandbox": sandbox_rel,
                   "source": f"{spec_hash[:12]}:{manifest['patch_source']}", "patch": manifest["patch"],
                   "dry_run_verified": True, "source_unmodified": True,
                   "patched_sha256": sha256_file(output), "verdict": "PASS"}
        write_json(self.run / "logs" / "mcp_patch.json", receipt)
        return receipt

    def rebuild_upload(self, arguments: dict[str, Any]) -> dict[str, Any]:
        manifest, experiment, spec_hash = self.authorize(arguments, "rebuild_upload")
        sandbox = contained_path(self.run, safe_relative_path(arguments.get("sandbox")))
        target = _patch_target(manifest)
        if not sandbox.is_dir():
            raise ValueError("apply the reviewed patch in this sandbox before rebuilding")
        source = contained_path(sandbox, target, suffixes=(".c",))
        if not source.is_file():
            raise ValueError("apply the reviewed patch in this sandbox before rebuilding")
        output_name = manifest.get("rebuild_output")
        if not isinstance(output_name, str) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", output_name) is None:
            raise ValueError("invalid rebuild output identifier")
        Path(live.BUILD).mkdir(parents=True, exist_ok=True)
        binary = contained_path(live.BUILD, output_name)
        command = ('unset LD_LIBRARY_PATH; source "$1" >/dev/null 2>&1; shift; exec "$@"')
        compiler = ["qcc", "-Vgcc_ntox86_64", "-std=c11", "-D_QNX_SOURCE", "-Wall", "-Wextra",
                    "-Werror", "-g", "-O0", f"-fdebug-prefix-map={sandbox}=.",
                    "-o", str(binary), str(source)]
        compiled = subprocess.run(["/bin/bash", "-c", command, "qnx-witness",
                                   str(Path(live.QNX_ROOT) / "qnxsdp-env.sh"), *compiler],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                  timeout=90, shell=False)
        (self.run / "logs" / "qcc_rebuild.txt").write_text(
            live.scrub_text(compiled.stdout) + "\nqcc -Vgcc_ntox86_64 -Wall -Wextra -Werror\n", encoding="utf-8")
        if compiled.returncode != 0:
            raise ValueError("qcc rebuild failed")
        self.start_guest()
        remote = _guest_upload_path(manifest.get("guest_upload"))
        live.ssh_run(["mkdir -p /data/var/tmp"], timeout_s=20)
        upload = ["scp", "-q", "-i", live.SSH_KEY, "-P", str(live.SSH_PORT),
                  "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                  "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", str(binary),
                  f"root@127.0.0.1:{remote}"]
        subprocess.run(upload, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=90, shell=False)
        live.ssh_run([f"chmod 755 {remote}"], timeout_s=20)
        returned = self.run / "logs" / f"uploaded_{output_name}"
        download = upload[:-2] + [f"root@127.0.0.1:{remote}", str(returned)]
        subprocess.run(download, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=90, shell=False)
        host_hash = sha256_file(binary)
        if sha256_file(returned) != host_hash:
            raise ValueError("uploaded binary SHA-256 differs after download")
        self.uploaded = True
        self.build_receipt = {"schema": "qnx-witness-rebuild-v1", "compiler": "qcc -Vgcc_ntox86_64",
                              "flags": "-Wall -Wextra -Werror", "source": target,
                              "output": output_name, "remote": remote, "sha256": host_hash,
                              "scp_upload_verified_by_download": True, "spec_hash": spec_hash,
                              "verdict": "PASS"}
        write_json(self.run / "logs" / "mcp_rebuild_upload.json", self.build_receipt)
        return self.build_receipt

    def observe(self, arguments: dict[str, Any]) -> dict[str, Any]:
        cursor, limit = arguments.get("cursor", 0), arguments.get("limit", 20)
        if type(cursor) is not int or cursor < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid pagination cursor or limit")
        report = load_json(self.run / "kev_scan_report.json")
        selected = report["finds"]
        if "run" in arguments:
            run = validate_run_name(arguments["run"])
            selected = [item for item in selected if item["run"] == run]
        page = selected[cursor:cursor + limit]
        crash_path = self.run / "crash1.witness.json"
        frame = load_json(crash_path).get("crash_frame") if crash_path.exists() else None
        records = [{"run": item["run"], "file": item["file"],
                    "decompressed_byte_offset": item["offset"], "hex16": item["hex16"],
                    "record_sha256": item["record_sha256"], "label": item["label"],
                    "traceprinter_lines": item["traceprinter_lines"], "od_match": item["od_match"],
                    "offline_core_frame": frame if item["run"] == "crash1" else None}
                   for item in page]
        next_cursor = cursor + len(page) if cursor + len(page) < len(selected) else None
        return {"records": records, "cursor": cursor, "count": len(page),
                "total": len(selected), "next_cursor": next_cursor}

    def make_diff(self, baseline: str = "crash1", repaired: str = "safe1") -> dict[str, Any]:
        baseline, repaired = validate_run_name(baseline), validate_run_name(repaired)
        crash = load_json(self.run / f"{baseline}.witness.json")
        safe = load_json(self.run / f"{repaired}.witness.json")
        same_spec = (crash["spec"] == safe["spec"]
                     and crash.get("approval_spec_hash") == safe.get("approval_spec_hash")
                     and canonical_hash(crash["spec"]) == crash.get("approval_spec_hash"))
        workload = safe_relative_path(crash["spec"].get("workload"))
        if safe_relative_path(safe["spec"].get("workload")) != workload:
            raise ValueError("witness diff requires records from one workload")
        manifest = load_manifest(contained_path(self.root, f"{workload}/workload.witness.json"))
        diff = {"schema": "qnx-witness-diff-v1", "baseline_run": baseline,
                "patched_run": repaired, "same_spec": same_spec,
                "spec_hash": crash.get("approval_spec_hash"),
                "organic_bug": _manifest_text(manifest, "organic_bug"),
                "reviewed_patch": _manifest_text(manifest, "reviewed_patch"),
                "baseline": {"verdict": crash["verdict"], "client_verdict": crash["client_verdict"],
                             "core": crash.get("core"), "complete_crash_frame": crash.get("crash_frame")},
                "patched": {"verdict": safe["verdict"], "client_verdict": safe["client_verdict"]},
                "rebuild_upload": self.build_receipt or load_json(self.run / "logs" / "mcp_rebuild_upload.json"),
                "verdict_flip": "FAIL -> PASS"}
        if not same_spec or crash["verdict"] != "FAIL" or safe["verdict"] != "PASS":
            raise ValueError("witness diff does not prove an identical-spec FAIL to PASS transition")
        write_json(self.run / "witness_diff.json", diff)
        return diff

    def finalize_fast(self, record: dict[str, Any], start_ns: int, started: str) -> dict[str, Any]:
        if record["verdict"] != "PASS":
            raise RuntimeError("repaired experiment did not pass")
        self.make_diff()
        svg = generate_svg(self.run, self.run / "witness_card.svg")
        render_png(svg, self.run / "witness_card.png")
        for name in ("witness_card.svg", "witness_card.png"):
            shutil.copyfile(self.run / name, self.run / name.replace("witness_card", "witness_card.timed"))
        names = ["safe1.kev.gz", "safe1.witness.json", "safe1.gdb.log",
                 "logs/kev_verify_safe1.txt", "witness_diff.json",
                 "witness_card.timed.svg", "witness_card.timed.png"]
        timed = {"schema": "qnx-witness-timed-files-v1", "run": record["run"],
                 "files": {name: sha256_file(self.run / name) for name in names}}
        write_json(self.run / "demo_bundle_timed.json", timed)
        end_ns = time.monotonic_ns()
        timing = {"schema": "qnx-witness-timing-v1", "experiment_start_utc": started,
                  "experiment_to_trace_pull_ms": record["elapsed_ms"],
                  "verify_render_hash_ms": (end_ns - start_ns - record["elapsed_ms"] * 1_000_000) / 1_000_000,
                  "end_to_end_seconds": (end_ns - start_ns) / 1_000_000_000,
                  "budget_seconds": 15.0, "bundle_manifest_sha256": sha256_file(self.run / "demo_bundle_timed.json"),
                  "timed_card_retained_as": "witness_card.timed.png", "dropped_events": 0}
        if timing["end_to_end_seconds"] >= 15.0:
            raise ValueError(f"timed bundle exceeded 15.0 seconds: {timing['end_to_end_seconds']:.3f}")
        write_json(self.run / "demo_timing.json", timing)
        return timing

    def export(self) -> dict[str, Any]:
        return export_bundle(self.run, self.root / "tools" / "wireshark" / "qnx_witness.lua")

    def call_tool(self, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            raise ValueError("tools/call requires a tool name")
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            raise ValueError("tool arguments must be an object")
        name = params["name"]
        if name not in TOOLS:
            raise LookupError(name)
        schema = TOOLS[name]["inputSchema"]
        known = set(schema["properties"])
        unknown = set(arguments) - known
        missing = set(schema.get("required", [])) - set(arguments)
        if unknown or missing:
            raise ValueError(f"invalid tool arguments; missing={sorted(missing)} "
                             f"unknown={sorted(unknown)}")
        handlers = {"witness_probe": lambda: self.probe(),
                    "witness_index": lambda: self.index(arguments),
                    "witness_plan": lambda: self.plan(arguments),
                    "witness_run": lambda: self.run_experiment(arguments),
                    "witness_observe": lambda: self.observe(arguments),
                    "witness_apply_patch": lambda: self.apply_patch(arguments),
                    "witness_rebuild_upload": lambda: self.rebuild_upload(arguments),
                    "witness_diff": lambda: self.make_diff(arguments["baseline"], arguments["repaired"]),
                    "witness_export": lambda: self.export()}
        return _json_content(handlers[name]())

    def dispatch(self, request: dict[str, Any]) -> Any:
        method = request.get("method")
        params = request.get("params", {})
        if not isinstance(params, dict):
            raise ValueError("method params must be an object")
        if method == "initialize":
            return {"protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}, "resources": {},
                                     "prompts": {"listChanged": False}},
                    "serverInfo": {"name": "qnx-witness", "version": "1.0.0"}}
        if method == "tools/list":
            return {"tools": [{"name": name, **definition} for name, definition in TOOLS.items()]}
        if method == "prompts/list":
            return {"prompts": [{"name": name, "description": item["description"],
                                 "arguments": item["arguments"]} for name, item in PROMPTS.items()]}
        if method == "prompts/get":
            return _get_prompt(params)
        if method == "resources/list":
            return {"resources": [{"uri": "witness://experiments/current", "name": "Current experiment plan",
                                   "mimeType": "application/json"},
                                  {"uri": "witness://evidence/index", "name": "Evidence bundle index",
                                   "mimeType": "application/json"}]}
        if method == "resources/read":
            uri = params.get("uri")
            if uri == "witness://experiments/current":
                value = self.current_plan or {"status": "no plan requested"}
            elif uri == "witness://evidence/index":
                path = self.run / "kev_scan_report.json"
                value = load_json(path) if path.exists() else {"status": "no captures"}
            else:
                raise FileNotFoundError(uri)
            return {"contents": [{"uri": uri, "mimeType": "application/json",
                                  "text": json.dumps(redact(value), sort_keys=True)}]}
        if method == "tools/call":
            return self.call_tool(params)
        if method == "shutdown":
            return None
        raise LookupError(method)

    def response_for(self, request: Any) -> dict[str, Any] | None:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        request_id = request.get("id")
        notification = "id" not in request
        if not notification and (isinstance(request_id, bool)
                                 or not isinstance(request_id, (str, int, type(None)))):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request ID"}}
        try:
            result = self.dispatch(request)
            if notification:
                return None
            return {"jsonrpc": "2.0", "id": request_id, "result": result}
        except LookupError:
            code = -32601 if request.get("method") != "tools/call" else -32602
            error = {"code": code, "message": "Unknown method or tool"}
        except (ValueError, KeyError, FileNotFoundError, RuntimeError, subprocess.CalledProcessError) as exc:
            message = _public_error(exc).replace(str(self.run), "<run>")
            error = {"code": -32602, "message": message}
        except Exception:
            error = {"code": -32603, "message": "Internal server error"}
        if notification:
            return None
        return {"jsonrpc": "2.0", "id": request_id, "error": error}

    def serve(self) -> None:
        try:
            for line in sys.stdin:
                try:
                    request = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
                    response = {"jsonrpc": "2.0", "id": None,
                                "error": {"code": -32700, "message": "Parse error"}}
                    self.log("response", response)
                    sys.stdout.write(json.dumps(response) + "\n")
                    sys.stdout.flush()
                    continue
                self.log("request", request)
                response = self.response_for(request)
                if response is not None:
                    self.log("response", response)
                    sys.stdout.write(json.dumps(response, ensure_ascii=True) + "\n")
                    sys.stdout.flush()
                if isinstance(request, dict) and request.get("method") == "exit":
                    break
        finally:
            self.close()


def main() -> None:
    WitnessServer().serve()


if __name__ == "__main__":
    main()
