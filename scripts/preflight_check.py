#!/usr/bin/python3
"""Offline repository, evidence, legal-hygiene, and regression audit.

Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.
"""

from __future__ import annotations

import gzip
import html
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ARTIFACTS = REPO / "artifacts" / "live-e2e"
NOTICE = ("Wireshark® is a registered trademark of the Wireshark Foundation. "
          "QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.")
TEXT_SUFFIXES = {".md", ".py", ".c", ".h", ".sh", ".patch", ".lua", ".json",
                 ".jsonl", ".txt", ".svg", ".toml", ".console"}
RUNS = ["rawrecv1", "rawrecv2", "rawrecv3", "rawrecv4", "rawrecv5", "stall1",
        "resmgr1", "resmgr2", "resmgr3", "resmgr_stall1", "crash1", "safe1"]
TOOLS = {"witness_probe", "witness_index", "witness_plan", "witness_run", "witness_observe",
         "witness_apply_patch", "witness_rebuild_upload", "witness_diff", "witness_export"}


def load(path: Path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    sys.path.insert(0, str(REPO))
    from qnx_witness.bundle import replay_bundle, verify_bundle, verify_manifest
    from qnx_witness.pcapng import validate_pcapng

    failures = []
    text_files = []
    for path in REPO.rglob("*"):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        relative = path.relative_to(REPO)
        if path.suffix in TEXT_SUFFIXES or path.name in ("LICENSE", "qnx-witness", "qnx-witness-mcp"):
            text_files.append(path)
        if path.suffix in (".vmdk", ".vdi", ".qcow2") or path.name in ("ifs.bin", "id_ed25519"):
            failures.append(f"prohibited runtime image or private key: {relative}")
        if path.suffix == ".gz":
            continue
        try:
            with path.open("rb") as handle:
                magic = handle.read(4)
            if magic == b"\x7fELF":
                failures.append(f"unpackaged executable binary: {relative}")
        except OSError as exc:
            failures.append(f"read failure: {relative}: {exc}")

    temporary_leak = re.compile(r"(?<![A-Za-z0-9_])" + "/" + "tmp" + "/")
    metadata_words = ["ro" + "und", "ju" + "dge", "ka" + "ggle", "se" + "ason",
                      "c" + "1", "c" + "2", "c" + "3"]
    metadata = re.compile(r"(?i)\b(?:" + "|".join(metadata_words) + r")\b")
    token_shape = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")
    for path in text_files:
        relative = path.relative_to(REPO)
        text = path.read_text(encoding="utf-8", errors="strict")
        if metadata.search(text):
            failures.append(f"internal metadata term: {relative}: {metadata.search(text).group(0)}")
        if re.search(r"(?i)\baps\b", text):
            failures.append(f"prohibited utility claim: {relative}")
        if "12" + " bytes" in text:
            failures.append(f"stale pulse ABI size: {relative}")
        if "Wireshark" in text:
            notice_forms = [NOTICE, NOTICE.replace("®", "\\u00ae"), NOTICE.replace("®", "\\\\u00ae")]
            if not any(form in text for form in notice_forms):
                failures.append(f"trademark notice absent: {relative}")
        private_markers = ("BEGIN OPENSSH" + " PRIVATE KEY", "BEGIN" + " PRIVATE KEY")
        if any(marker in text for marker in private_markers):
            failures.append(f"private key material: {relative}")
        if temporary_leak.search(text):
            failures.append(f"scratch path leak: {relative}")
        if path.is_relative_to(ARTIFACTS) and token_shape.search(text):
            failures.append(f"possible approval token: {relative}")
        if "shell" + "=True" in text.replace(" ", ""):
            failures.append(f"shell injection primitive: {relative}")

    required_docs = ["README.md", "CODELAB.md", "DEVPOST_SUBMISSION.md", "LICENSE"]
    for name in required_docs:
        if not (REPO / name).is_file() or (REPO / name).stat().st_size < 100:
            failures.append(f"missing documentation: {name}")
    planner_source = (REPO / "workloads/robot-safe-stop/planner_srv.c").read_text(encoding="utf-8")
    pulse_sources = ["workloads/robot-safe-stop/planner_srv.c", "workloads/vault-resmgr/vault_service.c",
                     "examples/sensor_echo/sensor_echo.c", "examples/sensor_echo/sensor_client.c"]
    for name in pulse_sources:
        if "_Static_assert(sizeof(struct _pulse) == 24" not in (REPO / name).read_text(encoding="utf-8"):
            failures.append(f"24-byte pulse static assertion absent: {name}")
    for required in ("sched_setscheduler(0, SCHED_SPORADIC, &param)", "sched_getscheduler(0)",
                     "if (scheduler != SCHED_SPORADIC)", "PLANNER_SCHED policy=%d sporadic=1",
                     "param.sched_ss_low_priority", "param.sched_ss_max_repl",
                     "param.sched_ss_repl_period", "param.sched_ss_init_budget"):
        if required not in planner_source:
            failures.append(f"real sporadic scheduler setup absent: {required}")
    if planner_source.index("sched_setscheduler(0, SCHED_SPORADIC") > planner_source.index("name_attach("):
        failures.append("planner attaches its name before configuring sporadic scheduling")
    vault_client = (REPO / "workloads/vault-resmgr/vault_client.c").read_text(encoding="utf-8")
    timeout = vault_client.index("TimerTimeout")
    read = vault_client.index("read(fd", timeout)
    between = vault_client[timeout:read]
    if "_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY" not in between or "printf(" in between.split("if (TimerTimeout", 1)[-1]:
        failures.append("vault send/reply timeout is not armed at the read boundary")

    try:
        manifest = verify_manifest(ARTIFACTS)
    except Exception as exc:
        failures.append(f"manifest: {exc}")
        manifest = {}
    report = load(ARTIFACTS / "kev_scan_report.json")
    if len(report.get("files", [])) != 12 or {item["run"] for item in report["files"]} != set(RUNS):
        failures.append("live matrix does not contain exactly twelve required captures")
    if report.get("total_control_dropped") != 0 or not report.get("all_witnesses_nonempty"):
        failures.append("trace captures contain drops or empty witnesses")
    for item in report.get("finds", []):
        if not item.get("traceprinter_match") or not item.get("od_match") or not item.get("traceprinter_lines"):
            failures.append(f"independent byte/tool proof absent: {item.get('run')}")
        if not gzip.open(ARTIFACTS / item["capture_file"], "rb").read(1):
            failures.append(f"empty compressed capture: {item.get('run')}")
    crash = load(ARTIFACTS / "crash1.witness.json")
    safe = load(ARTIFACTS / "safe1.witness.json")
    if crash["client_verdict"]["exit"] != 139 or crash["verdict"] != "FAIL":
        failures.append("organic crash is not FAIL/139")
    if safe["client_verdict"]["exit"] != 0 or safe["client_verdict"]["extra"] != "ACTUATOR_SAFE":
        failures.append("repair is not ACTUATOR_SAFE/0")
    if crash["approval_spec_hash"] != safe["approval_spec_hash"] or crash["spec"] != safe["spec"]:
        failures.append("repair spec/hash differs")
    frame = crash.get("crash_frame", {})
    if not frame.get("verified") or frame.get("signal") != 11:
        failures.append("offline GDB SIGSEGV proof absent")
    if frame.get("runtime_pc") == int(frame.get("addr2line", {}).get("file_vma", "0"), 16):
        failures.append("runtime PC was reused as the PIE file VMA")
    with gzip.open(ARTIFACTS / "crash1.core.gz", "rb") as handle:
        if handle.read(4) != b"\x7fELF":
            failures.append("stock dumper core is not an ELF core")
    core_log = (ARTIFACTS / "logs/crash_frame.txt").read_text(encoding="utf-8")
    if ("ADDR2LINE_EXECUTABLE=x86_64-pc-nto-qnx8.0.0-addr2line-2.43.0" not in core_log
            or "CRASH_FRAME_DONE" not in core_log):
        failures.append("versioned source citation log incomplete")
    timing = load(ARTIFACTS / "demo_timing.json")
    if not 0 < timing["end_to_end_seconds"] < 15.0 or timing.get("dropped_events") != 0:
        failures.append("timed bundle budget/drop failure")
    console = (ARTIFACTS / "logs/qemu_console_mcp.log").read_text(encoding="utf-8")
    scheduler_lines = re.findall(r"PLANNER_SCHED policy=(\d+) sporadic=(\d+)", console)
    if not scheduler_lines or any(policy != "4" or sporadic != "1" for policy, sporadic in scheduler_lines):
        failures.append("live planner did not consistently verify SCHED_SPORADIC")
    if "PLANNER_SCHED_REFUSED" in console:
        failures.append("live planner recorded a scheduler refusal")
    resource = load(ARTIFACTS / "resmgr_stall1.witness.json")
    resource_find = next(item for item in report["finds"] if item["run"] == "resmgr_stall1")
    word = struct.unpack("<I", bytes.fromhex(resource_find["hex16"])[:4])[0]
    if (resource_find["label"] != "COMM:SND_PULSE_UN" or (word >> 10) & 31 != 7
            or word & 1023 != 7 or resource_find["server_pid"] != resource["server_pid"]
            or resource["spec"]["actor"] != "vault_service"):
        failures.append("resource-manager COMM:SND_PULSE_UN/7 does not target vault_service")
    for name in RUNS:
        if not (ARTIFACTS / f"{name}.kev.gz").is_file():
            failures.append(f"missing compressed capture: {name}")

    session = []
    with (ARTIFACTS / "logs/mcp_session.jsonl").open(encoding="utf-8") as handle:
        for line in handle:
            session.append(json.loads(line))
    called = set()
    refusal = False
    for entry in session:
        message = entry["message"]
        if entry["direction"] == "request" and message.get("method") == "tools/call":
            called.add(message["params"]["name"])
            arguments = message["params"].get("arguments", {})
            for key in ("approval_token", "token"):
                if key in arguments and arguments[key] != "[redacted]":
                    failures.append("unredacted token in MCP session")
        if entry["direction"] == "response" and message.get("error", {}).get("code") == -32602:
            refusal = True
    if called != TOOLS:
        failures.append(f"MCP session tool coverage differs: missing={sorted(TOOLS - called)}")
    if not refusal or "missing --spec-hash exit=" not in (ARTIFACTS / "logs/approval_refusal.txt").read_text(encoding="utf-8"):
        failures.append("approval refusal evidence incomplete")
    sensor = load(ARTIFACTS / "logs/index_sensor-echo.json")
    if sensor["mode"] != "STRUCTURAL" or not sensor["capability_gate"]["fail_closed"]:
        failures.append("sensor secure-policy proof is not STRUCTURAL")
    build_log = (ARTIFACTS / "logs/build_dualarch.txt").read_text(encoding="utf-8")
    for required in ("qcc -Vgcc_ntox86_64", "qcc -Vgcc_ntoaarch64le", "-Werror", "DUAL_ARCH_BUILD_OK"):
        if required not in build_log:
            failures.append(f"dual-architecture build evidence lacks {required}")
    rebuild = load(ARTIFACTS / "logs/mcp_rebuild_upload.json")
    if not rebuild.get("scp_upload_verified_by_download") or "-Werror" not in rebuild.get("flags", ""):
        failures.append("fresh qcc/upload/download proof incomplete")

    export = load(ARTIFACTS / "export_report.json")
    if not export["png"]["bit_identical_second_render"]:
        failures.append("PNG second render differs")
    png = (ARTIFACTS / "witness_card.png").read_bytes()
    if png[:8] != b"\x89PNG\r\n\x1a\n" or struct.unpack(">II", png[16:24]) != (1800, 1500):
        failures.append("PNG header or dimensions differ")
    svg = (ARTIFACTS / "witness_card.svg").read_text(encoding="utf-8")
    for prohibited in ("n/a", "+0.0s"):
        if prohibited in svg:
            failures.append(f"unpopulated card marker: {prohibited}")
    for required in ("Control rcvid", "Fault rcvid", "Runtime PC", "PIE file VMA", "MsgReply STALL",
                     "MsgReplyv STALL", "ret_site", "COMM:SND_PULSE_UN/7"):
        if required not in svg:
            failures.append(f"card panel absent: {required}")
    raw = load(ARTIFACTS / "rawrecv1.witness.json")
    if html.escape(raw["boundary"]["ret_symbol"]) not in svg:
        failures.append("card return-site symbol is absent")
    image_log = (ARTIFACTS / "logs/image_build.txt").read_text(encoding="utf-8")
    allowed_path = {"/usr/bin", "/bin", "/usr/local/bin", "/usr/local/sbin"}
    leaked_path = [entry for entry in os.environ.get("PATH", "").split(":")
                   if entry and entry not in allowed_path and entry in image_log]
    if leaked_path:
        failures.append("image build log contains unrelated host PATH entries")
    validate_pcapng(ARTIFACTS / "witness.pcapng", report["finds"], ARTIFACTS)
    try:
        verified = verify_bundle(ARTIFACTS)
        replayed = replay_bundle(ARTIFACTS)
    except Exception as exc:
        failures.append(f"offline verification/replay: {exc}")
        verified, replayed = {}, {}
    test_env = os.environ.copy()
    test_env["PYTHONDONTWRITEBYTECODE"] = "1"
    tests = subprocess.run(["/usr/bin/python3", "-B", "-m", "unittest", "discover", "-s", "tests"],
                           cwd=REPO, env=test_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=300, shell=False)
    count = re.search(r"Ran (\d+) tests", tests.stdout)
    if tests.returncode != 0 or "skipped" in tests.stdout.lower() or count is None or int(count.group(1)) < 85:
        failures.append("unit/fuzz regression failed, reported a skip, or ran fewer than 85 tests")
        print(tests.stdout)
    if not replayed.get("png_identity", {}).get("byte_identical"):
        failures.append("offline replay did not prove byte-identical PNG rendering")

    if failures:
        for failure in failures:
            print("FAIL:", failure)
        print(f"PREFLIGHT_FAIL failures={len(failures)}")
        return 1
    print(json.dumps({"verdict": "PASS", "captures": len(report["files"]), "witnesses": len(report["finds"]),
                      "dropped": 0, "mcp_tools": len(called), "crash_exit": 139, "safe_exit": 0,
                      "bundle_seconds": timing["end_to_end_seconds"],
                      "pcapng_records": export["pcapng"]["epbs"], "manifest_files": manifest["files"],
                      "manifest_failed": manifest["failed"], "manifest_uncovered": len(manifest["uncovered"]),
                      "offline_replay_events": len(replayed["events"]), "unit_fuzz": "PASS",
                      "png_bit_identity": True, "compliance": "PASS"}, indent=2))
    print("PREFLIGHT_AUDIT_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
