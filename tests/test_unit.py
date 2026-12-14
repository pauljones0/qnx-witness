from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

from qnx_witness import approval, bundle, card, core_cite, index, kev, oracle, pcapng, planner, spec
from qnx_witness.cli import build_parser, main as cli_main
from qnx_witness.mcp_server import TOOLS, WitnessServer
from scripts.run_live_e2e import sanitize_file

ROOT = Path(__file__).resolve().parent.parent
RUNS = bundle.EXPECTED_RUNS


def base_spec(**changes):
    value = {"version": 1, "workload": "workloads/robot-safe-stop", "actor": "planner_srv",
             "operation": "kill_after_receive", "boundary": "MsgReceive", "occurrence": 1,
             "oracle_id": "ipc-server-loss", "watchdog_reply_ms": 3000,
             "control_messages": 1, "pulse_count": 3}
    value.update(changes)
    return value


def capture_bytes(operation="kill_after_receive", pid=1234, dropped=False):
    selected = None
    for size in range(16):
        header = (b"TRACE_HEADER_BEGIN::\nTRACE_SYSPAGE_LEN::" + str(size).encode()
                  + b"\nTRACE_CYCLES_PER_SEC::1000000000\nTRACE_LITTLE_ENDIAN::TRUE\nTRACE_HEADER_END::")
        if (len(header) + size) % 4 == 0:
            selected = header + bytes(size)
            break
    assert selected is not None
    if operation == "stall_before_reply":
        record = struct.pack("<IIII", (7 << 10) | 7, 99, 0x1234, pid)
    else:
        record = struct.pack("<IIII", (2 << 10) | 26, 99, pid, 9)
    extra = struct.pack("<IIII", (1 << 10) | 8, 0, 1, 0) if dropped else b""
    return selected + record + extra


def runtime_record(run, operation="kill_after_receive", oracle_id="ipc-server-loss", expectation="transport"):
    boundary = "dispatch_block" if run.startswith("resmgr") else "MsgReceive"
    actor = "vault_service" if boundary == "dispatch_block" else "planner_srv"
    workload = "workloads/vault-resmgr" if boundary == "dispatch_block" else "workloads/robot-safe-stop"
    spec_value = base_spec(workload=workload, actor=actor, boundary=boundary, operation=operation,
                           oracle_id=oracle_id, control_messages=3 if boundary == "dispatch_block" else 1,
                           pulse_count=0 if boundary == "dispatch_block" else 3,
                           occurrence=2 if run == "resmgr_stall1" else 1,
                           **({"stall_ms": 5000} if operation == "stall_before_reply" else {}))
    record = {"run": run, "spec": spec_value, "expectation": expectation, "server_pid": 1234,
              "control": {"rcvid": 41, "exit": 0, "client": "watchdog_probe", "seq": 1001,
                          "status": "0x5a55", "torque": 42.0, "read_ok": True},
              "boundary": {"rcvid": 42, "ret_pc": 0x70123456, "ret_symbol": "dispatch_block_chid + 147 in libc.so.6"},
              "pulse_guard_holds": True, "pulses_injected": [{"code": 65, "value": 4096}],
              "server_alive_after": operation == "stall_before_reply", "fault_injection_valid": True,
              "client_verdict": {"errno": 3, "exit": 0, "seq": 2001, "extra": None}}
    if operation == "stall_before_reply":
        record["stall"] = {"hold_ms": 5000}
    if oracle_id == "send-timeout":
        record["reply_entry"] = {"function": "MsgReply", "rcvid": 42}
        record["client_verdict"] = {"errno": 260, "exits": [0, 1], "line": "CLIENT_UNBLOCKED"}
    elif oracle_id == "resource-read-after-stall":
        record["reply_entry"] = {"function": "MsgReplyv", "rcvid": 42}
        record["client_verdict"] = {"errno": None, "read_ok": True, "exit": 0,
                                    "wrapper_wait_exit": 0, "line": "READ_OK path=/dev/vault_demo bytes=11"}
    elif oracle_id == "resource-open-loss":
        record["client_verdict"] = {"errno": 3, "exit": 1}
    elif oracle_id == "actuator-safe-state" and expectation == "defective":
        record["client_verdict"] = {"errno": 3, "exit": 139, "seq": 8001, "extra": "Memory fault"}
        record["server_alive_after"] = False
        record["crash_frame"] = {"verified": True, "signal": 11, "runtime_pc_hex": "0x70001048",
                                 "source": "actuator_ctl.c:64", "runtime_pc": 0x70001048,
                                 "load_base_hex": "0x70000000",
                                 "addr2line": {"file_vma": "0x1048", "source": "actuator_ctl.c:64"}}
        record["core"] = {"local": "crash1.core.gz", "gzip_sha256": "ab" * 32}
    elif oracle_id == "actuator-safe-state":
        record["client_verdict"] = {"errno": 3, "exit": 0, "seq": 8001, "extra": "ACTUATOR_SAFE"}
        record["server_alive_after"] = False
        record["rebuild_sha256"] = "cd" * 32
    record["approval_spec_hash"] = spec.canonical_hash(record["spec"])
    return record


def make_bundle(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    (root / "logs").mkdir(exist_ok=True)
    finds, files = [], []
    for run in RUNS:
        if run == "crash1":
            record = runtime_record(run, oracle_id="actuator-safe-state", expectation="defective")
        elif run == "safe1":
            record = runtime_record(run, oracle_id="actuator-safe-state", expectation="repaired")
        elif run == "stall1":
            record = runtime_record(run, "stall_before_reply", "send-timeout")
        elif run == "resmgr_stall1":
            record = runtime_record(run, "stall_before_reply", "resource-read-after-stall")
        elif run.startswith("resmgr"):
            record = runtime_record(run, oracle_id="resource-open-loss")
        else:
            record = runtime_record(run)
        record["verdict"] = oracle.evaluate_oracle(record, expectation=record["expectation"])["verdict"]
        bundle.write_json(root / f"{run}.witness.json", record)
        raw = capture_bytes(record["spec"]["operation"], record["server_pid"])
        (root / f"{run}.kev.gz").write_bytes(gzip.compress(raw, mtime=0))
        parsed = kev.scan_bytes(raw)
        witness = kev.select_witness(parsed["records"], record["spec"]["operation"], 1234)
        find = {"run": run, "file": f"{run}.kev", "capture_file": f"{run}.kev.gz",
                "offset": witness["offset"], "hex16": witness["hex16"], "label": witness["label"],
                "record_sha256": witness["record_sha256"], "sha256": hashlib.sha256(raw).hexdigest(),
                "traceprinter_match": True, "od_match": True,
                "traceprinter_lines": ["independent traceprinter witness"], "size": len(raw),
                "records": len(parsed["records"]), "control_dropped": 0, "server_pid": 1234}
        finds.append(find)
        files.append({"run": run, "file": f"{run}.kev", "sha256": find["sha256"],
                      "size": len(raw), "records": len(parsed["records"]), "control_dropped": 0})
        (root / f"{run}.gdb.log").write_text("attached\ndetached\n", encoding="utf-8")
    bundle.write_json(root / "kev_scan_report.json", {"files": files, "finds": finds,
                       "total_control_dropped": 0, "all_witnesses_nonempty": True})
    bundle.write_json(root / "demo_timing.json", {"end_to_end_seconds": 1.25,
                       "experiment_to_trace_pull_ms": 900, "verify_render_hash_ms": 350,
                       "experiment_start_utc": "2026-01-01T00:00:00+00:00"})
    bundle.export_bundle(root, ROOT / "tools" / "wireshark" / "qnx_witness.lua")
    bundle.create_manifest(root)


class SpecTests(unittest.TestCase):
    def test_canonical_json_and_hash(self):
        value = base_spec()
        self.assertEqual(spec.canonical_json({"b": 2, "a": 1}), b'{"a":1,"b":2}')
        self.assertEqual(len(spec.canonical_hash(value)), 64)
        self.assertEqual(spec.canonical_hash(value), spec.canonical_hash(dict(reversed(list(value.items())))))

    def test_manifest_loading_and_repair_hash(self):
        manifest = spec.load_manifest(ROOT / "workloads/robot-safe-stop/workload.witness.json")
        self.assertEqual(len(manifest["experiments"]), 8)
        self.assertEqual(spec.canonical_hash(manifest["experiments"]["crash1"]["spec"]),
                         spec.canonical_hash(manifest["experiments"]["safe1"]["spec"]))

    def test_invalid_spec_values(self):
        for key, value in (("actor", "bad;id"), ("occurrence", 0), ("operation", "arbitrary"),
                           ("pulse_count", True), ("workload", "../escape")):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    spec.validate_spec(base_spec(**{key: value}))
        with self.assertRaises(ValueError):
            spec.validate_spec(base_spec(unknown=1))

    def test_safe_paths(self):
        for value in ("../x", "/etc/passwd", "a/../b", "a\\b", "", "a//b"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    spec.safe_relative_path(value)


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = approval.ApprovalStore(Path(self.temp.name) / "approval.json")
        self.spec = base_spec()
        self.hash = spec.canonical_hash(self.spec)

    def tearDown(self):
        self.temp.cleanup()

    def test_issue_consume_and_redact(self):
        issued = self.store.issue(self.spec, self.hash, scopes=["run:crash1"], now=100)
        self.assertNotIn("approval_token", json.loads(approval.approval_log_entry(issued)))
        self.assertEqual(self.store.consume(self.spec, self.hash, issued["approval_token"], "run:crash1", now=101), self.hash)
        with self.assertRaisesRegex(ValueError, "reused"):
            self.store.consume(self.spec, self.hash, issued["approval_token"], "run:crash1", now=101)

    def test_wrong_hash_and_forged_token(self):
        with self.assertRaises(ValueError):
            self.store.issue(self.spec, "0" * 64)
        issued = self.store.issue(self.spec, self.hash, scopes=["run:crash1"], now=100)
        with self.assertRaises(ValueError):
            self.store.consume(self.spec, self.hash, "A" * 43, "run:crash1", now=100)
        with self.assertRaises(ValueError):
            self.store.consume(base_spec(occurrence=2), self.hash, issued["approval_token"], "run:crash1", now=100)

    def test_expiry_and_scope(self):
        issued = self.store.issue(self.spec, self.hash, scopes=["apply_patch"], now=100, ttl_seconds=5)
        with self.assertRaises(ValueError):
            self.store.consume(self.spec, self.hash, issued["approval_token"], "run:crash1", now=100)
        with self.assertRaises(ValueError):
            self.store.consume(self.spec, self.hash, issued["approval_token"], "apply_patch", now=105)

    def test_receipt_permissions_and_public_form(self):
        self.store.issue(self.spec, self.hash, now=100)
        self.assertEqual(stat.S_IMODE(self.store.path.stat().st_mode), 0o600)
        public = self.store.public_receipt()
        self.assertNotIn("token_sha256", public)
        self.assertFalse(public["token_packaged"])


class IndexPlannerTests(unittest.TestCase):
    def test_generic_indexes(self):
        robot = index.index_workspace(ROOT / "workloads/robot-safe-stop")
        vault = index.index_workspace(ROOT / "workloads/vault-resmgr")
        sensor = index.index_workspace(ROOT / "examples/sensor_echo", secpol="secure")
        self.assertEqual(robot["mode"], "SUPPORTED")
        self.assertTrue(any(site["function"] == "dispatch_block" for site in vault["receive_sites"]))
        self.assertEqual(sensor["mode"], "STRUCTURAL")
        self.assertFalse(sensor["runtime_attach_claimed"])
        self.assertEqual([item["value"] for item in sensor["capability_gate"]["required"].values()], [64, 65])
        self.assertTrue(vault["timer_timeout_before_read"])

    def test_capability_proof_changes_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            proof = Path(temp) / "proof.json"
            proof.write_text(json.dumps({name: {"granted": True, "value": data["value"]}
                                         for name, data in index.CAPABILITIES.items()}), encoding="utf-8")
            result = index.index_workspace(ROOT / "examples/sensor_echo", secpol="secure", capability_proof=proof)
            self.assertEqual(result["mode"], "SUPPORTED")

    def test_planner_is_nonmutating_and_structural(self):
        value = base_spec(operation="stall_before_reply", stall_ms=5000)
        plan = planner.build_plan(value, index_mode="STRUCTURAL")
        self.assertFalse(plan["execution_permitted"])
        self.assertFalse(plan["mutated_or_executed"])
        self.assertIn("MsgReplyv", " ".join(plan["choreography"]))
        self.assertEqual(plan["spec_hash"], spec.canonical_hash(value))


class KevTests(unittest.TestCase):
    def test_offsets_labels_and_digest(self):
        parsed = kev.scan_bytes(capture_bytes())
        self.assertEqual(parsed["control_dropped"], 0)
        witness = kev.select_witness(parsed["records"], "kill_after_receive", 1234)
        self.assertEqual(witness["label"], "KER_CALL:SIGNAL_KILL")
        self.assertEqual(witness["offset"], parsed["header"]["events_offset"])
        self.assertEqual(bytes.fromhex(witness["hex16"]), capture_bytes()[witness["offset"]:witness["offset"] + 16])
        self.assertEqual(kev.COMM_NAMES[7], "SPULSE_UN")

    def test_zero_drop_gate(self):
        parsed = kev.scan_bytes(capture_bytes(dropped=True))
        self.assertEqual(parsed["control_dropped"], 1)

    def test_independent_capture_verification(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.kev"
            path.write_bytes(capture_bytes())
            record = {"run": "sample", "spec": base_spec(), "server_pid": 1234}
            result = kev.verify_capture(path, record, sdp_env="unused",
                                        traceprinter=lambda *args: ["SIGNAL_KILL/26 pid:1234 signo:9"])
            self.assertTrue(result["od_match"])
            self.assertTrue(result["traceprinter_match"])

    def test_gzip_and_bad_header(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.kev"
            path.write_bytes(capture_bytes())
            packed = kev.gzip_deterministic(path)
            self.assertEqual(kev.read_capture(packed), capture_bytes())
            with self.assertRaises(ValueError):
                kev.parse_header(b"not a capture" * 20)


class CoreTests(unittest.TestCase):
    def test_pie_math(self):
        result = core_cite.pie_file_vma(0x70001048, 0x48, 0x1000)
        self.assertEqual(result["load_base"], 0x70000000)
        self.assertEqual(result["file_vma"], 0x1048)
        with self.assertRaises(ValueError):
            core_cite.pie_file_vma(0x1000, 0x2000, 0)

    def test_gdb_and_nm_parsing(self):
        text = "#0  0x0000007000001048 in main () at actuator_ctl.c:64\nrip 0x70001048 <main+72>\nrax 0x0\n$1 = 11\n"
        frame = core_cite.parse_gdb_frame(text)
        self.assertEqual(frame["source"], "actuator_ctl.c:64")
        self.assertEqual(frame["signal"], 11)
        self.assertEqual(core_cite.parse_nm("0000000000001000 T main\n"), 0x1000)

    def test_fake_offline_toolchain(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            gdb = root / "gdb"
            nm = root / "nm"
            a2l = root / "addr2line"
            gdb.write_text("#!/bin/sh\nprintf '#0  0x0000007000001048 in main () at actuator_ctl.c:64\\nrip 0x70001048 <main+72>\\nrax 0x0\\n$1 = 11\\n'\n", encoding="utf-8")
            nm.write_text("#!/bin/sh\nprintf '0000000000001000 T main\\n'\n", encoding="utf-8")
            a2l.write_text("#!/bin/sh\nprintf 'main\\nactuator_ctl.c:64\\n'\n", encoding="utf-8")
            for tool in (gdb, nm, a2l):
                tool.chmod(0o755)
            core = root / "crash1.core"
            core.write_bytes(b"core")
            binary = root / "actuator_ctl"
            binary.write_bytes(b"elf")
            frame = core_cite.cite_core(core, binary, root / "out", gdb=str(gdb),
                                        addr2line=str(a2l), nm=str(nm))
            self.assertTrue(frame["verified"])
            self.assertEqual(frame["addr2line"]["file_vma"], "0x1048")


class PacketCardBundleTests(unittest.TestCase):
    def test_pcapng_round_trip_and_corruption(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = capture_bytes()
            (root / "sample.kev.gz").write_bytes(gzip.compress(raw, mtime=0))
            parsed = kev.scan_bytes(raw)
            witness = kev.select_witness(parsed["records"], "kill_after_receive", 1234)
            record = {"run": "sample", "capture_file": "sample.kev.gz", "offset": witness["offset"],
                      "hex16": witness["hex16"], "record_sha256": witness["record_sha256"],
                      "traceprinter_match": True, "od_match": True}
            output = pcapng.write_pcapng([record], root / "witness.pcapng")
            result = pcapng.validate_pcapng(output, [record], root)
            self.assertEqual(result["version"], "1.0")
            self.assertEqual(result["byte_exact_records"], 1)
            damaged = bytearray(output.read_bytes())
            damaged[-1] ^= 1
            with self.assertRaises(ValueError):
                pcapng.parse_pcapng(bytes(damaged))

    def test_svg_png_and_complete_offline_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_bundle(root)
            svg = (root / "witness_card.svg").read_text(encoding="utf-8")
            document = ET.fromstring(svg)
            self.assertEqual(document.attrib["width"], "1800")
            self.assertNotIn("n/a", svg)
            self.assertNotIn("+0.0s", svg)
            self.assertIn("Control rcvid  41", svg)
            self.assertIn("Fault rcvid  42", svg)
            self.assertIn("PIE file VMA  0x1048", svg)
            self.assertIn("ret_site  0x70123456", svg)
            self.assertIn("dispatch_block_chid + 147 in libc.so.6", svg)
            self.assertIn("COMM:SND_PULSE_UN/7", svg)
            self.assertTrue((root / "witness_card.png").read_bytes().startswith(b"\x89PNG"))
            verified = bundle.verify_bundle(root)
            self.assertEqual(verified["captures"], 12)
            replayed = bundle.replay_bundle(root)
            self.assertEqual(len(replayed["events"]), 12)
            self.assertFalse(replayed["qemu_required"])

    def test_manifest_detects_uncovered_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.txt").write_text("a", encoding="utf-8")
            bundle.create_manifest(root)
            self.assertEqual(bundle.verify_manifest(root)["covered"], 1)
            (root / "b.txt").write_text("b", encoding="utf-8")
            with self.assertRaises(ValueError):
                bundle.verify_manifest(root)


class McpCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = WitnessServer(run_dir=Path(self.temp.name) / "run")

    def tearDown(self):
        self.server.close()
        self.temp.cleanup()

    def test_nine_tools_and_resources(self):
        result = self.server.dispatch({"method": "tools/list"})
        self.assertEqual(len(result["tools"]), 9)
        self.assertEqual({tool["name"] for tool in result["tools"]}, set(TOOLS))
        resources = self.server.dispatch({"method": "resources/list"})
        self.assertEqual(len(resources["resources"]), 2)
        read = self.server.dispatch({"method": "resources/read", "params": {"uri": "witness://experiments/current"}})
        self.assertIn("contents", read)

    def test_invalid_token_is_json_rpc_refusal(self):
        manifest = spec.load_manifest(ROOT / "workloads/robot-safe-stop/workload.witness.json")
        value = manifest["experiments"]["crash1"]["spec"]
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "witness_run", "arguments": {"manifest": "workloads/robot-safe-stop/workload.witness.json",
            "run": "crash1", "spec": value, "spec_hash": spec.canonical_hash(value), "approval_token": "A" * 43}}}
        response = self.server.response_for(request)
        self.assertEqual(response["error"]["code"], -32602)
        self.assertIn("REFUSED", response["error"]["message"])

    def test_malformed_requests(self):
        self.assertEqual(self.server.response_for([])["error"]["code"], -32600)
        self.assertEqual(self.server.response_for({"jsonrpc": "2.0", "id": True})["error"]["code"], -32600)
        self.assertEqual(self.server.response_for({"jsonrpc": "2.0", "id": 2, "method": "absent"})["error"]["code"], -32601)

    def test_session_redaction(self):
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "witness_run", "arguments": {"approval_token": "A" * 43}}}
        self.server.log("request", request)
        self.server.session.flush()
        self.assertNotIn("A" * 43, self.server.session_path.read_text(encoding="utf-8"))

    def test_plan_tool_and_structural_sensor(self):
        result = self.server.plan({"manifest": "examples/sensor_echo/workload.witness.json", "run": "structural1"})
        self.assertEqual(result["index_mode"], "STRUCTURAL")
        self.assertFalse(result["execution_permitted"])

    def test_cli_parser_and_missing_hash(self):
        parser = build_parser()
        for command in ("probe", "index", "plan", "approve", "run", "observe", "diff", "export", "verify", "replay", "card", "mcp-serve"):
            self.assertIn(command, parser._subparsers._group_actions[0].choices)
        with self.assertRaises(SystemExit):
            parser.parse_args(["approve", "--spec", "x", "--out", "y", "--scope", "run:crash1"])
        self.assertEqual(cli_main(["approve", "--spec", "/dev/null", "--spec-hash", "0" * 64,
                                   "--out", str(Path(self.temp.name) / "a.json"), "--scope", "run:crash1"]), 2)


class SchedulerAbiTests(unittest.TestCase):
    def setUp(self):
        self.planner = (ROOT / "workloads/robot-safe-stop/planner_srv.c").read_text(encoding="utf-8")

    def test_scheduler_is_configured_before_name_attachment(self):
        self.assertLess(self.planner.index("sched_setscheduler(0, SCHED_SPORADIC"),
                        self.planner.index("name_attach("))

    def test_scheduler_targets_current_process(self):
        self.assertIn("sched_setscheduler(0, SCHED_SPORADIC, &param)", self.planner)
        self.assertIn("sched_getscheduler(0)", self.planner)

    def test_sporadic_parameters_are_complete(self):
        for field in ("sched_priority", "sched_ss_low_priority", "sched_ss_max_repl",
                      "sched_ss_repl_period.tv_sec", "sched_ss_repl_period.tv_nsec",
                      "sched_ss_init_budget.tv_sec", "sched_ss_init_budget.tv_nsec"):
            with self.subTest(field=field):
                self.assertIn(f"param.{field}", self.planner)

    def test_effective_policy_mismatch_fails_closed(self):
        check = self.planner.index("if (scheduler != SCHED_SPORADIC)")
        self.assertIn("return EXIT_FAILURE;", self.planner[check:check + 500])

    def test_success_log_means_verified_sporadic(self):
        self.assertIn("PLANNER_SCHED policy=%d sporadic=1", self.planner)
        self.assertNotIn("sporadic=%d", self.planner)

    def test_pulse_assertions_cover_robot_and_vault(self):
        for name in ("workloads/robot-safe-stop/planner_srv.c",
                     "workloads/vault-resmgr/vault_service.c"):
            with self.subTest(name=name):
                self.assertIn("_Static_assert(sizeof(struct _pulse) == 24",
                              (ROOT / name).read_text(encoding="utf-8"))

    def test_pulse_assertions_cover_sensor_pair(self):
        for name in ("examples/sensor_echo/sensor_echo.c",
                     "examples/sensor_echo/sensor_client.c"):
            with self.subTest(name=name):
                self.assertIn("_Static_assert(sizeof(struct _pulse) == 24",
                              (ROOT / name).read_text(encoding="utf-8"))

    def test_image_builder_uses_clean_qnx_system_path(self):
        source = (ROOT / "scripts/build_qemu_image.sh").read_text(encoding="utf-8")
        assignment = 'export PATH="$qnx_root/host/common/bin:$qnx_root/host/linux/x86_64/usr/bin:/usr/bin:/bin"'
        self.assertIn(assignment, source)
        self.assertLess(source.index(assignment), source.index("mkqnximage --clean"))


class SpecEdgeTests(unittest.TestCase):
    def test_spec_rejects_non_object(self):
        for value in (None, [], "spec", 1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    spec.validate_spec(value)

    def test_spec_rejects_boolean_version(self):
        with self.assertRaises(ValueError):
            spec.validate_spec(base_spec(version=True))

    def test_spec_rejects_unknown_boundary(self):
        with self.assertRaises(ValueError):
            spec.validate_spec(base_spec(boundary="MsgSend"))

    def test_stall_requires_positive_delay(self):
        with self.assertRaises(ValueError):
            spec.validate_spec(base_spec(operation="stall_before_reply"))

    def test_kill_rejects_stall_delay(self):
        with self.assertRaises(ValueError):
            spec.validate_spec(base_spec(stall_ms=100))

    def test_dispatch_rejects_kernel_actor(self):
        with self.assertRaises(ValueError):
            spec.validate_spec(base_spec(boundary="dispatch_block", actor="procnto"))

    def test_canonical_json_rejects_nan(self):
        with self.assertRaises(ValueError):
            spec.canonical_json({"value": float("nan")})

    def test_safe_path_suffix_is_enforced(self):
        self.assertEqual(spec.safe_relative_path("manifest.json", suffixes=(".json",)), "manifest.json")
        with self.assertRaises(ValueError):
            spec.safe_relative_path("manifest.txt", suffixes=(".json",))

    def test_run_name_canonical_alphabet(self):
        self.assertEqual(spec.validate_run_name("run_1"), "run_1")
        with self.assertRaises(ValueError):
            spec.validate_run_name("Run_1")

    def test_absent_experiment_is_clean_error(self):
        manifest = spec.load_manifest(ROOT / "workloads/robot-safe-stop/workload.witness.json")
        with self.assertRaisesRegex(ValueError, "absent"):
            spec.experiment_from_manifest(manifest, "absent")


class ApprovalEdgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = approval.ApprovalStore(Path(self.temp.name) / "approval.json")
        self.value = base_spec()
        self.digest = spec.canonical_hash(self.value)

    def tearDown(self):
        self.temp.cleanup()

    def test_tokens_are_unique(self):
        first = self.store.issue(self.value, self.digest, now=100)
        second = self.store.issue(self.value, self.digest, now=100)
        self.assertNotEqual(first["approval_token"], second["approval_token"])
        self.assertNotEqual(first["receipt_id"], second["receipt_id"])

    def test_ttl_bounds_are_enforced(self):
        for ttl in (0, -1, 3601, True, 1.5):
            with self.subTest(ttl=ttl):
                with self.assertRaises(ValueError):
                    self.store.issue(self.value, self.digest, ttl_seconds=ttl)

    def test_empty_scope_is_rejected(self):
        with self.assertRaises(ValueError):
            self.store.issue(self.value, self.digest, scopes=[])

    def test_invalid_scope_is_rejected(self):
        for scope in ("run:", "run:UPPER", "export", "", None):
            with self.subTest(scope=scope):
                with self.assertRaises(ValueError):
                    approval.validate_scope(scope)

    def test_consume_at_expiry_is_rejected(self):
        issued = self.store.issue(self.value, self.digest, scopes=["run:crash1"], now=100, ttl_seconds=1)
        with self.assertRaisesRegex(ValueError, "REFUSED"):
            self.store.consume(self.value, self.digest, issued["approval_token"], "run:crash1", now=101)

    def test_receipt_file_contains_only_token_digest(self):
        issued = self.store.issue(self.value, self.digest)
        stored = self.store.path.read_text(encoding="utf-8")
        self.assertNotIn(issued["approval_token"], stored)
        self.assertIn(hashlib.sha256(issued["approval_token"].encode("ascii")).hexdigest(), stored)


class KevEdgeTests(unittest.TestCase):
    def test_verify_gzip_capture_uses_decompressed_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            raw = capture_bytes()
            path = Path(temp) / "sample.kev.gz"
            path.write_bytes(gzip.compress(raw, mtime=0))
            record = {"run": "sample", "spec": base_spec(), "server_pid": 1234}

            def traceprinter(trace_path, *args):
                self.assertEqual(Path(trace_path).read_bytes(), raw)
                self.assertEqual(Path(trace_path).suffix, ".kev")
                return ["SIGNAL_KILL/26 pid:1234 signo:9"]

            result = kev.verify_capture(path, record, sdp_env="unused", traceprinter=traceprinter)
            self.assertEqual(result["file"], "sample.kev")
            self.assertEqual(result["capture_file"], "sample.kev.gz")
            self.assertTrue(result["od_match"])

    def test_verify_raw_capture_preserves_file_name(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "plain.kev"
            path.write_bytes(capture_bytes())
            record = {"run": "plain", "spec": base_spec(), "server_pid": 1234}
            result = kev.verify_capture(path, record, sdp_env="unused",
                                        traceprinter=lambda *args: ["SIGNAL_KILL/26 pid:1234 signo:9"])
            self.assertEqual(result["file"], "plain.kev")
            self.assertEqual(result["capture_file"], "plain.kev")

    def test_verify_rejects_dropped_capture(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dropped.kev"
            path.write_bytes(capture_bytes(dropped=True))
            record = {"run": "dropped", "spec": base_spec(), "server_pid": 1234}
            with self.assertRaisesRegex(ValueError, "DROPPED"):
                kev.verify_capture(path, record, sdp_env="unused", traceprinter=lambda *args: ["unused"])

    def test_verify_rejects_missing_traceprinter_line(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "missing.kev"
            path.write_bytes(capture_bytes())
            record = {"run": "missing", "spec": base_spec(), "server_pid": 1234}
            with self.assertRaisesRegex(ValueError, "traceprinter=False"):
                kev.verify_capture(path, record, sdp_env="unused", traceprinter=lambda *args: [])

    def test_big_endian_header_is_explicit(self):
        raw = (b"TRACE_HEADER_BEGIN::\nTRACE_SYSPAGE_LEN::0\n"
               b"TRACE_CYCLES_PER_SEC::1000000000\nTRACE_LITTLE_ENDIAN::FALSE\n"
               b"TRACE_HEADER_END::" + bytes(16))
        self.assertFalse(kev.parse_header(raw)["little_endian"])

    def test_trailing_bytes_are_reported(self):
        parsed = kev.scan_bytes(capture_bytes() + b"abc")
        self.assertEqual(parsed["trailing_bytes"], 3)

    def test_wrong_server_pid_has_no_witness(self):
        parsed = kev.scan_bytes(capture_bytes())
        with self.assertRaisesRegex(ValueError, "no witness"):
            kev.select_witness(parsed["records"], "kill_after_receive", 9999)

    def test_deterministic_gzip_repeat(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "sample.kev"
            source.write_bytes(capture_bytes())
            first = kev.gzip_deterministic(source, Path(temp) / "one.gz")
            second = kev.gzip_deterministic(source, Path(temp) / "two.gz")
            self.assertEqual(first.read_bytes(), second.read_bytes())


class PacketEdgeTests(unittest.TestCase):
    def record(self):
        raw = bytes(range(16))
        return {"run": "sample", "hex16": raw.hex(), "record_sha256": hashlib.sha256(raw).hexdigest(),
                "traceprinter_match": True, "od_match": True}

    def test_empty_witness_export_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                pcapng.write_pcapng([], Path(temp) / "empty.pcapng")

    def test_unverified_witness_export_is_rejected(self):
        record = self.record()
        record["od_match"] = False
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "independently verified"):
                pcapng.write_pcapng([record], Path(temp) / "bad.pcapng")

    def test_invalid_witness_digest_is_rejected(self):
        record = self.record()
        record["record_sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "digest"):
                pcapng.write_pcapng([record], Path(temp) / "bad.pcapng")

    def test_unaligned_block_is_rejected(self):
        with self.assertRaises(ValueError):
            pcapng.block(pcapng.EPB, b"x")

    def test_empty_packet_input_is_rejected(self):
        with self.assertRaises(ValueError):
            pcapng.parse_pcapng(b"")


class McpRobustnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = WitnessServer(run_dir=Path(self.temp.name) / "run")
        self.manifest_path = "workloads/robot-safe-stop/workload.witness.json"
        self.manifest = spec.load_manifest(ROOT / self.manifest_path)
        self.value = self.manifest["experiments"]["crash1"]["spec"]
        self.digest = spec.canonical_hash(self.value)

    def tearDown(self):
        self.server.close()
        self.temp.cleanup()

    def request(self, name, arguments):
        return {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}

    def mutation(self, scope, sandbox=None):
        issued = self.server.approvals.issue(self.value, self.digest, scopes=[scope])
        value = {"manifest": self.manifest_path, "run": "crash1", "spec": self.value,
                 "spec_hash": self.digest, "approval_token": issued["approval_token"]}
        if sandbox is not None:
            value["sandbox"] = sandbox
        return value

    def test_unknown_keys_rejected_for_every_tool(self):
        for name in TOOLS:
            with self.subTest(name=name):
                response = self.server.response_for(self.request(name, {"patched": "safe1"}))
                self.assertEqual(response["error"]["code"], -32602)
                self.assertIn("unknown", response["error"]["message"])

    def test_missing_required_keys_are_rejected_before_dispatch(self):
        for name, definition in TOOLS.items():
            if not definition["inputSchema"].get("required"):
                continue
            with self.subTest(name=name):
                response = self.server.response_for(self.request(name, {}))
                self.assertEqual(response["error"]["code"], -32602)
                self.assertIn("missing", response["error"]["message"])

    def test_non_object_arguments_are_rejected(self):
        response = self.server.response_for(self.request("witness_diff", []))
        self.assertEqual(response["error"]["code"], -32602)

    def test_unknown_tool_is_invalid_params(self):
        response = self.server.response_for(self.request("witness_absent", {}))
        self.assertEqual(response["error"]["code"], -32602)

    def test_diff_type_confusion_is_clean_error(self):
        response = self.server.response_for(self.request("witness_diff", {"baseline": [], "repaired": "safe1"}))
        self.assertEqual(response["error"]["code"], -32602)

    def test_internal_exception_returns_internal_error(self):
        with mock.patch.object(self.server, "probe", side_effect=TypeError(str(Path(self.temp.name) / "secret"))):
            response = self.server.response_for(self.request("witness_probe", {}))
        self.assertEqual(response["error"]["code"], -32603)
        self.assertEqual(response["error"]["message"], "Internal server error")
        self.assertNotIn(self.temp.name, response["error"]["message"])

    def test_observe_missing_report_hides_absolute_path(self):
        response = self.server.response_for(self.request("witness_observe", {}))
        self.assertEqual(response["error"]["code"], -32602)
        self.assertNotIn(self.temp.name, response["error"]["message"])

    def test_observe_rejects_boolean_cursor(self):
        response = self.server.response_for(self.request("witness_observe", {"cursor": True}))
        self.assertEqual(response["error"]["code"], -32602)

    def test_observe_rejects_limit_above_maximum(self):
        response = self.server.response_for(self.request("witness_observe", {"limit": 101}))
        self.assertEqual(response["error"]["code"], -32602)

    def test_apply_patch_rejects_traversal_sandbox(self):
        response = self.server.response_for(self.request(
            "witness_apply_patch", self.mutation("apply_patch", "../escape")))
        self.assertEqual(response["error"]["code"], -32602)

    def test_rebuild_requires_patched_source(self):
        response = self.server.response_for(self.request(
            "witness_rebuild_upload", self.mutation("rebuild_upload", "empty")))
        self.assertEqual(response["error"]["code"], -32602)
        self.assertIn("apply the reviewed patch", response["error"]["message"])

    def test_diff_missing_records_hides_paths(self):
        response = self.server.response_for(self.request(
            "witness_diff", {"baseline": "crash1", "repaired": "safe1"}))
        self.assertEqual(response["error"]["code"], -32602)
        self.assertNotIn(self.temp.name, response["error"]["message"])

    def test_unknown_resource_hides_requested_input(self):
        response = self.server.response_for({"jsonrpc": "2.0", "id": 8, "method": "resources/read",
                                             "params": {"uri": "witness://absent/private"}})
        self.assertEqual(response["error"]["code"], -32602)
        self.assertNotIn("private", response["error"]["message"])

    def test_patch_dry_run_failure_is_clean_and_redacted(self):
        arguments = self.mutation("apply_patch", "work/repair")
        failure = subprocess.CompletedProcess([], 1, stdout=f"failed at {self.server.run}")
        with mock.patch("qnx_witness.mcp_server.subprocess.run", return_value=failure):
            response = self.server.response_for(self.request("witness_apply_patch", arguments))
        self.assertEqual(response["error"]["code"], -32602)
        self.assertNotIn(str(self.server.run), response["error"]["message"])
        self.assertIn("<run>", response["error"]["message"])

    def test_patch_uses_manifest_target_and_oracle(self):
        source = ROOT / "workloads/robot-safe-stop/actuator_ctl.c"
        before = hashlib.sha256(source.read_bytes()).hexdigest()
        result = self.server.apply_patch(self.mutation("apply_patch", "work/repair"))
        output = self.server.run / "work/repair" / self.manifest["patch_target"]
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn(self.manifest["patch_oracle"], output.read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)

    def test_diff_rejects_mismatched_spec(self):
        make_bundle(self.server.run)
        safe_path = self.server.run / "safe1.witness.json"
        safe = bundle.load_json(safe_path)
        safe["spec"]["occurrence"] = 2
        bundle.write_json(safe_path, safe)
        bundle.write_json(self.server.run / "logs/mcp_rebuild_upload.json", {"verdict": "PASS"})
        with self.assertRaisesRegex(ValueError, "identical-spec"):
            self.server.make_diff("crash1", "safe1")

    def test_diff_reads_manifest_explanations(self):
        make_bundle(self.server.run)
        bundle.write_json(self.server.run / "logs/mcp_rebuild_upload.json", {"verdict": "PASS"})
        result = self.server.make_diff("crash1", "safe1")
        self.assertEqual(result["organic_bug"], self.manifest["organic_bug"])
        self.assertEqual(result["reviewed_patch"], self.manifest["reviewed_patch"])

    def test_invalid_call_does_not_stop_subsequent_list(self):
        rejected = self.server.response_for(self.request("witness_diff", {"baseline": "crash1", "patched": "safe1"}))
        self.assertEqual(rejected["error"]["code"], -32602)
        response = self.server.response_for({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        self.assertEqual(len(response["result"]["tools"]), 9)


class McpPromptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = WitnessServer(run_dir=Path(self.temp.name) / "run")

    def tearDown(self):
        self.server.close()
        self.temp.cleanup()

    def call(self, method, params):
        return self.server.response_for({"jsonrpc": "2.0", "id": 3, "method": method, "params": params})

    def test_initialize_advertises_prompts(self):
        result = self.server.dispatch({"method": "initialize"})
        self.assertIn("prompts", result["capabilities"])

    def test_prompts_list(self):
        prompts = self.server.dispatch({"method": "prompts/list"})["prompts"]
        self.assertEqual({p["name"] for p in prompts},
                         {"audit_ipc_boundary", "repair_ipc_crash", "assess_secpol_structural"})
        for prompt in prompts:
            self.assertTrue(all(arg["required"] for arg in prompt["arguments"]))

    def test_prompt_get_renders_and_references_real_tools(self):
        response = self.call("prompts/get", {"name": "repair_ipc_crash", "arguments": {
            "manifest": "workloads/robot-safe-stop/workload.witness.json",
            "baseline": "crash1", "repaired": "safe1"}})
        text = response["result"]["messages"][0]["content"]["text"]
        self.assertIn("crash1", text)
        for tool in ("witness_run", "witness_apply_patch", "witness_rebuild_upload", "witness_diff"):
            self.assertIn(tool, text)
            self.assertIn(tool, TOOLS)

    def test_prompt_rejects_injection_and_unknown(self):
        bad = [("audit_ipc_boundary", {"workspace": "../x", "run": "crash1"}),
               ("audit_ipc_boundary", {"workspace": "a", "run": "x;rm"}),
               ("audit_ipc_boundary", {"workspace": "a"}),
               ("assess_secpol_structural", {"workspace": "a", "extra": 1}),
               ("absent", {})]
        for name, arguments in bad:
            with self.subTest(name=name, arguments=arguments):
                self.assertEqual(self.call("prompts/get", {"name": name, "arguments": arguments})
                                 ["error"]["code"], -32602)


class AgentPackagingTests(unittest.TestCase):
    def test_skill_frontmatter(self):
        text = (ROOT / "skills/qnx-witness/SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\nname: qnx-witness\ndescription: "))
        description = text.split("description: ", 1)[1].split("\n", 1)[0]
        self.assertLess(len(description), 1024)
        self.assertLess(len(text.splitlines()), 500)

    def test_mcp_json_points_at_wrapper(self):
        config = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
        command = config["mcpServers"]["qnx-witness"]["command"]
        self.assertTrue((ROOT / command).is_file())

    def test_codelab_metadata_header(self):
        lines = (ROOT / "codelab/qnx-witness.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "id: qnx-witness")
        self.assertIn("tags: advanced", lines[:12])


class CliWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"WIT_RUN": str(Path(self.temp.name) / "run")}):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = cli_main(arguments)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_index_accepts_positional_workspace(self):
        status, output, _ = self.invoke(["index", "examples/sensor_echo", "--secpol=secure"])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["mode"], "STRUCTURAL")

    def test_index_accepts_workspace_option(self):
        status, output, _ = self.invoke(["index", "--workspace", "examples/sensor_echo", "--secpol=secure"])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output)["mode"], "STRUCTURAL")

    def test_index_requires_workspace(self):
        status, _, error = self.invoke(["index"])
        self.assertEqual(status, 2)
        self.assertIn("requires", error)

    def test_index_rejects_conflicting_workspace_forms(self):
        status, _, error = self.invoke(["index", "examples/sensor_echo", "--workspace",
                                        "workloads/robot-safe-stop"])
        self.assertEqual(status, 2)
        self.assertIn("twice", error)


class PackagingSanitizeTests(unittest.TestCase):
    def test_svg_path_scrubbing_preserves_xml(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            svg = root / "card.svg"
            svg.write_text(f'<svg xmlns="http://www.w3.org/2000/svg"><text>{root}/build/server</text></svg>',
                           encoding="utf-8")
            sanitize_file(svg, root)
            ET.fromstring(svg.read_text(encoding="utf-8"))
            self.assertIn("&lt;scratch&gt;/build/server", svg.read_text(encoding="utf-8"))
            self.assertNotIn(str(root), svg.read_text(encoding="utf-8"))


class ReplayIdentityTests(unittest.TestCase):
    def test_replay_renders_existing_svg_without_changing_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_bundle(root)
            before = bundle.sha256_file(root / "SHA256SUMS")
            result = bundle.replay_bundle(root)
            self.assertTrue(result["png_identity"]["byte_identical"])
            self.assertEqual(bundle.sha256_file(root / "SHA256SUMS"), before)
            self.assertEqual(bundle.verify_manifest(root)["uncovered"], [])

    def test_replay_detects_changed_png_despite_new_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_bundle(root)
            png = root / "witness_card.png"
            damaged = bytearray(png.read_bytes())
            damaged[-1] ^= 1
            png.write_bytes(damaged)
            bundle.create_manifest(root)
            self.assertEqual(bundle.verify_bundle(root)["verdict"], "PASS")
            with self.assertRaisesRegex(ValueError, "byte-identical"):
                bundle.replay_bundle(root)


if __name__ == "__main__":
    unittest.main()
