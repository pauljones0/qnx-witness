from __future__ import annotations

import gzip
import hashlib
import json
import os
import stat
import struct
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from qnx_witness import approval, bundle, card, core_cite, index, kev, oracle, pcapng, planner, spec
from qnx_witness.cli import build_parser, main as cli_main
from qnx_witness.mcp_server import TOOLS, WitnessServer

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


if __name__ == "__main__":
    unittest.main()
