from __future__ import annotations

import json
import os
import random
import select
import subprocess
import tempfile
import unittest
from pathlib import Path

from qnx_witness.approval import redact
from qnx_witness.card import wrap_text
from qnx_witness.kev import parse_header, scan_bytes
from qnx_witness.mcp_server import TOOLS, WitnessServer
from qnx_witness.oracle import evaluate_oracle
from qnx_witness.pcapng import parse_pcapng
from qnx_witness.spec import canonical_hash, safe_relative_path, validate_run_name, validate_spec

ROOT = Path(__file__).resolve().parent.parent


def sample_spec():
    return {"version": 1, "workload": "workloads/robot-safe-stop", "actor": "planner_srv",
            "operation": "kill_after_receive", "boundary": "MsgReceive", "occurrence": 1,
            "oracle_id": "ipc-server-loss", "watchdog_reply_ms": 3000,
            "control_messages": 1, "pulse_count": 3}


class BinaryFuzzTests(unittest.TestCase):
    def test_random_kev_bytes_fail_cleanly(self):
        rng = random.Random(0x51F7)
        for length in list(range(64)) + [127, 1024, 4096]:
            for _ in range(4):
                data = rng.randbytes(length)
                with self.subTest(length=length):
                    with self.assertRaises(ValueError):
                        scan_bytes(data)

    def test_corrupt_header_never_guesses_layout(self):
        rng = random.Random(991)
        base = (b"TRACE_HEADER_BEGIN::\nTRACE_SYSPAGE_LEN::0\n"
                b"TRACE_CYCLES_PER_SEC::1000000000\nTRACE_LITTLE_ENDIAN::TRUE\nTRACE_HEADER_END::" + bytes(64))
        for _ in range(200):
            data = bytearray(base)
            for _ in range(rng.randrange(1, 6)):
                data[rng.randrange(len(data))] ^= rng.randrange(1, 256)
            with self.subTest():
                try:
                    result = scan_bytes(bytes(data))
                    self.assertIsInstance(result["records"], list)
                except ValueError:
                    pass

    def test_pcapng_random_and_truncated(self):
        rng = random.Random(712)
        for length in range(128):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    parse_pcapng(rng.randbytes(length))


class InputFuzzTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = WitnessServer(run_dir=Path(self.temp.name) / "run")

    def tearDown(self):
        self.server.close()
        self.temp.cleanup()

    def test_malformed_json_rpc_shapes(self):
        rng = random.Random(441)
        atoms = [None, True, False, -1, 0, 1.5, "", "tools/call", "absent", [], {}, [1, 2]]
        for _ in range(400):
            request = {"jsonrpc": rng.choice(["2.0", "1.0", None]),
                       "id": rng.choice(atoms), "method": rng.choice(atoms),
                       "params": rng.choice(atoms)}
            if rng.random() < 0.3:
                request = rng.choice(atoms)
            with self.subTest(request=request):
                response = self.server.response_for(request)
                if response is not None:
                    self.assertEqual(response["jsonrpc"], "2.0")
                    self.assertIn("error", response)

    def test_traversal_and_injection_negatives(self):
        attacks = ["../secret", "/etc/passwd", "a/../../b", "a\\b", "a;b", "$(id)", "x y",
                   "x\ny", "x\x00y", ".", "./a", "a//b"]
        for attack in attacks:
            with self.subTest(attack=attack):
                with self.assertRaises(ValueError):
                    safe_relative_path(attack)
        for name in ("bad;slay", "x y", "../run", "UPPER", "a" * 100, ""):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_run_name(name)

    def test_spec_mutation_and_type_confusion(self):
        rng = random.Random(12)
        keys = ["actor", "operation", "occurrence", "watchdog_reply_ms", "pulse_count", "workload"]
        atoms = [None, True, [], {}, -1, 0, 2 ** 63, "bad;id", "../x", "kill_after_receive"]
        for _ in range(300):
            value = sample_spec()
            value[rng.choice(keys)] = rng.choice(atoms)
            with self.subTest(value=value):
                try:
                    clean = validate_spec(value)
                    self.assertEqual(canonical_hash(clean), canonical_hash(value))
                except ValueError:
                    pass

    def test_long_svg_text_is_bounded_and_escaped_at_render(self):
        lines = wrap_text("<&\"'" * 500, 48, max_lines=8)
        self.assertLessEqual(len(lines), 8)
        self.assertTrue(all(len(line) <= 48 for line in lines))
        with self.assertRaises(ValueError):
            wrap_text("x" * 20000, 48)

    def test_token_redaction_at_any_depth(self):
        token = "A" * 43
        value = {"a": [{"approval_token": token}, {"token": token}], "other": "ok"}
        encoded = json.dumps(redact(value))
        self.assertNotIn(token, encoded)
        self.assertIn("ok", encoded)

    def test_oracle_ignores_binary_path_strings(self):
        record = {"spec": sample_spec(), "control": {"exit": 0}, "fault_injection_valid": True,
                  "pulse_guard_holds": True, "server_alive_after": False,
                  "client_verdict": {"errno": 3, "exit": 0}}
        first = evaluate_oracle(record)
        record["client_path"] = "/unexpected/repaired-binary-name"
        second = evaluate_oracle(record)
        self.assertEqual(first, second)
        self.assertEqual(first["verdict"], "PASS")


class StdioServerFuzzTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        env = os.environ.copy()
        env.pop("LD_LIBRARY_PATH", None)
        env.update({"PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1",
                    "WIT_RUN": str(Path(self.temp.name) / "run")})
        self.proc = subprocess.Popen(["/usr/bin/python3", "-B", "-m", "qnx_witness.mcp_server"],
                                     cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1)
        self.next_id = 1

    def tearDown(self):
        if self.proc.poll() is None:
            try:
                self.request("shutdown")
                self.send_raw('{"jsonrpc":"2.0","method":"exit"}\n')
                self.proc.stdin.close()
                self.proc.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                self.proc.kill()
                self.proc.wait(timeout=10)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        self.temp.cleanup()

    def send_raw(self, value):
        self.proc.stdin.write(value)
        self.proc.stdin.flush()

    def read(self, request_id):
        ready, _, _ = select.select([self.proc.stdout], [], [], 10)
        self.assertTrue(ready, f"stdio server did not respond; exit={self.proc.poll()}")
        line = self.proc.stdout.readline()
        self.assertTrue(line, f"stdio server closed; exit={self.proc.poll()}")
        response = json.loads(line)
        self.assertEqual(response.get("id"), request_id)
        return response

    def request(self, method, params=None):
        request_id = self.next_id
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send_raw(json.dumps(message) + "\n")
        return self.read(request_id)

    def tool(self, name, arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def assert_alive(self):
        response = self.request("tools/list")
        self.assertEqual(len(response["result"]["tools"]), 9)
        self.assertIsNone(self.proc.poll())

    def test_unknown_keys_on_all_nine_tools_keep_server_alive(self):
        for name in TOOLS:
            with self.subTest(name=name):
                response = self.tool(name, {"patched": "safe1"})
                self.assertEqual(response["error"]["code"], -32602)
                self.assert_alive()

    def test_missing_required_arguments_keep_server_alive(self):
        for name, definition in TOOLS.items():
            if not definition["inputSchema"].get("required"):
                continue
            with self.subTest(name=name):
                response = self.tool(name, {})
                self.assertEqual(response["error"]["code"], -32602)
                self.assert_alive()

    def test_parse_error_then_valid_request(self):
        self.send_raw("{not json}\n")
        self.assertEqual(self.read(None)["error"]["code"], -32700)
        self.assert_alive()

    def test_deep_nesting_then_valid_request(self):
        request_id = self.next_id
        self.next_id += 1
        raw = (f'{{"jsonrpc":"2.0","id":{request_id},"method":"tools/list","params":'
               + "[" * 2000 + "0" + "]" * 2000 + "}\n")
        self.send_raw(raw)
        response = self.read(request_id)
        self.assertEqual(response["error"]["code"], -32602)
        self.assert_alive()

    def test_random_json_rpc_envelopes_never_close_server(self):
        rng = random.Random(202603)
        for _ in range(60):
            method = rng.choice(["absent", "tools/list", "initialize", None, 3, []])
            params = rng.choice([None, {}, [], "bad", {"unexpected": True}])
            response = self.request(method, params)
            self.assertEqual(response["jsonrpc"], "2.0")
            self.assertTrue("result" in response or "error" in response)
        self.assert_alive()

    def test_unknown_key_value_types_on_all_tools(self):
        values = [None, True, 0, 1.5, [], {}, {"nested": [1, 2, 3]}]
        for name, value in zip(TOOLS, values * 2):
            with self.subTest(name=name, value=value):
                response = self.tool(name, {"unknown": value})
                self.assertEqual(response["error"]["code"], -32602)
        self.assert_alive()

    def test_error_notifications_are_silent_and_server_survives(self):
        self.send_raw(json.dumps({"jsonrpc": "2.0", "method": "tools/call",
                                  "params": {"name": "witness_diff",
                                             "arguments": {"baseline": "crash1", "patched": "safe1"}}}) + "\n")
        self.assert_alive()

    def test_repeated_witness_diff_bad_key_never_kills_process(self):
        for _ in range(25):
            response = self.tool("witness_diff", {"baseline": "../x", "patched": "safe1"})
            self.assertEqual(response["error"]["code"], -32602)
        self.assert_alive()


if __name__ == "__main__":
    unittest.main()
