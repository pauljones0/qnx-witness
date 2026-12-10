from __future__ import annotations

import json
import random
import tempfile
import unittest
from pathlib import Path

from qnx_witness.approval import redact
from qnx_witness.card import wrap_text
from qnx_witness.kev import parse_header, scan_bytes
from qnx_witness.mcp_server import WitnessServer
from qnx_witness.oracle import evaluate_oracle
from qnx_witness.pcapng import parse_pcapng
from qnx_witness.spec import canonical_hash, safe_relative_path, validate_run_name, validate_spec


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


if __name__ == "__main__":
    unittest.main()
