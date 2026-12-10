"""Deterministic application oracles over observed runtime evidence."""

from __future__ import annotations

from typing import Any

ORACLES = {"ipc-server-loss", "send-timeout", "actuator-safe-state",
           "resource-open-loss", "resource-read-after-stall", "kernel-evidence-only"}


def evaluate_oracle(record: dict[str, Any], expectation: str = "transport") -> dict[str, Any]:
    oracle_id = record["spec"]["oracle_id"]
    if oracle_id not in ORACLES:
        return {"verdict": "INCONCLUSIVE", "reason": "unknown oracle_id"}
    verdict = record.get("client_verdict", {})
    control_ok = record.get("control", {}).get("exit") == 0
    alive = record.get("server_alive_after")
    operation = record["spec"]["operation"]
    injection = bool(record.get("fault_injection_valid", True))
    reasons = []
    passed = False
    if oracle_id == "ipc-server-loss":
        passed = (control_ok and injection and verdict.get("errno") == 3
                  and verdict.get("exit") == 0 and alive is False
                  and record.get("pulse_guard_holds") is True)
        reasons.append("MsgSend observed ESRCH=3 after the selected server generation exited")
    elif oracle_id == "send-timeout":
        exits = verdict.get("exits", [])
        passed = (control_ok and injection and verdict.get("errno") == 260
                  and alive is True and len(exits) == 2 and 127 not in exits
                  and record.get("reply_entry", {}).get("function") == "MsgReply")
        reasons.append("the second client observed send-phase ETIMEDOUT=260 during MsgReply entry hold")
    elif oracle_id == "actuator-safe-state":
        if expectation == "defective":
            passed = (control_ok and injection and verdict.get("errno") == 3
                      and verdict.get("exit") == 139 and verdict.get("extra") == "Memory fault"
                      and alive is False)
            reasons.append("the unrepaired client reached SIGSEGV after ESRCH with no reply configuration")
            return {"verdict": "FAIL" if passed else "INCONCLUSIVE",
                    "expected_application_outcome": "FAIL", "reasons": reasons}
        if expectation == "repaired":
            passed = (control_ok and injection and verdict.get("errno") == 3
                      and verdict.get("exit") == 0 and verdict.get("extra") == "ACTUATOR_SAFE"
                      and alive is False)
            reasons.append("the repaired client entered ACTUATOR_SAFE torque=0.0 and exited zero")
        else:
            return {"verdict": "INCONCLUSIVE", "reasons": ["actuator expectation is absent"]}
    elif oracle_id == "resource-open-loss":
        passed = (control_ok and injection and verdict.get("errno") == 3
                  and alive is False and "libc" in record.get("boundary", {}).get("ret_symbol", ""))
        reasons.append("the unmodified resource manager died in libc and open observed ESRCH=3")
    elif oracle_id == "resource-read-after-stall":
        passed = (control_ok and injection and alive is True
                  and record.get("reply_entry", {}).get("function") == "MsgReplyv"
                  and (verdict.get("read_ok") is True or verdict.get("errno") == 260)
                  and verdict.get("exit") != 127 and verdict.get("wrapper_wait_exit") != 127
                  and "dispatch_block_chid + 147" in record.get("boundary", {}).get("ret_symbol", ""))
        reasons.append("the unmodified resource manager reached filtered MsgReplyv and the read completed or timed out")
    elif oracle_id == "kernel-evidence-only":
        return {"verdict": "INCONCLUSIVE", "reasons": ["structural evidence cannot prove functional safety"]}
    return {"verdict": "PASS" if passed else "FAIL",
            "expected_application_outcome": expectation, "reasons": reasons}
