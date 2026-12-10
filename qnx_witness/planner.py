"""Non-mutating experiment plan and debugger choreography preview."""

from __future__ import annotations

from typing import Any

from .spec import canonical_hash, validate_spec


def build_plan(spec: dict[str, Any], *, index_mode: str = "SUPPORTED") -> dict[str, Any]:
    spec = validate_spec(spec)
    if index_mode not in ("SUPPORTED", "STRUCTURAL"):
        raise ValueError("plan mode must be SUPPORTED or STRUCTURAL")
    common = [
        "attach to the declared server PID through pdebug",
        "capture ret_site = *(uint64_t *)$rsp at the blocked MsgReceive stub",
        "verify a call instruction ending exactly at ret_site; never assume call width",
        "return naturally and read the full signed 64-bit rcvid from $rax",
        "serve the declared control budget before switching to the experiment phase",
        "skip only pulse returns whose rcvid is zero",
    ]
    if spec["operation"] == "kill_after_receive":
        action = [
            f"stop after message occurrence {spec['occurrence']} and before any reply",
            f"issue slay -9 to the captured server PID {spec['actor']}",
            "detach immediately; do not deliver a debugger-generated signal",
            "require KER_CALL:SIGNAL_KILL/26 with d1=server_pid and d2=9",
        ]
    else:
        action = [
            f"stop after message occurrence {spec['occurrence']} and before any reply",
            "resolve MsgReply and MsgReplyv through gdb.objfiles() in attached libc.so.6",
            "filter both entry breakpoints with (long long)$rdi == captured_rcvid",
            f"hold for {spec['stall_ms']} ms, release, and detach",
            "require COMM:SND_PULSE_UN/7 with d2=server_pid; verify MsgReply or MsgReplyv",
        ]
    executable = index_mode == "SUPPORTED"
    return {
        "schema": "qnx-witness-plan-v1",
        "experiment_spec": spec,
        "spec_hash": canonical_hash(spec),
        "index_mode": index_mode,
        "execution_permitted": executable,
        "fail_closed": not executable,
        "choreography": common + action,
        "oracle": {
            "id": spec["oracle_id"],
            "source": "runtime exit status, console markers, core, and kernel trace",
            "generated_prose_used": False,
        },
        "mutated_or_executed": False,
    }
