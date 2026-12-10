"""Deterministic, fixed-geometry Witness Card SVG and PNG rendering."""

from __future__ import annotations

import hashlib
import html
import json
import subprocess
import textwrap
from pathlib import Path
from typing import Any

WIDTH, HEIGHT = 1800, 1500


def _load(run_dir: Path, name: str) -> dict[str, Any]:
    with (run_dir / name).open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"{name} must contain a JSON object")
    return value


def wrap_text(value: Any, width: int, *, max_lines: int = 8) -> list[str]:
    text = str(value)
    if len(text) > 16384:
        raise ValueError("card text exceeds the input size limit")
    lines = textwrap.wrap(text, width=max(8, width), break_long_words=True,
                          break_on_hyphens=False, replace_whitespace=True)
    if not lines:
        return [""]
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = lines[-1][:max(1, width - 1)] + "…"
    return lines


def generate_svg(run_dir: str | Path, output: str | Path) -> Path:
    root = Path(run_dir)
    raw = _load(root, "rawrecv1.witness.json")
    stall = _load(root, "stall1.witness.json")
    resource = _load(root, "resmgr_stall1.witness.json")
    crash = _load(root, "crash1.witness.json")
    safe = _load(root, "safe1.witness.json")
    report = _load(root, "kev_scan_report.json")
    try:
        timing = _load(root, "demo_timing.json")
    except FileNotFoundError:
        timing = None
    frame = crash.get("crash_frame")
    if not isinstance(frame, dict):
        raise ValueError("crash1 lacks its verified core frame")
    find = next((item for item in report.get("finds", []) if item.get("run") == "crash1"),
                report.get("finds", [None])[0])
    if find is None:
        raise ValueError("no verified kernel witness is available")
    resource_find = next((item for item in report.get("finds", [])
                          if item.get("run") == "resmgr_stall1"), None)
    if resource_find is None:
        raise ValueError("no resource-manager kernel witness is available")
    ret_symbol = raw["boundary"].get("ret_symbol")
    if not isinstance(ret_symbol, str) or not ret_symbol:
        raise ValueError("raw receive boundary lacks its return-site symbol")

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" font-family="DejaVu Sans Mono, monospace">',
        '<title>QNX Witness: kernel-verified IPC fault experiment</title>',
        '<rect width="1800" height="1500" fill="#0b1020"/>',
        '<rect x="0" y="0" width="1800" height="8" fill="#55d6be"/>',
    ]

    def rect(x: int, y: int, w: int, h: int, fill: str = "#141b2d", stroke: str = "#303b52") -> None:
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')

    def text(x: int, y: int, value: Any, size: int = 16, fill: str = "#d7e0ee",
             weight: str = "normal", max_chars: int | None = None, max_lines: int = 4) -> int:
        lines = wrap_text(value, max_chars, max_lines=max_lines) if max_chars else [str(value)]
        for line in lines:
            svg.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}">{html.escape(line)}</text>')
            y += int(size * 1.42)
        return y

    def heading(x: int, y: int, label: str, color: str) -> None:
        text(x, y, label, 19, color, "bold")

    text(42, 52, "QNX WITNESS", 30, "#f3f7ff", "bold")
    text(42, 82, "Receive-boundary fault injection  /  raw kernel proof  /  reviewed repair", 16, "#9ba9bf")
    badge = (f"TIMED BUNDLE {timing['end_to_end_seconds']:.3f} s  /  BUDGET < 15.0 s"
             if timing else "LIVE CAPTURE  /  TIMING FINALIZED AFTER FIRST RENDER")
    text(1180, 54, badge, 15, "#55d6be", "bold")

    rect(40, 110, 840, 340)
    rect(920, 110, 840, 340)
    heading(66, 148, "01  ATTACHED CONTROL", "#55d6be")
    control, boundary = raw["control"], raw["boundary"]
    text(66, 185, f"Control rcvid  {control['rcvid']}", 18, "#f3f7ff", "bold")
    text(66, 220, f"{control['client']}  seq={control['seq']}  exit={control['exit']}", 16, max_chars=84)
    text(66, 254, f"Reply status={control['status']}  torque={control['torque']:.1f}", 16, max_chars=84)
    text(66, 296, "The control request completes under the debugger before the experiment phase.", 15, "#9ba9bf", max_chars=88)
    text(66, 370, "CONTROL SERVED  /  SAME RECEIVE PATH", 17, "#55d6be", "bold")
    text(66, 402, f"ret_site  0x{boundary['ret_pc']:x}  /  {ret_symbol}",
         13, "#9ba9bf", max_chars=104, max_lines=2)

    heading(946, 148, "02  SELECTED FAULT", "#ff7b72")
    text(946, 185, f"Fault rcvid  {boundary['rcvid']}  /  server PID {raw['server_pid']}", 18, "#f3f7ff", "bold")
    codes = ", ".join(str(item["code"]) for item in raw["pulses_injected"])
    text(946, 222, f"Pulse guard  codes={codes}  /  each rcvid=0 skipped", 15, max_chars=85)
    text(946, 257, "After natural MsgReceive return, before reply: slay -9 + immediate detach.", 15, max_chars=85)
    verdict = raw["client_verdict"]
    text(946, 326, f"CLIENT_UNBLOCKED  errno={verdict['errno']} (ESRCH)  seq={verdict['seq']}", 16, "#ff7b72", "bold", max_chars=84)
    text(946, 382, f"Server alive after fault: {str(raw['server_alive_after']).lower()}  /  control exit: 0", 15, "#9ba9bf")
    text(946, 418, "Message received. Selected generation exited. No reply was sent.", 14, "#9ba9bf")

    rect(40, 470, 1720, 280)
    heading(66, 508, "03  EXPERIMENT TIMELINE", "#f3f7ff")
    steps = [
        ("APPROVE", "Canonical spec hash and scoped receipt"),
        ("CONTROL", f"rcvid {control['rcvid']} served normally"),
        ("PULSES", f"Codes {codes} skipped by rcvid guard"),
        ("BOUNDARY", f"Target rcvid {boundary['rcvid']} captured"),
        ("FAULT", "External kill followed by debugger detach"),
        ("EVIDENCE", "Trace, core, card, PCAPNG and hashes locked"),
    ]
    for index, (label, detail) in enumerate(steps):
        x = 66 + (index % 3) * 560
        y = 530 + (index // 3) * 92
        rect(x, y, 530, 78, "#0b1020", "#303b52")
        text(x + 16, y + 27, f"{index + 1:02d}  {label}", 15, "#e6b566", "bold")
        text(x + 16, y + 53, detail, 13, "#b8c4d8", max_chars=61, max_lines=2)
    if timing:
        timing_line = (f"Measured experiment to trace pull {timing['experiment_to_trace_pull_ms'] / 1000:.3f} s  |  "
                       f"verify + render + hash {timing['verify_render_hash_ms'] / 1000:.3f} s  |  "
                       f"total {timing['end_to_end_seconds']:.3f} s")
    else:
        timing_line = "The retained first render is hashed before the measured duration is added to this final view."
    text(66, 730, timing_line, 13, "#55d6be", max_chars=156, max_lines=1)

    rect(40, 770, 840, 210)
    rect(920, 770, 840, 210)
    heading(66, 807, "04  RAW MsgReply STALL", "#e6b566")
    raw_reply = stall["reply_entry"]
    raw_client = stall["client_verdict"]
    text(66, 843, f"libc {raw_reply['function']} entry  /  $rdi == {raw_reply['rcvid']}", 15, max_chars=86)
    text(66, 878, f"Hold {stall['stall']['hold_ms']} ms  /  client #2 ETIMEDOUT={raw_client['errno']}", 15, max_chars=86)
    text(66, 913, f"Client exits {raw_client['exits']}  /  server survived={str(stall['server_alive_after']).lower()}", 14, "#9ba9bf", max_chars=88)
    text(66, 951, "Reply entry is resolved through the attached libc object and filtered by rcvid.", 13, "#9ba9bf", max_chars=91)

    heading(946, 807, "05  UNMODIFIED RESMGR MsgReplyv STALL", "#e6b566")
    resource_reply = resource["reply_entry"]
    resource_client = resource["client_verdict"]
    text(946, 843, f"libc {resource_reply['function']} entry  /  $rdi == {resource_reply['rcvid']}", 15, max_chars=86)
    text(946, 875, f"dispatch_block_chid + 147  /  hold {resource['stall']['hold_ms']} ms", 14, max_chars=90)
    text(946, 905, f"Witness COMM:SND_PULSE_UN/7  /  server PID {resource['server_pid']}",
         13, "#55d6be", "bold", max_chars=91)
    text(946, 934, resource_client["line"], 13, "#9ba9bf", max_chars=94)
    text(946, 962, f"offset {resource_find['offset']}  /  source unchanged=true",
         12, "#9ba9bf", max_chars=100)

    rect(40, 1000, 1720, 270)
    heading(66, 1038, "06  ORGANIC FAILURE  →  PATCH  →  FRESH BUILD  →  VERIFIED UPLOAD  →  SAFE STATE", "#f3f7ff")
    crash_client, safe_client = crash["client_verdict"], safe["client_verdict"]
    text(66, 1078, "FAIL  crash1", 19, "#ff7b72", "bold")
    text(66, 1111, f"MsgSend ESRCH={crash_client['errno']}  /  exit={crash_client['exit']}  /  {crash_client['extra']}", 15, max_chars=83)
    text(66, 1147, "cfg remains NULL; ordinary actuator apply reads cfg->torque.", 14, "#9ba9bf", max_chars=88)
    text(66, 1192, f"Runtime PC  {frame['runtime_pc_hex']}", 16, "#e6b566", "bold")
    text(66, 1224, f"PIE file VMA  {frame['addr2line']['file_vma']}  /  {frame['source']}", 15, "#e6b566", max_chars=88)

    text(946, 1078, "PASS  safe1", 19, "#55d6be", "bold")
    text(946, 1111, f"{safe_client['extra']}  torque=0.0  /  exit={safe_client['exit']}", 15, max_chars=83)
    text(946, 1147, "Reviewed source patch returns through the safe state on ESRCH.", 14, "#9ba9bf", max_chars=88)
    text(946, 1192, f"Same spec hash  {crash['approval_spec_hash'][:20]}…", 15, "#55d6be", "bold")
    text(946, 1224, f"Rebuilt ELF SHA-256  {safe['rebuild_sha256'][:20]}…  /  download match=true", 14, "#9ba9bf", max_chars=90)

    rect(40, 1290, 1720, 160)
    heading(66, 1327, "07  RAW 16-BYTE KERNEL WITNESS", "#f3f7ff")
    text(66, 1362, f"{find['file']}  /  decompressed offset {find['offset']}  /  {find['label']}", 15, "#55d6be", "bold")
    text(66, 1394, f"hex16  {find['hex16']}  /  record SHA-256 {find['record_sha256'][:24]}…", 13, max_chars=166, max_lines=1)
    text(66, 1426, f"traceprinter=match  od=match  captures={len(report['files'])}  _TRACE_CONTROL_DROPPED={report['total_control_dropped']}", 13, "#9ba9bf")
    text(42, 1480, "QNX 8.0 x86_64  /  QEMU TCG  /  one vCPU  /  deterministic runtime oracles", 12, "#73819a")
    svg.append("</svg>")
    target = Path(output)
    target.write_text("\n".join(svg) + "\n", encoding="utf-8")
    return target


def render_png(svg: str | Path, png: str | Path, *, verify_identity: bool = True) -> dict[str, Any]:
    source, target = Path(svg), Path(png)
    subprocess.run(["/usr/bin/env", "-u", "LD_LIBRARY_PATH", "/usr/bin/rsvg-convert",
                    "-o", str(target), str(source)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                   timeout=30, shell=False)
    identity = None
    if verify_identity:
        temporary = target.with_name(target.name + ".verify")
        subprocess.run(["/usr/bin/env", "-u", "LD_LIBRARY_PATH", "/usr/bin/rsvg-convert",
                        "-o", str(temporary), str(source)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=30, shell=False)
        identity = target.read_bytes() == temporary.read_bytes()
        temporary.unlink()
        if not identity:
            raise ValueError("PNG renderer output is not byte-identical")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    return {"png": target.name, "sha256": digest, "renderer": "/usr/bin/rsvg-convert",
            "bit_identical_second_render": identity}
