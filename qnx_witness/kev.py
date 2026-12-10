"""Strict QNX kernel-trace parsing with independent byte provenance."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

BEGIN = b"TRACE_HEADER_BEGIN::"
END = b"TRACE_HEADER_END::"
MAX_CAPTURE_BYTES = 128 * 1024 * 1024
CLASS_NAMES = {
    0: "EMPTY", 1: "CONTROL", 2: "KER_CALL", 3: "INT", 4: "PR_TH",
    5: "SYSTEM", 6: "USER", 7: "COMM", 8: "QUIP", 9: "SEC", 10: "QVM", 11: "PMU",
}
COMM_NAMES = {
    0: "SMSG", 1: "SPULSE", 2: "RMSG", 3: "RPULSE", 4: "SPULSE_EXE",
    5: "SPULSE_DIS", 6: "SPULSE_DEA", 7: "SPULSE_UN", 8: "SPULSE_QUN",
    9: "SIGNAL", 10: "REPLY", 11: "ERROR",
}
CONTROL_NAMES = {1: "TIME", 2: "BUFFER", 4: "BUFFER_END", 8: "DROPPED"}
KERCALL_NAMES = {11: "MSG_SENDV", 14: "MSG_RECEIVEV", 20: "MSG_SEND_PULSE", 26: "SIGNAL_KILL"}


def read_capture(path: str | Path) -> bytes:
    source = Path(path)
    opener = gzip.open if source.suffix == ".gz" else open
    with opener(source, "rb") as handle:
        data = handle.read(MAX_CAPTURE_BYTES + 1)
    if len(data) > MAX_CAPTURE_BYTES:
        raise ValueError("capture exceeds the decompressed size limit")
    return data


def parse_header(data: bytes) -> dict[str, Any]:
    if not isinstance(data, bytes) or len(data) < 64:
        raise ValueError("capture is too short")
    begin = data[:65536].find(BEGIN)
    end = data[:65536].find(END)
    if begin < 0 or end < 0 or end <= begin:
        raise ValueError("missing ordered TRACE_HEADER_BEGIN/END markers")
    header_end = end + len(END)
    raw = data[begin:header_end].decode("latin1")
    fields: dict[str, str] = {}
    for part in raw.split("TRACE_"):
        separator = part.find("::")
        if separator <= 0:
            continue
        key, value = part[:separator].strip(), part[separator + 2:].strip()
        if key not in ("HEADER_BEGIN", "HEADER_END"):
            fields[key] = value
    try:
        syspage_len = int(fields["SYSPAGE_LEN"], 0)
        cycles = int(fields["CYCLES_PER_SEC"], 0)
    except (KeyError, ValueError) as exc:
        raise ValueError("invalid or absent trace header integers") from exc
    little = fields.get("LITTLE_ENDIAN", "").upper()
    if little not in ("TRUE", "FALSE") or syspage_len < 0 or cycles <= 0:
        raise ValueError("invalid endian, syspage, or clock header")
    events_offset = header_end + syspage_len
    if events_offset > len(data):
        raise ValueError("event stream lies outside the capture")
    return {"fields": fields, "header_end": header_end, "syspage_len": syspage_len,
            "events_offset": events_offset, "cycles_per_sec": cycles,
            "little_endian": little == "TRUE"}


def scan_bytes(data: bytes) -> dict[str, Any]:
    header = parse_header(data)
    endian = "<" if header["little_endian"] else ">"
    records = []
    dropped = 0
    counts: dict[str, int] = {}
    offset = header["events_offset"]
    while offset + 16 <= len(data):
        raw = data[offset:offset + 16]
        word, time_low, d1, d2 = struct.unpack(endian + "IIII", raw)
        record = {
            "offset": offset, "struct_type": (word >> 30) & 3,
            "cpu": (word >> 24) & 63, "cls": (word >> 10) & 31,
            "ev": word & 1023, "d0": time_low, "d1": d1, "d2": d2,
            "hex16": raw.hex(),
            "record_sha256": hashlib.sha256(raw).hexdigest(),
        }
        record["label"] = label(record)
        records.append(record)
        if record["cls"]:
            key = f"{record['cls']}:{record['ev']}"
            counts[key] = counts.get(key, 0) + 1
        if record["cls"] == 1 and record["ev"] == 8:
            dropped += 1
        offset += 16
    trailing = len(data) - offset
    if trailing >= 16:
        raise ValueError("invalid trailing event data")
    return {"header": header, "records": records, "control_dropped": dropped,
            "counts": counts, "size": len(data), "trailing_bytes": trailing}


def scan(path: str | Path) -> dict[str, Any]:
    result = scan_bytes(read_capture(path))
    result["file"] = Path(path).name
    result["sha256"] = hashlib.sha256(read_capture(path)).hexdigest()
    return result


def label(record: dict[str, Any]) -> str:
    cls, event = record["cls"], record["ev"]
    if cls == 7:
        aliases = {0: "SND_MESSAGE", 1: "SND_PULSE", 2: "REC_MESSAGE",
                   3: "REC_PULSE", 7: "SND_PULSE_UN", 8: "SND_PULSE_QUN"}
        return "COMM:" + aliases.get(event, COMM_NAMES.get(event, str(event)))
    if cls == 1:
        return "CONTROL:" + CONTROL_NAMES.get(event, str(event))
    if cls == 2 and event in KERCALL_NAMES:
        return "KER_CALL:" + KERCALL_NAMES[event]
    return f"{CLASS_NAMES.get(cls, str(cls))}:{event}"


def select_witness(records: list[dict[str, Any]], operation: str, server_pid: int) -> dict[str, Any]:
    if operation == "kill_after_receive":
        candidates = [item for item in records if item["cls"] == 2 and item["ev"] == 26
                      and item["d1"] == server_pid and item["d2"] == 9]
    elif operation == "stall_before_reply":
        candidates = [item for item in records if item["cls"] == 7 and item["ev"] == 7
                      and item["d2"] == server_pid]
    else:
        raise ValueError("unsupported operation")
    if not candidates:
        raise ValueError(f"capture has no witness for {operation} and server PID {server_pid}")
    return candidates[0]


def _traceprinter(path: Path, witness: dict[str, Any], server_pid: int,
                  sdp_env: str | Path) -> list[str]:
    command = ('unset LD_LIBRARY_PATH; source "$1" >/dev/null 2>&1; '
               'exec traceprinter -f "$2"')
    process = subprocess.Popen(["/bin/bash", "-c", command, "qnx-witness",
                                str(sdp_env), str(path)], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, shell=False)
    found: list[str] = []
    assert process.stdout is not None
    try:
        for line in process.stdout:
            if witness["cls"] == 2:
                match = ("SIGNAL_KILL/26" in line
                         and re.search(rf"pid:{server_pid}(?:\s|$)", line) is not None
                         and re.search(r"signo:9(?:\s|$)", line) is not None)
            else:
                match = ("SND_PULSE_UN" in line
                         and re.search(rf"pid:{server_pid}(?:\s|$)", line) is not None
                         and f"scoid:0x{witness['d1']:08x}" in line)
            if match:
                found.append(line.rstrip())
                break
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=15)
    return found


def verify_capture(path: str | Path, witness_record: dict[str, Any], *,
                   sdp_env: str | Path, output: str | Path | None = None,
                   traceprinter: Callable[..., list[str]] | None = None) -> dict[str, Any]:
    capture_path = Path(path)
    data = read_capture(capture_path)
    parsed = scan_bytes(data)
    operation = witness_record["spec"]["operation"]
    server_pid = witness_record["server_pid"]
    witness = select_witness(parsed["records"], operation, server_pid)
    if parsed["control_dropped"] != 0:
        raise ValueError("capture contains _TRACE_CONTROL_DROPPED events")
    offset = witness["offset"]
    od = subprocess.run(["od", "-An", "-v", "-j", str(offset), "-N", "16", "-t", "x1"],
                        input=data, check=True, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, timeout=30, shell=False)
    od_text = od.stdout.decode("ascii", "strict")
    od_bytes = bytes.fromhex(" ".join(re.findall(r"(?<![0-9a-f])[0-9a-f]{2}(?![0-9a-f])",
                                                 od_text.lower()))[:47])
    od_match = od_bytes == data[offset:offset + 16]
    trace_path = capture_path
    with tempfile.TemporaryDirectory(prefix="qnx-witness-kev-") as temporary:
        if capture_path.suffix == ".gz":
            trace_path = Path(temporary) / capture_path.name[:-3]
            trace_path.write_bytes(data)
        tp = (traceprinter or _traceprinter)(trace_path, witness, server_pid, sdp_env)
    if not tp or not od_match:
        raise ValueError(f"independent verification failed: traceprinter={bool(tp)} od={od_match}")
    raw_name = capture_path.name[:-3] if capture_path.suffix == ".gz" else capture_path.name
    result = {
        "run": witness_record["run"], "file": raw_name,
        "capture_file": capture_path.name, "size": parsed["size"],
        "records": len(parsed["records"]), "control_dropped": 0,
        "sha256": hashlib.sha256(data).hexdigest(), "offset": offset,
        "label": witness["label"], "hex16": witness["hex16"],
        "record_sha256": witness["record_sha256"], "server_pid": server_pid,
        "scoid": witness["d1"] if operation == "stall_before_reply" else None,
        "traceprinter_match": True, "od_match": True,
        "traceprinter_lines": tp,
    }
    text = "\n".join([
        f"capture={capture_path.name}", f"decompressed_sha256={result['sha256']}",
        f"events_offset={parsed['header']['events_offset']}", f"records={result['records']}",
        "_TRACE_CONTROL_DROPPED=0", f"witness_offset={offset}", f"label={witness['label']}",
        f"hex16={witness['hex16']}", "od_match=True", "traceprinter_match=True",
        *tp,
    ]) + "\n"
    if output is not None:
        Path(output).write_text(text, encoding="utf-8")
    result["verification_log"] = text
    return result


def gzip_deterministic(source: str | Path, destination: str | Path | None = None) -> Path:
    source_path = Path(source)
    target = Path(destination) if destination else source_path.with_name(source_path.name + ".gz")
    with source_path.open("rb") as handle:
        raw = handle.read(MAX_CAPTURE_BYTES + 1)
    target.write_bytes(gzip.compress(raw, mtime=0))
    return target
