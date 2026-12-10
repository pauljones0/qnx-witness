"""Hash-locked evidence bundles, offline verification, and deterministic replay.

Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

from .card import generate_svg, render_png
from .kev import read_capture
from .oracle import evaluate_oracle
from .pcapng import validate_pcapng, write_pcapng
from .spec import canonical_hash

MANIFEST = "SHA256SUMS"
EXPECTED_RUNS = ["rawrecv1", "rawrecv2", "rawrecv3", "rawrecv4", "rawrecv5", "stall1",
                 "resmgr1", "resmgr2", "resmgr3", "resmgr_stall1", "crash1", "safe1"]


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: str | Path, value: Any) -> None:
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True,
                                    ensure_ascii=True, allow_nan=False) + "\n", encoding="utf-8")


def load_json(path: str | Path) -> Any:
    with Path(path).open(encoding="utf-8") as handle:
        return json.load(handle)


def bundle_files(root: str | Path) -> list[str]:
    base = Path(root).resolve(strict=True)
    files = []
    for path in base.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"symbolic links are not allowed in evidence: {path.name}")
        if path.is_file():
            relative = path.relative_to(base).as_posix()
            if relative != MANIFEST:
                files.append(relative)
    return sorted(files)


def create_manifest(root: str | Path) -> dict[str, Any]:
    base = Path(root).resolve(strict=True)
    files = bundle_files(base)
    lines = [f"{sha256_file(base / relative)}  {relative}" for relative in files]
    (base / MANIFEST).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"files": len(files), "covered": len(files), "uncovered": 0,
            "manifest_sha256": sha256_file(base / MANIFEST)}


def verify_manifest(root: str | Path) -> dict[str, Any]:
    base = Path(root).resolve(strict=True)
    expected = bundle_files(base)
    entries: dict[str, str] = {}
    with (base / MANIFEST).open(encoding="utf-8") as handle:
        for line in handle:
            if not line.endswith("\n"):
                raise ValueError("manifest lacks a final newline")
            parts = line.rstrip("\n").split("  ", 1)
            if len(parts) != 2 or len(parts[0]) != 64:
                raise ValueError("malformed SHA256SUMS line")
            digest, relative = parts
            path = PurePosixPath(relative)
            if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
                raise ValueError("unsafe manifest path")
            if relative in entries:
                raise ValueError("duplicate manifest path")
            int(digest, 16)
            entries[relative] = digest.lower()
    uncovered = sorted(set(expected) - set(entries))
    stale = sorted(set(entries) - set(expected))
    mismatched = sorted(name for name in set(expected) & set(entries)
                        if sha256_file(base / name) != entries[name])
    result = {"files": len(expected), "covered": len(expected) - len(uncovered),
              "uncovered": uncovered, "stale": stale, "mismatched": mismatched,
              "failed": len(mismatched), "verdict": "PASS" if not uncovered and not stale and not mismatched else "FAIL"}
    if result["verdict"] != "PASS":
        raise ValueError(f"manifest verification failed: {result}")
    return result


def export_bundle(run_dir: str | Path, lua_path: str | Path) -> dict[str, Any]:
    root = Path(run_dir)
    report = load_json(root / "kev_scan_report.json")
    records = report.get("finds", [])
    pcap = write_pcapng(records, root / "witness.pcapng")
    pcap_result = validate_pcapng(pcap, records, root)
    svg = generate_svg(root, root / "witness_card.svg")
    png_result = render_png(svg, root / "witness_card.png")
    lua = Path(lua_path).read_text(encoding="utf-8")
    notice = ("Wireshark® is a registered trademark of the Wireshark Foundation. "
              "QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.")
    required = ["wtap.USER0", "subtree:add_le", "qnx_witness.header", "qnx_witness.time_low",
                "qnx_witness.d1", "qnx_witness.d2", "KER_CALL:SIGNAL_KILL/26",
                "COMM:SND_PULSE_UN/7", notice]
    absent = [value for value in required if value not in lua]
    if absent or 'add(147' in lua or 'add_le(fields.header, buffer(0, 4)' not in lua:
        raise ValueError(f"Lua dissector verification failed: {absent}")
    result = {"schema": "qnx-witness-export-v1", "pcapng": pcap_result,
              "png": png_result, "lua_verified": True,
              "wireshark_notice": notice, "verdict": "PASS"}
    write_json(root / "export_report.json", result)
    return result


def verify_bundle(run_dir: str | Path, *, require_matrix: bool = True) -> dict[str, Any]:
    root = Path(run_dir)
    manifest = verify_manifest(root)
    report = load_json(root / "kev_scan_report.json")
    if require_matrix and (len(report.get("files", [])) < 12
                           or {item["run"] for item in report["files"]} != set(EXPECTED_RUNS)):
        raise ValueError("the twelve-capture matrix is incomplete")
    if report.get("total_control_dropped") != 0 or not report.get("all_witnesses_nonempty"):
        raise ValueError("trace drop or empty witness evidence")
    for record in report["finds"]:
        capture = read_capture(root / record.get("capture_file", record["run"] + ".kev.gz"))
        raw = capture[record["offset"]:record["offset"] + 16]
        if raw.hex() != record["hex16"] or hashlib.sha256(raw).hexdigest() != record["record_sha256"]:
            raise ValueError(f"captured witness bytes differ: {record['run']}")
        if hashlib.sha256(capture).hexdigest() != record["sha256"]:
            raise ValueError(f"decompressed capture digest differs: {record['run']}")
        if not record["traceprinter_match"] or not record["od_match"] or not record["traceprinter_lines"]:
            raise ValueError(f"independent verification is absent: {record['run']}")
    pcap = validate_pcapng(root / "witness.pcapng", report["finds"], root)
    crash = load_json(root / "crash1.witness.json")
    safe = load_json(root / "safe1.witness.json")
    if crash["client_verdict"]["exit"] != 139 or crash["verdict"] != "FAIL":
        raise ValueError("crash baseline is not the expected application FAIL")
    if safe["client_verdict"]["exit"] != 0 or safe["verdict"] != "PASS":
        raise ValueError("repaired run is not the expected application PASS")
    if crash["spec"] != safe["spec"] or crash["approval_spec_hash"] != safe["approval_spec_hash"]:
        raise ValueError("baseline and repair do not share the canonical spec")
    if crash["approval_spec_hash"] != canonical_hash(crash["spec"]):
        raise ValueError("recorded approval hash differs from the spec")
    frame = crash.get("crash_frame", {})
    if not frame.get("verified") or frame.get("signal") != 11:
        raise ValueError("verified SIGSEGV core frame is absent")
    timing = load_json(root / "demo_timing.json")
    if not 0 < timing["end_to_end_seconds"] < 15.0:
        raise ValueError("timed bundle does not meet the 15-second budget")
    export = load_json(root / "export_report.json")
    if not export["png"].get("bit_identical_second_render"):
        raise ValueError("PNG bit-identity proof is absent")
    return {"schema": "qnx-witness-verify-v1", "verdict": "PASS",
            "captures": len(report["files"]), "dropped": 0, "pcapng_records": pcap["epbs"],
            "crash_exit": 139, "safe_exit": 0, "bundle_seconds": timing["end_to_end_seconds"],
            "manifest": manifest}


def replay_bundle(run_dir: str | Path) -> dict[str, Any]:
    verification = verify_bundle(run_dir)
    root = Path(run_dir)
    with tempfile.TemporaryDirectory(prefix="qnx-witness-replay-") as temporary:
        replay_png = Path(temporary) / "witness_card.png"
        render_png(root / "witness_card.svg", replay_png, verify_identity=False)
        png_identical = replay_png.read_bytes() == (root / "witness_card.png").read_bytes()
    if not png_identical:
        raise ValueError("replayed witness card PNG is not byte-identical")
    report = load_json(root / "kev_scan_report.json")
    events = []
    for run in EXPECTED_RUNS:
        record = load_json(root / f"{run}.witness.json")
        expectation = record.get("expectation", "transport")
        oracle = evaluate_oracle(record, expectation)
        if oracle["verdict"] != record["verdict"]:
            raise ValueError(f"deterministic replay differs for {run}")
        witness = next(item for item in report["finds"] if item["run"] == run)
        events.append({"run": run, "operation": record["spec"]["operation"],
                       "server_pid": record["server_pid"], "verdict": record["verdict"],
                       "client": record["client_verdict"], "witness": {
                           "file": witness["file"], "offset": witness["offset"],
                           "hex16": witness["hex16"], "label": witness["label"]}})
    return {"schema": "qnx-witness-replay-v1", "verdict": "PASS", "events": events,
            "verification": verification, "qemu_required": False,
            "png_identity": {"renderer": "/usr/bin/rsvg-convert", "byte_identical": True,
                             "sha256": sha256_file(root / "witness_card.png")}}
