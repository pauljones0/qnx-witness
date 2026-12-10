"""PCAPNG 1.0 LINKTYPE_USER0 export and structural validation."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

from .kev import read_capture

SHB = 0x0A0D0D0A
IDB = 1
EPB = 6
BYTE_ORDER_MAGIC = 0x1A2B3C4D
LINKTYPE_USER0 = 147
SNAPLEN = 16


def block(kind: int, body: bytes) -> bytes:
    if len(body) % 4:
        raise ValueError("PCAPNG block body must be 32-bit aligned")
    length = 12 + len(body)
    return struct.pack("<III", kind, length, length)[:8] + body + struct.pack("<I", length)


def write_pcapng(records: list[dict[str, Any]], output: str | Path) -> Path:
    if not records:
        raise ValueError("at least one verified witness record is required")
    chunks = [block(SHB, struct.pack("<IHHq", BYTE_ORDER_MAGIC, 1, 0, -1)),
              block(IDB, struct.pack("<HHI", LINKTYPE_USER0, 0, SNAPLEN))]
    for record in records:
        if not record.get("traceprinter_match") or not record.get("od_match"):
            raise ValueError("only independently verified records may be exported")
        raw = bytes.fromhex(record["hex16"])
        if len(raw) != 16 or hashlib.sha256(raw).hexdigest() != record["record_sha256"]:
            raise ValueError("witness record bytes or digest are invalid")
        time_low = struct.unpack("<I", raw[4:8])[0]
        chunks.append(block(EPB, struct.pack("<IIIII", 0, 0, time_low, 16, 16) + raw))
    target = Path(output)
    target.write_bytes(b"".join(chunks))
    return target


def parse_pcapng(data: bytes) -> list[dict[str, Any]]:
    blocks = []
    offset = 0
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("truncated PCAPNG block header")
        kind, length = struct.unpack_from("<II", data, offset)
        if length < 12 or length % 4 or offset + length > len(data):
            raise ValueError(f"invalid PCAPNG block length at {offset}")
        if struct.unpack_from("<I", data, offset + length - 4)[0] != length:
            raise ValueError(f"PCAPNG trailer mismatch at {offset}")
        blocks.append({"offset": offset, "type": kind, "length": length,
                       "body": data[offset + 8:offset + length - 4]})
        offset += length
    if not blocks:
        raise ValueError("empty PCAPNG input")
    return blocks


def validate_pcapng(path: str | Path, records: list[dict[str, Any]],
                    capture_dir: str | Path) -> dict[str, Any]:
    data = Path(path).read_bytes()
    blocks = parse_pcapng(data)
    failures = []
    if len(blocks) != len(records) + 2:
        failures.append("block count does not equal record count plus SHB/IDB")
    if not blocks or blocks[0]["type"] != SHB or len(blocks[0]["body"]) != 16:
        failures.append("invalid SHB")
    else:
        fields = struct.unpack("<IHHq", blocks[0]["body"])
        if fields != (BYTE_ORDER_MAGIC, 1, 0, -1):
            failures.append("SHB is not version 1.0 with the required byte-order magic")
    if len(blocks) < 2 or blocks[1]["type"] != IDB or len(blocks[1]["body"]) != 8:
        failures.append("invalid IDB")
    else:
        if struct.unpack("<HHI", blocks[1]["body"]) != (LINKTYPE_USER0, 0, SNAPLEN):
            failures.append("IDB is not LINKTYPE_USER0 with snaplen 16")
    cache: dict[str, bytes] = {}
    matched = 0
    for index, record in enumerate(records):
        block_index = index + 2
        if block_index >= len(blocks):
            break
        item = blocks[block_index]
        if item["type"] != EPB or len(item["body"]) != 36:
            failures.append(f"{record['run']}: invalid EPB")
            continue
        interface, high, low, captured, original = struct.unpack_from("<IIIII", item["body"])
        raw = item["body"][20:36]
        capture_name = record.get("capture_file", record["run"] + ".kev.gz")
        if capture_name not in cache:
            cache[capture_name] = read_capture(Path(capture_dir) / capture_name)
        source = cache[capture_name][record["offset"]:record["offset"] + 16]
        timestamp = struct.unpack("<I", raw[4:8])[0]
        valid = (raw == source == bytes.fromhex(record["hex16"]) and len(raw) == 16
                 and interface == 0 and captured == original == 16
                 and high == 0 and low == timestamp)
        if valid:
            matched += 1
        else:
            failures.append(f"{record['run']}: EPB does not match decompressed source bytes")
    result = {"version": "1.0", "shb": 1, "idb": 1, "epbs": len(records),
              "linktype": LINKTYPE_USER0, "snaplen": SNAPLEN,
              "byte_exact_records": matched, "sha256": hashlib.sha256(data).hexdigest(),
              "failures": failures, "verdict": "PASS" if not failures and matched == len(records) else "FAIL"}
    if failures:
        raise ValueError("; ".join(failures))
    return result
