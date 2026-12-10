"""Generic C workspace indexing and secure-policy capability gating."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

CAPABILITIES = {
    "PROCMGR_AID_XPROCESS_DEBUG": {"value": 64, "header": "sys/procmgr.h:172,269"},
    "PROCMGR_AID_XPROCESS_MEM_READ": {"value": 65, "header": "sys/procmgr.h:173,270"},
}
CALL_RE = re.compile(r"\b(MsgReceivev|MsgReceive|dispatch_block|MsgReplyv|MsgReply)\s*\(")
SKIP_PARTS = {".git", "build", ".run", "__pycache__"}


def _display_path(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def scan_workspace(workspace: str | Path) -> list[dict[str, Any]]:
    root = Path(workspace).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("workspace must be a directory")
    sites: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in (".c", ".h"):
            continue
        if any(part in SKIP_PARTS for part in path.relative_to(root).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"non-UTF-8 C input: {_display_path(path, root)}") from exc
        text = re.sub(r"/\*.*?\*/", lambda match: "\n" * match.group(0).count("\n"),
                      text, flags=re.DOTALL)
        lines = [line.split("//", 1)[0] for line in text.splitlines()]
        for line_number, line in enumerate(lines, 1):
            for match in CALL_RE.finditer(line):
                sites.append({"function": match.group(1), "path": _display_path(path, root),
                              "line": line_number, "source": line.strip()})
    return sites


def timer_timeout_evidence(workspace: str | Path) -> list[dict[str, Any]]:
    root = Path(workspace).resolve(strict=True)
    evidence = []
    for path in sorted(root.rglob("*.c")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            if "TimerTimeout" not in line:
                continue
            window = "\n".join(lines[index:index + 12])
            if "_NTO_TIMEOUT_SEND" not in window or "_NTO_TIMEOUT_REPLY" not in window:
                continue
            timer_end = next((offset for offset in range(index, min(index + 12, len(lines)))
                              if "TimerTimeout" in lines[offset] and ";" in lines[offset]), index)
            between = lines[timer_end + 1:min(timer_end + 8, len(lines))]
            read_offset = next((offset for offset, item in enumerate(between)
                                if re.search(r"\bread\s*\(", item)), None)
            if read_offset is None:
                continue
            intervening = between[:read_offset]
            if any(re.search(r"\b(printf|fprintf|puts)\s*\(", item)
                   for item in intervening):
                continue
            evidence.append({"path": path.relative_to(root).as_posix(),
                             "timer_line": index + 1,
                             "read_line": timer_end + read_offset + 2,
                             "flags": "_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY"})
    return evidence


def index_workspace(workspace: str | Path, *, secpol: str = "no",
                    capability_proof: str | Path | None = None) -> dict[str, Any]:
    if secpol not in ("no", "secure"):
        raise ValueError("secpol must be 'no' or 'secure'")
    root = Path(workspace).resolve(strict=True)
    sites = scan_workspace(root)
    receives = [site for site in sites if site["function"] in ("MsgReceive", "MsgReceivev", "dispatch_block")]
    replies = [site for site in sites if site["function"] in ("MsgReply", "MsgReplyv")]
    grants = {}
    proof_path = None
    if capability_proof is not None:
        proof = Path(capability_proof).resolve(strict=True)
        proof_path = proof.name
        with proof.open(encoding="utf-8") as handle:
            values = json.load(handle)
        for name, metadata in CAPABILITIES.items():
            item = values.get(name, {})
            grants[name] = (item.get("granted") is True
                            and item.get("value") == metadata["value"])
    else:
        grants = {name: False for name in CAPABILITIES}
    structural = secpol == "secure" and not all(grants.values())
    mode = "STRUCTURAL" if structural else ("SUPPORTED" if receives else "UNSUPPORTED")
    reasons = []
    if not receives:
        reasons.append("no supported receive boundary was found")
    if structural:
        reasons.extend(f"missing verified grant: {name}={metadata['value']}u"
                       for name, metadata in CAPABILITIES.items() if not grants[name])
    return {
        "schema": "qnx-witness-index-v1",
        "workspace": root.name,
        "mode": mode,
        "secpol": secpol,
        "receive_sites": receives,
        "reply_sites": replies,
        "timer_timeout_before_read": timer_timeout_evidence(root),
        "capability_gate": {
            "required": CAPABILITIES,
            "grants": grants,
            "proof": proof_path,
            "fail_closed": structural,
        },
        "reasons": reasons,
        "runtime_attach_claimed": False if structural else bool(receives),
    }
