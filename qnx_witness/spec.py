"""Canonical experiment specifications and workload manifest loading."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

SPEC_VERSION = 1
OPERATIONS = {"kill_after_receive", "stall_before_reply"}
BOUNDARIES = {"MsgReceive", "MsgReceivev", "dispatch_block"}
REQUIRED_SPEC_KEYS = {
    "version", "workload", "actor", "operation", "boundary", "occurrence",
    "oracle_id", "watchdog_reply_ms", "control_messages", "pulse_count",
}
OPTIONAL_SPEC_KEYS = {"stall_ms"}
RUN_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
ORACLE_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _integer(spec: dict[str, Any], key: str, low: int, high: int) -> None:
    value = spec.get(key)
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{key} must be an integer in [{low}, {high}]")


def safe_relative_path(value: str, *, suffixes: tuple[str, ...] = ()) -> str:
    if (not isinstance(value, str) or not value or "\\" in value
            or re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value) is None):
        raise ValueError("path must be a non-empty relative POSIX path with safe components")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError("path traversal or non-canonical path is not allowed")
    if suffixes and path.suffix not in suffixes:
        raise ValueError(f"path must end with one of {suffixes}")
    return path.as_posix()


def contained_path(root: str | Path, relative: str,
                   *, suffixes: tuple[str, ...] = ()) -> Path:
    clean = safe_relative_path(relative, suffixes=suffixes)
    base = Path(root).resolve(strict=True)
    candidate = (base / clean).resolve(strict=False)
    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise ValueError("resolved path escapes its sandbox") from exc
    return candidate


def validate_run_name(value: Any) -> str:
    if not isinstance(value, str) or RUN_RE.fullmatch(value) is None:
        raise ValueError("run name must match [a-z][a-z0-9_]{0,40}")
    return value


def validate_spec(spec: Any) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise ValueError("experiment spec must be a JSON object")
    keys = set(spec)
    missing = REQUIRED_SPEC_KEYS - keys
    unknown = keys - REQUIRED_SPEC_KEYS - OPTIONAL_SPEC_KEYS
    if missing or unknown:
        raise ValueError(f"invalid spec keys; missing={sorted(missing)} unknown={sorted(unknown)}")
    if spec["version"] != SPEC_VERSION or type(spec["version"]) is not int:
        raise ValueError("unsupported spec version")
    safe_relative_path(spec["workload"])
    for key in ("actor",):
        if not isinstance(spec[key], str) or IDENTIFIER_RE.fullmatch(spec[key]) is None:
            raise ValueError(f"{key} must be a C identifier")
    if not isinstance(spec["operation"], str) or spec["operation"] not in OPERATIONS:
        raise ValueError("unsupported operation")
    if not isinstance(spec["boundary"], str) or spec["boundary"] not in BOUNDARIES:
        raise ValueError("unsupported boundary")
    if not isinstance(spec["oracle_id"], str) or ORACLE_RE.fullmatch(spec["oracle_id"]) is None:
        raise ValueError("invalid oracle_id")
    _integer(spec, "occurrence", 1, 64)
    _integer(spec, "watchdog_reply_ms", 1, 60_000)
    _integer(spec, "control_messages", 0, 32)
    _integer(spec, "pulse_count", 0, 16)
    if spec["operation"] == "stall_before_reply":
        _integer(spec, "stall_ms", 1, 60_000)
    elif "stall_ms" in spec:
        raise ValueError("stall_ms is only valid for stall_before_reply")
    if spec["boundary"] == "dispatch_block" and spec["actor"] == "procnto":
        raise ValueError("the kernel process cannot be a resource-manager actor")
    return dict(spec)


def load_spec(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as handle:
        value = json.load(handle)
    return validate_spec(value)


def load_manifest(path: str | Path) -> dict[str, Any]:
    manifest_path = Path(path).resolve(strict=True)
    with manifest_path.open(encoding="utf-8") as handle:
        manifest = json.load(handle)
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != 1:
        raise ValueError("workload manifest_version must be 1")
    if not isinstance(manifest.get("name"), str) or not manifest["name"]:
        raise ValueError("manifest name is required")
    if not isinstance(manifest.get("experiments"), dict) or not manifest["experiments"]:
        raise ValueError("manifest experiments must be a non-empty object")
    for name, experiment in manifest["experiments"].items():
        validate_run_name(name)
        if not isinstance(experiment, dict) or "spec" not in experiment:
            raise ValueError(f"experiment {name} lacks a spec")
        validate_spec(experiment["spec"])
    manifest["_path"] = str(manifest_path)
    manifest["_directory"] = str(manifest_path.parent)
    return manifest


def experiment_from_manifest(manifest: dict[str, Any], run: str) -> dict[str, Any]:
    validate_run_name(run)
    try:
        return dict(manifest["experiments"][run])
    except KeyError as exc:
        raise ValueError(f"run {run!r} is absent from the workload manifest") from exc
