"""Short-lived, hash-bound, scoped human approval receipts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from .spec import canonical_hash, canonical_json, validate_spec, validate_run_name

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
SENSITIVE_KEYS = {"token", "approval_token", "approvaltoken", "authorization", "secret"}
SCOPES = {"run", "apply_patch", "rebuild_upload"}


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: ("[redacted]" if str(key).lower() in SENSITIVE_KEYS
                      else redact(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def validate_scope(scope: Any) -> str:
    if not isinstance(scope, str):
        raise ValueError("approval scope must be a string")
    if scope in ("apply_patch", "rebuild_upload"):
        return scope
    if scope.startswith("run:"):
        validate_run_name(scope[4:])
        return scope
    raise ValueError(f"unsupported approval scope: {scope!r}")


class ApprovalStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def issue(self, spec: dict[str, Any], expected_hash: str, *, ttl_seconds: int = 300,
              scopes: list[str] | tuple[str, ...] = ("apply_patch", "rebuild_upload"),
              now: int | None = None) -> dict[str, Any]:
        spec = validate_spec(spec)
        actual_hash = canonical_hash(spec)
        if not isinstance(expected_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
            raise ValueError("--spec-hash must be a lowercase SHA-256 digest")
        if not secrets.compare_digest(actual_hash, expected_hash):
            raise ValueError("--spec-hash does not match the canonical spec")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
            raise ValueError("TTL must be between 1 and 3600 seconds")
        clean_scopes = sorted({validate_scope(scope) for scope in scopes})
        if not clean_scopes:
            raise ValueError("at least one approval scope is required")
        issued = int(time.time()) if now is None else now
        token = secrets.token_urlsafe(32)
        receipt = {
            "version": 1,
            "receipt_id": secrets.token_hex(16),
            "spec_hash": actual_hash,
            "token_sha256": _token_hash(token),
            "issued_unix": issued,
            "expires_unix": issued + ttl_seconds,
            "scopes": clean_scopes,
            "used_scopes": [],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".new")
        with temporary.open("w", encoding="utf-8") as handle:
            os.chmod(temporary, 0o600)
            handle.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        os.replace(temporary, self.path)
        os.chmod(self.path, 0o600)
        return {"approval_token": token, "spec_hash": actual_hash,
                "expires_unix": receipt["expires_unix"], "scopes": clean_scopes,
                "receipt_id": receipt["receipt_id"]}

    def consume(self, spec: dict[str, Any], expected_hash: str, token: Any,
                scope: str, *, now: int | None = None) -> str:
        spec = validate_spec(spec)
        scope = validate_scope(scope)
        actual_hash = canonical_hash(spec)
        if not re.fullmatch(r"[0-9a-f]{64}", expected_hash or ""):
            raise ValueError("REFUSED: a canonical spec_hash is required")
        if not secrets.compare_digest(actual_hash, expected_hash):
            raise ValueError("REFUSED: spec_hash mismatch")
        if not isinstance(token, str) or TOKEN_RE.fullmatch(token) is None:
            raise ValueError("REFUSED: malformed approval token")
        try:
            with self.path.open(encoding="utf-8") as handle:
                receipt = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("REFUSED: approval receipt is unavailable") from exc
        current = int(time.time()) if now is None else now
        valid = (
            receipt.get("version") == 1
            and receipt.get("spec_hash") == actual_hash
            and scope in receipt.get("scopes", [])
            and scope not in receipt.get("used_scopes", [])
            and type(receipt.get("expires_unix")) is int
            and receipt["issued_unix"] <= current < receipt["expires_unix"]
            and isinstance(receipt.get("token_sha256"), str)
            and secrets.compare_digest(receipt["token_sha256"], _token_hash(token))
        )
        if not valid:
            raise ValueError("REFUSED: expired, reused, out-of-scope, or mismatched approval")
        receipt["used_scopes"].append(scope)
        temporary = self.path.with_name(self.path.name + ".new")
        with temporary.open("w", encoding="utf-8") as handle:
            os.chmod(temporary, 0o600)
            handle.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        os.replace(temporary, self.path)
        return actual_hash

    def public_receipt(self) -> dict[str, Any]:
        with self.path.open(encoding="utf-8") as handle:
            receipt = json.load(handle)
        receipt.pop("token_sha256", None)
        receipt["token_packaged"] = False
        return receipt


def approval_log_entry(issued: dict[str, Any]) -> bytes:
    public = redact(issued)
    public.pop("approval_token", None)
    return canonical_json(public)
