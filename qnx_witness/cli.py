"""Command-line interface for live experiments and offline evidence."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .approval import ApprovalStore
from .bundle import (create_manifest, export_bundle, replay_bundle, verify_bundle,
                     verify_manifest, write_json)
from .card import generate_svg, render_png
from .mcp_server import WitnessServer
from .spec import canonical_hash, load_spec


def _print(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True))


def _mutation_arguments(args: argparse.Namespace) -> dict[str, Any]:
    token = args.approval_token or os.environ.get("QNX_WITNESS_APPROVAL_TOKEN")
    return {"manifest": args.manifest, "run": args.run, "spec": load_spec(args.spec),
            "spec_hash": args.spec_hash, "approval_token": token}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qnx-witness")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("probe", help="probe the configured QNX guest")
    index = commands.add_parser("index", help="index a C workspace")
    index.add_argument("workspace_path", nargs="?")
    index.add_argument("--workspace")
    index.add_argument("--secpol", choices=("no", "secure"), default="no")
    index.add_argument("--capability-proof")
    plan = commands.add_parser("plan", help="plan a manifest experiment without executing")
    plan.add_argument("--manifest", required=True)
    plan.add_argument("--run", required=True)
    plan.add_argument("--output")
    approve = commands.add_parser("approve", help="issue a scoped approval out of band")
    approve.add_argument("--spec", required=True)
    approve.add_argument("--spec-hash", required=True)
    approve.add_argument("--out", required=True)
    approve.add_argument("--ttl", type=int, default=300)
    approve.add_argument("--scope", action="append", required=True)
    run = commands.add_parser("run", help="execute an approved manifest experiment")
    run.add_argument("--manifest", required=True)
    run.add_argument("--run", required=True)
    run.add_argument("--spec", required=True)
    run.add_argument("--spec-hash", required=True)
    run.add_argument("--approval-token")
    observe = commands.add_parser("observe", help="paginate verified witness records")
    observe.add_argument("--run-dir", required=True)
    observe.add_argument("--run")
    observe.add_argument("--cursor", type=int, default=0)
    observe.add_argument("--limit", type=int, default=20)
    diff = commands.add_parser("diff", help="compare baseline and repaired records")
    diff.add_argument("--run-dir", required=True)
    diff.add_argument("--baseline", default="crash1")
    diff.add_argument("--repaired", default="safe1")
    export = commands.add_parser("export", help="export and hash-lock an evidence bundle")
    export.add_argument("--run-dir", required=True)
    verify = commands.add_parser("verify", help="verify an evidence bundle offline")
    verify.add_argument("run_dir")
    replay = commands.add_parser("replay", help="replay deterministic oracles offline")
    replay.add_argument("run_dir")
    card = commands.add_parser("card", help="render the Witness Card")
    card.add_argument("--run-dir", required=True)
    card.add_argument("--svg")
    card.add_argument("--png")
    commands.add_parser("mcp-serve", help="serve MCP over standard input/output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "approve":
            issued = ApprovalStore(args.out).issue(load_spec(args.spec), args.spec_hash,
                                                   ttl_seconds=args.ttl, scopes=args.scope)
            _print(issued)
            return 0
        if args.command == "verify":
            _print(verify_bundle(args.run_dir))
            return 0
        if args.command == "replay":
            _print(replay_bundle(args.run_dir))
            return 0
        if args.command == "export":
            root = Path(args.run_dir).resolve(strict=True)
            result = export_bundle(root, Path(__file__).parent.parent / "tools" / "wireshark" / "qnx_witness.lua")
            result["manifest"] = create_manifest(root)
            _print(result)
            return 0
        if args.command == "card":
            root = Path(args.run_dir).resolve(strict=True)
            svg = generate_svg(root, args.svg or root / "witness_card.svg")
            _print(render_png(svg, args.png or root / "witness_card.png"))
            return 0
        if args.command == "mcp-serve":
            WitnessServer().serve()
            return 0
        if args.command == "index":
            if args.workspace and args.workspace_path and args.workspace != args.workspace_path:
                raise ValueError("index workspace was supplied twice with different values")
            args.workspace = args.workspace or args.workspace_path
            if not args.workspace:
                raise ValueError("index requires a positional workspace or --workspace")
        run_dir = Path(getattr(args, "run_dir", os.environ.get("WIT_RUN", ".run"))).resolve()
        server = WitnessServer(run_dir=run_dir)
        try:
            if args.command == "probe":
                result = server.probe()
            elif args.command == "index":
                result = server.index(vars(args))
            elif args.command == "plan":
                result = server.plan(vars(args))
                if args.output:
                    write_json(args.output, result)
            elif args.command == "run":
                result = server.run_experiment(_mutation_arguments(args))
            elif args.command == "observe":
                values = {"cursor": args.cursor, "limit": args.limit}
                if args.run:
                    values["run"] = args.run
                result = server.observe(values)
            elif args.command == "diff":
                result = server.make_diff(args.baseline, args.repaired)
            else:
                raise ValueError("unhandled command")
        finally:
            server.close()
        _print(result)
        return 0
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as exc:
        print(f"qnx-witness: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
