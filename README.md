# QNX Witness

QNX Witness executes human-approved QNX IPC experiments at a selected receive boundary and packages deterministic application outcomes, raw kernel records, an offline core citation, a Witness Card, PCAPNG, and a hash-locked replay bundle.

<!-- TODO: replace the href below with the public YouTube URL after upload -->
<a href="./assets/qnx-witness-demo.mp4"><img src="./assets/youtube-thumbnail.png" width="490" alt="Demo film thumbnail: the server dies mid-request, FAIL becomes PASS. Watch the 2:09 film."></a>

[Watch the 2:09 demo film](./assets/qnx-witness-demo.mp4) · [Read the codelab](codelab/qnx-witness.md) · [Verify the evidence](#quickstart-verify-the-included-evidence)

The question is precise: **what happens if this server exits immediately after receiving a selected client message, or stalls immediately before its reply?** The answer comes from process exits, console markers, GDB, the stock dumper, and `tracelogger`; generated prose is never an oracle.

## Quickstart: verify the included evidence

Python 3.10+ is the only host package requirement for verification and replay. The checked-in evidence needs no target or QEMU process.

```bash
bin/qnx-witness verify artifacts/live-e2e
bin/qnx-witness replay artifacts/live-e2e
(cd artifacts/live-e2e && sha256sum -c SHA256SUMS)
```

`replay` deterministically reevaluates all twelve application records and their raw witness offsets, then renders the retained SVG again with `/usr/bin/rsvg-convert` and requires byte-for-byte equality with the retained PNG. The bundle includes five raw receive kills, one raw reply stall, three unmodified `dispatch_block` kills, one resource-manager `MsgReplyv` stall, the organic `crash1` failure, and the reviewed `safe1` repair.

## Architecture

- `qnx_witness/spec.py`, `approval.py`, `index.py`, `planner.py`: canonical specs, scoped CSPRNG approvals, generic C indexing, and non-mutating plans.
- `qnx_witness/qemu_guest.py`, `gdb_choreo.py`: QEMU/SSH/qconn/pdebug lifecycle and natural receive-return choreography. The return site is read as `*(uint64_t *)$rsp`; no fixed call-instruction width is assumed.
- `qnx_witness/kev.py`, `core_cite.py`, `oracle.py`: strict `.kev` and `.kev.gz` parsing, independent `traceprinter`/`od` checks on decompressed bytes, PIE-aware GDB/`addr2line` citation, and deterministic outcomes.
- `qnx_witness/pcapng.py`, `card.py`, `bundle.py`: PCAPNG 1.0, SVG/PNG cards, complete SHA256SUMS coverage, verification, and replay.
- `qnx_witness/mcp_server.py`, `cli.py`: the nine-tool stdio MCP server and complete command-line interface.
- `workloads/`: the raw robot IPC workload and unmodified resource manager. `examples/sensor_echo/` is a separate workspace used for generic indexing and secure-policy fallback.

## Nine MCP tools

| Tool | Purpose |
|---|---|
| `witness_probe` | SSH identity, native qconn framing, pdebug readiness, and policy mode |
| `witness_index` | Receive/reply sites and the secure-policy capability gate |
| `witness_plan` | Canonical experiment spec, SHA-256, and choreography preview |
| `witness_run` | Approved kill/stall execution, trace pull, and runtime oracle |
| `witness_observe` | Paginated raw offsets, bytes, hashes, tool lines, and core frame |
| `witness_apply_patch` | Dry-run-first patch application inside an explicit sandbox |
| `witness_rebuild_upload` | Fresh `qcc` build and SCP download/hash verification |
| `witness_diff` | Identical-spec baseline/repair comparison with the complete crash frame |
| `witness_export` | Verified PCAPNG 1.0 and bit-identically rendered SVG/PNG |

The server implements `initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, `shutdown`, and `exit` using newline-delimited JSON-RPC 2.0 on stdio. Every tool rejects unknown or missing argument keys with `-32602`; unexpected handler exceptions return `-32603` without terminating the process, and error responses omit host workspace paths.

## Agent skill and MCP prompts

`skills/qnx-witness/SKILL.md` is an Agent Skills package (also reachable through `.claude/skills`, `.codex/skills`, and `.agents/skills`), `.mcp.json` registers the stdio server, and `AGENTS.md`/`CLAUDE.md` give coding agents the approval rules. Three MCP prompts guide common paths: `audit_ipc_boundary`, `repair_ipc_crash`, and `assess_secpol_structural`. Prompt arguments pass the same path and run-name validation as tools. A QNX Codelabs-format tutorial is in `codelab/qnx-witness.md`.

## Build and execute live

A licensed QNX SDP 8.0 installation, `qemu-system-x86_64`, OpenSSH, `make`, `patch`, and `/usr/bin/rsvg-convert` are required. No QNX SDK components or target images are redistributed.

```bash
scratch="${XDG_CACHE_HOME:-$HOME/.cache}/qnx-witness-live"
mkdir -p "$scratch"
scripts/build_targets.sh "$scratch"
mkdir -p "$scratch/ssh"
ssh-keygen -q -t ed25519 -N '' -f "$scratch/ssh/id_ed25519"
scripts/build_qemu_image.sh "$scratch" "$scratch/ssh/id_ed25519.pub"
/usr/bin/python3 scripts/run_live_e2e.py --scratch "$scratch" \
  --ssh-port 2231 --qconn-port 8031 --pdebug-port 48031
```

The live driver rebuilds both target architectures, creates a fresh `mkqnximage --secpol=no` disposable image, boots with `-accel tcg,thread=single -cpu max -smp 1 -m 512`, executes the full matrix through MCP, and exports `artifacts/live-e2e/`. The image builder restricts `PATH` to the QNX host tools plus `/usr/bin:/bin`. The planner configures and verifies `SCHED_SPORADIC` before accepting messages. Fast traces are stopped with `slay -s INT tracelogger` after the verdict.

## Approval and failure boundaries

`approve` requires both `--spec` and its canonical `--spec-hash`. Tokens have a short TTL, a SHA-256-only stored receipt, explicit scopes, and one use per scope. Logs redact token values. Run, patch, and rebuild actions reject absent, expired, reused, forged, mismatched, or out-of-scope approval.

For a `--secpol=secure` target, attach requires verified grants for `PROCMGR_AID_XPROCESS_DEBUG = 64u` (`sys/procmgr.h:172,269`) and `PROCMGR_AID_XPROCESS_MEM_READ = 65u` (`sys/procmgr.h:173,270`). Missing proof produces `STRUCTURAL`, with `execution_permitted=false`; structural evidence is not presented as functional safety proof.

Only `kill_after_receive` and `stall_before_reply` are executable. C identifiers, occurrence counts, delays, run names, workspace paths, sandbox paths, and guest upload paths are validated. External commands use argument arrays with shell expansion disabled.

## CLI

```text
probe  index  plan  approve  run  observe  diff  export  verify  replay  card  mcp-serve
```

Examples:

```bash
bin/qnx-witness index examples/sensor_echo --secpol=secure
bin/qnx-witness index --workspace examples/sensor_echo --secpol=secure
bin/qnx-witness plan --manifest workloads/robot-safe-stop/workload.witness.json --run crash1
bin/qnx-witness observe --run-dir artifacts/live-e2e --run crash1 --limit 1
bin/qnx-witness diff --run-dir artifacts/live-e2e
```

## Tests and audit

```bash
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -B -m unittest discover -s tests -v
scripts/preflight_check.py
```

The 113 tests cover canonical hashing, approval expiry/forgery/tamper/reuse, generic indexing, PIE arithmetic, raw and gzip capture verification, corrupt trace and packet inputs, MCP prompt rendering and validation, every MCP tool's unknown-key handling over live stdio, malformed and deeply nested JSON-RPC, traversal/injection negatives, repair error paths, SVG/PNG identity, and offline bundle replay.

## Wireshark® interoperability

`tools/wireshark/qnx_witness.lua` registers `wtap.USER0` (`45`) in the `wtap_encap` table and uses `subtree:add_le(...)` for the little-endian 16-byte `traceevent_t`. PCAPNG uses `LINKTYPE_USER0=147`, SHB version 1.0, IDB snaplen 16, and one byte-exact EPB per verified witness.

Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.

## Claim scope and license

All runtime results and timings are scoped to the included QNX 8.0 x86_64 QEMU TCG configuration. This project makes no cross-operating-system comparisons or benchmark claims, in accordance with QNX §4.6(i). The ARM build is a compile check; runtime evidence is x86_64.

New source is MIT licensed. See `LICENSE`, `CODELAB.md`, and `DEVPOST_SUBMISSION.md`.
