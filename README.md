<a id="top"></a>
<div align="center">

# QNX Witness

**If this server dies right after it receives a message, what does the client do?**

<a href="./codelab/qnx-witness.md"><img alt="QNX Codelab" src="https://img.shields.io/badge/QNX-Codelab-68A9FF?style=for-the-badge&amp;labelColor=0A0B0D"></a>
<a href="./artifacts/live-e2e"><img alt="Verified Evidence" src="https://img.shields.io/badge/Evidence-12%20runs-2DD4BF?style=for-the-badge&amp;labelColor=0A0B0D"></a>
<a href="https://github.com/pauljones0/qnx-witness"><img alt="GitHub" src="https://img.shields.io/badge/GitHub-Source-AAB9D1?style=for-the-badge&amp;labelColor=0A0B0D"></a>
<a href="./LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-F2BC69?style=for-the-badge&amp;labelColor=0A0B0D"></a>

<p><a href="#quickstart-verify-the-included-evidence">Quickstart</a> · <a href="#architecture">Architecture</a> · <a href="#nine-mcp-tools">MCP tools</a> · <a href="#build-and-execute-live">Build live</a> · <a href="#tests-and-audit">Tests</a></p>

<!-- TODO: replace the href below with the public YouTube URL after upload -->
<a href="./assets/qnx-witness-demo.mp4"><img src="./assets/youtube-thumbnail.png" width="490" alt="Demo film thumbnail: the server dies mid-request, FAIL becomes PASS. Watch the 2:09 film."></a>

<img src="./assets/qnx-witness-demo.gif" width="320" alt="Animated loop: the server dies mid-request, the controller crashes with exit 139, the reviewed patch lands, and the same experiment returns PASS with ACTUATOR_SAFE torque=0.0.">

[Watch the 2:09 demo film](./assets/qnx-witness-demo.mp4) · [English captions](./assets/qnx-witness-demo.vtt) · [Read the codelab](codelab/qnx-witness.md) · [Verify the evidence](#quickstart-verify-the-included-evidence)

</div>

| Human-approved plans | Raw kernel records | Dropped kernel events | Crash → repair | QNX §4.6(i) benchmarks |
| :---: | :---: | :---: | :---: | :---: |
| **12** | **2,355,740** | **0** | `exit 139` → `exit 0` | **0** |

QNX Witness executes human-approved QNX IPC experiments at a selected receive boundary and packages deterministic application outcomes, raw kernel records, an offline core citation, a Witness Card, PCAPNG, and a hash-locked replay bundle. Every verdict is derived from process exits, console markers, GDB, the stock dumper, and `tracelogger`; generated prose is never an oracle.

### Verified QNX 8.0 evidence

| Boundary | Experiment | Runs | Observed outcome |
| --- | --- | ---: | --- |
| `MsgReceive` return | Kill `planner_srv` immediately after it receives a client message | 5 | `exit 0` with client `errno 3`; each run re-derivable from its own witness offset |
| `MsgReply` entry | Stall `planner_srv` immediately before it replies | 1 | Client timeout `errno 260` |
| `dispatch_block` return | Kill the unmodified resource manager after dispatch | 3 | Deterministic kill of the `resmgr_attach` / `secpol_resmgr_attach` path |
| `MsgReplyv` entry | Stall the resource manager before replying, second occurrence | 1 | `exit 0` along the client timeout path |
| Organic failure | Unpatched controller under a dead planner | 1 | `exit 139` SIGSEGV at `actuator_ctl.c:64`, `$rax=0x0` |
| Reviewed repair | Same spec hash after the reviewed patch | 1 | `exit 0`, `ACTUATOR_SAFE torque=0.0` |

The whole matrix runs in one `--secpol=no` disposable image on a QNX 8.0.0 x86_64 QEMU target. Reported outcomes are scenario evidence for this configuration only. [Capture manifest](./artifacts/live-e2e/SHA256SUMS)

### Screenshots and submission media

[Devpost 3:2 thumbnail](./assets/devpost-thumbnail.png) · [YouTube 16:9 thumbnail](./assets/youtube-thumbnail.png) · [Complete Devpost answers](./SUBMISSION_ANSWERS.md) · [Devpost submission text](./DEVPOST_SUBMISSION.md)

Gallery: [01 Witness Card](./assets/gallery/01-hero-witness-card.png) · [02 Agent plans, human approves](./assets/gallery/02-agent-plans-human-approves.png) · [03 Live QEMU crash](./assets/gallery/03-live-qemu-crash.png) · [04 Kernel bytes citation](./assets/gallery/04-kernel-bytes-citation.png) · [05 Patch, rebuild, upload](./assets/gallery/05-patch-rebuild-upload.png) · [06 Offline replay](./assets/gallery/06-offline-replay.png) · [07 Codelab](./assets/gallery/07-codelab.png)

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

## Author

<table><tr>
<td><img src="https://github.com/pauljones0.png?size=128" width="72" alt="Paul Jones"></td>
<td><strong>Paul Jones</strong><br>Creator · <a href="https://github.com/pauljones0">@pauljones0</a></td>
</tr></table>

## Claim scope and license

All runtime results and timings are scoped to the included QNX 8.0 x86_64 QEMU TCG configuration. This project makes no cross-operating-system comparisons or benchmark claims, in accordance with QNX §4.6(i). The ARM build is a compile check; runtime evidence is x86_64.

New source is MIT licensed. See `LICENSE`, `CODELAB.md`, and `DEVPOST_SUBMISSION.md`.

<div align="center"><a href="#top">↑ Back to top</a></div>
