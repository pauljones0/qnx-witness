# QNX Witness

## Developer tooling for a precise QNX IPC counterfactual

**What happens if a QNX server exits immediately after receiving a selected request, or stalls immediately before replying?** QNX Witness gives a coding agent a controlled, human-approved experiment and a hash-locked evidence bundle that answers with target state rather than generated prose.

## What it does

QNX Witness locates generic `MsgReceive`, `MsgReceivev`, and `dispatch_block` boundaries; plans one reviewed operation; executes it under GDB on a live QNX 8.0 guest; and evaluates fixed application oracles from console output, exit status, and process state. Raw `tracelogger` records and the stock dumper core independently support the result.

Only two operations are available:

- `kill_after_receive`: capture the selected positive 64-bit `rcvid`, issue an external `slay -9` for the selected server PID, and detach immediately.
- `stall_before_reply`: resolve `MsgReply` and `MsgReplyv` in the attached libc through `gdb.objfiles()`, filter both on `(long long)$rdi == captured_rcvid`, hold for the declared interval, and release.

An attached control request must succeed before the experiment. Real pulses return `rcvid=0` and are skipped. Unsupported operations and missing secure-policy abilities fail closed.

## Live result

The packaged run used QNX 8.0.0 x86_64 on QEMU with `-accel tcg,thread=single -cpu max -smp 1 -m 512`.

| Evidence | Observed result |
|---|---:|
| Live compressed kernel captures | 12 |
| `_TRACE_CONTROL_DROPPED` events across all captures | 0 |
| Verified 16-byte witness records | 12/12 |
| MCP tool calls | 35 total: 34 succeeded + 1 intentional `-32602` approval refusal |
| Distinct MCP tools exercised | 9/9 |
| `crash1` application result | FAIL, ESRCH=3, SIGSEGV, exit 139 |
| `safe1` application result | PASS, `ACTUATOR_SAFE torque=0.0`, exit 0 |
| Timed experiment-to-trace-pull stage | 8.019 s |
| Verify/render/hash stage | 3.1093824 s |
| Complete timed bundle | **11.1283824 s** |
| Required timing budget | **< 15.0 s** |
| SHA256SUMS coverage | **92/92 files, 0 failed, 0 uncovered** |
| Offline replay | PASS, 12 events, fresh PNG byte identity, no QEMU |
| Unit + fuzz tests | 113 passed, 0 skipped |

The ten boundary experiments pass their transport oracles. The application verdicts intentionally differ for the crash/repair pair: the original client fails, while the reviewed source repair reaches its safe state.

## How it is built

The host package is pure Python 3.10+ standard library. Console wrappers expose the CLI and newline-delimited JSON-RPC 2.0 stdio MCP server. Canonical JSON binds each short-lived, random approval token to the experiment SHA-256 and explicit one-use scopes. Tokens are redacted from the MCP transcript and omitted from evidence.

The two workloads are genuine multi-binary C11 programs:

- `robot-safe-stop`: planner server, pulse generator, watchdog client, and actuator controller. The controller has an organic NULL-pointer defect: `MsgSend` logs ESRCH without writing a reply, `cfg` remains NULL, and the ordinary apply path reads `cfg->torque`. The patch adds a fail-closed ESRCH return and safe-state marker. The MCP loop dry-runs the patch, applies it to a sandbox, runs `qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror`, uploads the new ELF, downloads it, and requires identical SHA-256 digests.
- `vault-resmgr`: an unmodified `dispatch_block` resource manager. Its client arms `_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY` immediately before `read`. The reply stall reaches libc `MsgReplyv` at the selected `rcvid`, and `COMM:SND_PULSE_UN/7` targets `vault_service` rather than `procnto`.

Both workloads and the unfamiliar `sensor_echo` example compile for x86_64 and aarch64le with warnings as errors. The 24-byte `struct _pulse` assertion passes for both target architectures. The planner configures `SCHED_SPORADIC` with an explicit budget and replenishment policy, then fails closed unless the effective policy is confirmed. The sensor's secure-policy plan is `STRUCTURAL` until grants for `PROCMGR_AID_XPROCESS_DEBUG = 64u` and `PROCMGR_AID_XPROCESS_MEM_READ = 65u` are proven.

## Debugging the boundary correctly

The initial blocked receive stops in the leaf `MsgReceive` stub. GDB reads the actual in-flight caller return address as `*(uint64_t *)$rsp` and verifies a call ending exactly there. It does not derive the return address from an assumed five-byte call. Each receive then returns naturally before `$rax` is read as the signed 64-bit result.

The resource-manager evidence preserves `dispatch_block_chid + 147` inside libc. Both stall records include actual libc entry PCs and matching `$rdi` values. Every selected kernel record has a decompressed byte offset, exact hexadecimal bytes, record SHA-256, non-empty official `traceprinter` output, and independent `od` agreement.

The organic crash is captured by the stock dumper. Offline GDB observes SIGSEGV, `$rax=0`, runtime PC `0x1a2d2d2c11`, and `main+400`. PIE arithmetic derives load base `0x1a2d2d2000`; versioned `addr2line-2.43.0` resolves true file VMA `0xc11` to `actuator_ctl.c:64`. The complete frame is retained in `witness_diff.json` and printed on the card.

## Evidence and interoperability

The 1800×1500 Witness Card has separate control/fault lanes, distinct control and fault receive IDs, symbolic and hexadecimal `ret_site` details, populated `MsgReply` and `MsgReplyv` panels, explicit `COMM:SND_PULSE_UN/7` evidence targeting `vault_service`, exact PC/file-VMA/source details, and the real capture filename and offset. The `/usr/bin/rsvg-convert` PNG was rendered twice with byte-identical output and visually inspected for clipping, overlap, and border overflow; offline replay independently renders the retained SVG and requires the same PNG bytes.

`witness.pcapng` uses SHB version 1.0, IDB `LINKTYPE_USER0=147`, snaplen 16, and twelve byte-exact 16-byte EPBs. The Lua dissector registers `wtap.USER0` (`45`) and uses `subtree:add_le(...)` for little-endian fields.

Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.

## Reproduce and inspect

```bash
bin/qnx-witness verify artifacts/live-e2e
bin/qnx-witness replay artifacts/live-e2e
(cd artifacts/live-e2e && sha256sum -c SHA256SUMS)
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -B -m unittest discover -s tests -v
scripts/preflight_check.py
```

`README.md` documents the architecture, all nine tools, and the three MCP prompts. `skills/qnx-witness/SKILL.md` and `.mcp.json` make it a drop-in agent skill. `codelab/qnx-witness.md` is the QNX Codelabs-format tutorial; `CODELAB.md` provides the full image-build, live-MCP, packet, card, and offline replay procedure. `artifacts/live-e2e/` includes the compressed captures and core, complete MCP transcript, debugger logs, raw verification logs, build logs, repair receipt, diff, cards, packets, timing, and final manifest.

The 2:09 demonstration video is built from a fresh live run of the same matrix on QNX 8.0 under QEMU: real MCP requests, console output, the crash frame, the rebuild receipt, kernel bytes, and offline verify/replay. Timings in the video come from that run; the table above describes the checked-in bundle.

## Submission package

- `SUBMISSION_ANSWERS.md` — the field-by-field Devpost answer sheet: name, pitch, About, 25 tags, gallery captions, all Step 3 answers, and the pre-submit checklist.
- `YOUTUBE_COPY.md` — title options, description with the §4.6(i) scope paragraph, chapter timestamps, tags, and launch posts.
- `assets/qnx-witness-demo.mp4`, `assets/qnx-witness-demo.vtt`, `assets/qnx-witness-demo.srt` — the film and its captions.
- `assets/youtube-thumbnail.png` (1280 × 720) and `assets/devpost-thumbnail.png` (1500 × 1000).
- `assets/gallery/` — seven 1920 × 1080 stills for the Devpost gallery. They are renders of the retained recorded evidence in `artifacts/live-e2e/`, not new captures, and every number in them comes from the checked-in `demo_timing.json`, `live_summary.json`, and `kev_verify_crash1.txt`.

## What was learned

A useful agent boundary is a semantic IPC event, not an arbitrary process fault. Natural receive return preserves blocking behavior; explicit pulse filtering protects occurrence selection; reply breakpoints need the full 64-bit receive ID; and a safe-state claim needs a fixed application oracle. Raw byte provenance and offline replay make the result inspectable after the guest is gone.

## Next steps

Additional workload manifests can describe further receive/reply sites without changing the nine-tool interface. Future work can add more packet filters and broader compile-only IPC examples while retaining the approval, control, raw-byte, oracle, and replay gates.

## Compliance and license

All experiments, outcomes, and timings are scoped to the included QNX 8.0 x86_64 QEMU TCG configuration. No cross-operating-system comparison or benchmark is made, consistent with QNX §4.6(i). ARM support is a compile check only.

No QNX SDK binaries, target images, private keys, or raw approval tokens are distributed. New source is MIT licensed under Paul Jones.
