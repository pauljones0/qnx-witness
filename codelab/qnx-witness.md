id: qnx-witness
title: Witness a QNX IPC Failure with an AI Agent
summary: Boot a disposable QNX 8.0 guest, let an MCP agent kill or stall a server at a chosen receive boundary under human approval, repair the crash with qcc, and verify kernel-trace evidence offline.
categories: Developer Tools, AI & ML
tags: advanced
platforms: QEMU
published: 2026-12-14
featured: false
status: published
authors: Paul Jones
feedback_link: https://github.com/qnx/codelabs/issues

# Witness a QNX IPC Failure with an AI Agent

## Overview
Duration: 2:00


This lab builds the workloads, boots a disposable QNX 8.0 guest under TCG, drives the nine MCP tools, repairs the organic defect, and verifies the resulting bundle offline.

## Prerequisites
Duration: 5:00


Provide a licensed QNX SDP 8.0 at `$HOME/qnx800`, or set `QNX_ROOT` to its location. Install the host commands `qemu-system-x86_64`, `ssh`, `scp`, `ssh-keygen`, `make`, `patch`, `od`, and `/usr/bin/rsvg-convert`. Use `/usr/bin/python3` 3.10 or newer. No Python package installation is needed.

Choose a private runtime directory outside the repository:

```bash
cd /path/to/qnx-witness
scratch="${XDG_CACHE_HOME:-$HOME/.cache}/qnx-witness-codelab"
mkdir -p "$scratch/ssh" "$scratch/logs"
```

Ports 2231, 8031, and 48031 are used for SSH, qconn, and pdebug. Change all three command options if those local ports are occupied.

## Inspect a manifest and index unfamiliar C
Duration: 5:00


The experiment definitions live in `workload.witness.json`; the MCP server does not infer a plan from a binary filename.

```bash
bin/qnx-witness index --workspace workloads/robot-safe-stop
bin/qnx-witness index --workspace workloads/vault-resmgr
bin/qnx-witness index examples/sensor_echo --secpol=secure
bin/qnx-witness index --workspace examples/sensor_echo --secpol=secure
```

The first two indexes report `SUPPORTED`. The sensor reports `STRUCTURAL`: its `MsgReceivev` and `MsgReplyv` sites are real, but no proof of `PROCMGR_AID_XPROCESS_DEBUG = 64u` or `PROCMGR_AID_XPROCESS_MEM_READ = 65u` was supplied. Confirm that its plan is non-executable:

```bash
bin/qnx-witness plan \
  --manifest examples/sensor_echo/workload.witness.json \
  --run structural1
```

Look for `"execution_permitted": false` and `"fail_closed": true`. The cited ability definitions are at `sys/procmgr.h:172-173`, with mappings at lines 269-270.

## Build both target architectures
Duration: 5:00


```bash
scripts/build_targets.sh "$scratch"
```

The log at `$scratch/logs/build_dualarch.txt` contains both `qcc -Vgcc_ntox86_64` and `qcc -Vgcc_ntoaarch64le`, always with `-std=c11 -Wall -Wextra -Werror`. The planner, vault service, and both sensor sources statically assert that `sizeof(struct _pulse) == 24`. Before attaching its name, the planner calls `sched_setscheduler(0, SCHED_SPORADIC, &param)` with priority 20, low priority 10, eight replenishments, a one-second period, and a 100 ms initial budget. It exits unless `sched_getscheduler(0)` confirms `SCHED_SPORADIC`; a live server logs `PLANNER_SCHED policy=4 sporadic=1`. ARM execution is not part of this lab.

Review the organic defect in `actuator_ctl.c`: `cfg` starts as `NULL`; an unreplied `MsgSend` leaves it unchanged, and the ordinary apply path reads `cfg->torque`. Review `patches/safe_stop.patch` separately. There is no prebuilt repaired client.

The resource manager retains its ordinary `dispatch_block` loop. In `vault_client.c`, `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, ...)` is armed immediately before the `read` boundary.

## Build the disposable guest image
Duration: 10:00


```bash
ssh-keygen -q -t ed25519 -N '' -f "$scratch/ssh/id_ed25519"
scripts/build_qemu_image.sh "$scratch" "$scratch/ssh/id_ed25519.pub"
```

The builder uses `mkqnximage --clean --secpol=no` for this disposable debugging guest with `PATH` restricted to the QNX host tools and `/usr/bin:/bin`, so unrelated host tool directories do not enter the build transcript. That policy setting makes the experiment setup visible rather than hiding a policy denial. The private key and images remain in the runtime directory.

## Run the complete live MCP session
Duration: 15:00


```bash
/usr/bin/python3 scripts/run_live_e2e.py \
  --scratch "$scratch" \
  --ssh-port 2231 --qconn-port 8031 --pdebug-port 48031
```

QEMU runs with single-threaded TCG, `-cpu max`, one vCPU, and 512 MB. The driver launches `qnx-witness-mcp` on stdio and performs these operations:

1. `initialize`, `tools/list`, and resource discovery.
2. `witness_probe`: SSH identity, native qconn requests, pdebug readiness, and policy mode.
3. `witness_index` for both workloads and the secure sensor fallback.
4. `witness_plan` for every experiment, producing canonical spec hashes without executing.
5. A missing-hash CLI refusal and an invalid-token MCP refusal.
6. `witness_run` for `rawrecv1` through `rawrecv5`, `stall1`, `resmgr1` through `resmgr3`, and `resmgr_stall1`.
7. `witness_run` for `crash1`, the stock dumper core pull, offline GDB, and versioned `addr2line` citation.
8. `witness_observe`, approved `witness_apply_patch`, and approved `witness_rebuild_upload`.
9. `witness_run` for `safe1`, followed by `witness_diff` and `witness_export`.

The session transcript is `artifacts/live-e2e/logs/mcp_session.jsonl`. Token fields contain `[redacted]`; the receipt stored in the bundle contains no token or token digest.

## Inspect the debugger and kernel evidence
Duration: 10:00


For a raw server, GDB captures the in-flight caller return address from `*(uint64_t *)$rsp`, verifies a call ending at that address, and uses the captured return site for each receive. The receive returns naturally. Pulses return `rcvid=0` and are skipped; message occurrences use positive 64-bit receive IDs.

For a kill, the console issues `slay -9 <server-pid>` and GDB detaches immediately. `KER_CALL:SIGNAL_KILL/26` must contain the selected server PID and signal 9.

For a stall, `MsgReply` and `MsgReplyv` are resolved through `gdb.objfiles()` in the attached `libc.so.6`. Both breakpoints carry `(long long)$rdi == captured_rcvid`. The resource-manager stall must reach `MsgReplyv` from `dispatch_block_chid + 147`, and its `COMM:SND_PULSE_UN/7` record must target `vault_service`.

Inspect the records:

```bash
bin/qnx-witness observe --run-dir artifacts/live-e2e --run crash1 --limit 1
bin/qnx-witness observe --run-dir artifacts/live-e2e --limit 5
```

Each record includes the decompressed `.kev` byte offset, exact 16-byte hexadecimal value, record SHA-256, non-empty `traceprinter` line, and independent `od` match. Every capture has zero `_TRACE_CONTROL_DROPPED` events.

## Verify the repair and core citation
Duration: 5:00


`crash1` is an application **FAIL**: `ESRCH=3`, SIGSEGV, and exit 139. The core frame preserves runtime PC, `$rax`, `$_siginfo`, PIE load base, true file VMA, and source line. File VMA is computed as:

```text
runtime_main = runtime_pc - main_symbol_offset
load_base = runtime_main - file_main_vma
crash_file_vma = runtime_pc - load_base
```

`safe1` is an application **PASS** only after the reviewed patch, fresh `qcc` compilation, SCP upload, downloaded-file SHA-256 match, and the observed `ACTUATOR_SAFE torque=0.0` marker with exit 0. Both runs share one canonical spec hash.

```bash
bin/qnx-witness diff --run-dir artifacts/live-e2e
```

## Inspect the timed card and packets
Duration: 5:00


`demo_timing.json` measures experiment start through the fault, fast trace stop/SCP pull, byte verification, first Witness Card SVG/PNG, and timed-file hashing. The measured value must be greater than zero and less than 15.0 seconds. `witness_card.timed.png` retains that first render. The final `witness_card.png` displays the measured value afterward; it does not retroactively change the timed pass.

The SVG has separate control/fault lanes, distinct receive IDs, the symbolic and hexadecimal `ret_site`, both populated stall panels, explicit `COMM:SND_PULSE_UN/7` resource-manager evidence, the complete crash PC/file-VMA/source citation, and the exact capture filename and byte offset. The PNG renderer is run twice and compared byte-for-byte.

`witness.pcapng` contains one SHB 1.0, one IDB with `LINKTYPE_USER0=147` and snaplen 16, and one 16-byte EPB per verified witness. To use the Lua dissector, install `tools/wireshark/qnx_witness.lua` in your personal Wireshark plugins directory and open the PCAPNG. It registers `wtap.USER0` (`45`) and decodes fields little-endian with `subtree:add_le(...)`.

Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.

## Verify and replay offline
Duration: 5:00


Shut down the live guest before this step; neither command uses it.

```bash
bin/qnx-witness verify artifacts/live-e2e
bin/qnx-witness replay artifacts/live-e2e
(cd artifacts/live-e2e && sha256sum -c SHA256SUMS)
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -B -m unittest discover -s tests -v
scripts/preflight_check.py
```

Verification checks the complete manifest, raw compressed captures, offsets and record hashes, PCAPNG byte equality, application outcomes, core frame, timing, and PNG identity. Replay reevaluates each deterministic oracle without generating a replacement verdict, renders `witness_card.svg` to a temporary PNG through `env -u LD_LIBRARY_PATH /usr/bin/rsvg-convert`, and requires exact equality with `witness_card.png`.

All results are scoped to this QNX 8.0 x86_64 QEMU TCG configuration, consistent with QNX §4.6(i). No cross-operating-system comparison or benchmark is made.

## Clean up
Duration: 2:00


The E2E server terminates only its own QEMU process. After confirming that it has exited, remove the private runtime directory:

```bash
rm -rf -- "$scratch"
```

The repository's `.gitignore` excludes runtime images, private keys, builds, raw approvals, sockets, PID files, and Python cache files.
