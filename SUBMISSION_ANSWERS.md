# QNX Witness — ready-to-paste Devpost answers

This is the complete answer sheet for the QNX Witness entry. Paste the answer under each field label. Two placeholders must be replaced before pressing **Submit project**: the public YouTube URL in Step 2 Q5, and the codelab URL in Step 3 Q12 if the repository path changes.

`DEVPOST_SUBMISSION.md` remains the long-form narrative. This file is the field-by-field sheet the form actually asks for.

## Step 1 — Project overview

### Q1 · Project name — 50 / 60 characters

```text
QNX Witness — Human-Approved IPC Failure Forensics
```

### Q2 · Elevator pitch — 136 / 200 characters

```text
Kill a QNX server at the exact instant it receives a message, prove what breaks, repair it, and replay the hash-locked evidence offline.
```

### Q3 · Thumbnail

Upload [assets/devpost-thumbnail.png](./assets/devpost-thumbnail.png).

- PNG, **1500 × 1000**, exact **3:2** ratio.
- **450 KiB**, well below both the 5 MB form limit and the 2 MB production target.
- Renders the `QNX Witness` wordmark, the question `The server dies mid-request. What does your robot do?`, `FAIL → PASS`, the real Witness Card, and the `QNX 8.0 · QEMU · AI AGENT` tag.

## Step 2 — Project details

### Q1 · About the project

````markdown
## Inspiration

On QNX, programs talk by passing messages. A server receives a request, does work, and replies. Almost every embedded team eventually asks the same question: **what happens if that server dies right after it accepts the message, or freezes right before it replies?**

That is the hardest class of bug to find by hand. It is a timing window a few microseconds wide, it needs a live kernel to reproduce, and the usual answer is a code review and a guess. Worse, the guess is often wrong: a client that never checks the failed `MsgSend` keeps running with a NULL pointer and crashes somewhere else entirely.

I built QNX Witness so an AI coding agent can run that experiment on purpose, on a real QNX 8.0 guest, and bring back evidence a human can re-check without trusting the agent. I registered and built this project individually; my registration category is **Developer Tooling & Host Tools**.

## What it does

**One precise question, one controlled experiment, one receipt.**

1. **Index.** `witness_index` scans ordinary C for `MsgReceive`, `MsgReceivev`, and `dispatch_block` boundaries. It reports the receive site, the reply site, and the secure-policy capability gate. Nothing is executed.
2. **Plan.** `witness_plan` writes one canonical experiment: the boundary, the occurrence, and the operation (`kill_after_receive` or `stall_before_reply`). The plan gets a SHA-256 fingerprint. `mutated_or_executed` is `false`, and it stays false until a human approves.
3. **Approve.** A human issues a short-lived, one-use token scoped to that exact `spec_hash`. The agent cannot mint one. A forged, reused, expired, or out-of-scope token is refused, and the refusal is recorded.
4. **Run.** A disposable QNX 8.0 guest boots under QEMU. The debugger attaches through `pdebug`, reads the in-flight caller return address as `*(uint64_t *)$rsp`, verifies a call instruction ends exactly there, and lets the receive return naturally. Only then is `$rax` read as the signed 64-bit `rcvid`. The selected server is killed with `slay -9`, or held at the real libc `MsgReply`/`MsgReplyv` entry with `$rdi` equal to that `rcvid`.
5. **Decide.** The verdict comes from process exit status, console markers, and the stock dumper core. Generated prose is never an oracle.
6. **Repair.** A reviewed patch is dry-run first, applied inside an explicit sandbox, rebuilt with `qcc -Wall -Wextra -Werror`, uploaded, then downloaded again and hashed to prove the bytes match.
7. **Prove.** The identical experiment reruns under the same fingerprint. FAIL becomes PASS.
8. **Replay.** Every verdict is pinned to an exact 16-byte kernel trace record with a decompressed offset, checked independently by `traceprinter` and `od`. Turn the guest off and `verify` plus `replay` still re-check every hash and reproduce every verdict.

The shipped workloads are real multi-binary C11 programs, not stubs: `robot-safe-stop` (planner, pulse generator, watchdog client, actuator controller) and `vault-resmgr` (an unmodified `dispatch_block` resource manager). The actuator defect is organic — `MsgSend` logs ESRCH without writing a reply, `cfg` stays NULL, and the ordinary path reads `cfg->torque`.

## How I built it

**Host side.** Pure Python 3.10+ standard library, no dependencies. `spec.py` and `approval.py` implement canonical JSON hashing and CSPRNG one-use scoped tokens. `index.py` is a generic C scanner with no project-specific rules. `qemu_guest.py` and `gdb_choreo.py` own the QEMU/SSH/qconn/pdebug lifecycle and the receive-return choreography. `kev.py`, `core_cite.py`, and `oracle.py` handle strict `.kev` and `.kev.gz` parsing, PIE-aware GDB/`addr2line` citation, and deterministic outcomes. `pcapng.py`, `card.py`, and `bundle.py` produce PCAPNG 1.0, the Witness Card, full `SHA256SUMS` coverage, verification, and replay.

**Target side.** Four C11 binaries built with `qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror`, compile-checked for `aarch64le` with `qcc -Vgcc_ntoaarch64le`. `mkqnximage --type=qemu --arch=x86_64 --secpol=no` produces a disposable image. QEMU runs `-accel tcg,thread=single -cpu max -smp 1 -m 512`. The planner configures `SCHED_SPORADIC`, confirms the effective policy, and fails closed otherwise. `tracelogger` records the kernel trace, stopped with `slay -s INT tracelogger` after the verdict.

**Agent side.** A newline-delimited JSON-RPC 2.0 stdio MCP server exposes nine tools and three prompts. Every tool rejects unknown or missing keys with `-32602`, handler exceptions return `-32603` without killing the process, and error text never leaks host workspace paths. `skills/qnx-witness/SKILL.md`, `.mcp.json`, `AGENTS.md`, and `CLAUDE.md` make it a drop-in agent skill.

**Evidence provenance.** The checked-in bundle in `artifacts/live-e2e/` was recorded on 2026-12-10 and is hash-locked at 92 of 92 files. Film timings come from that bundle; the on-screen fail-to-pass rerun is a separate fresh live run of the same matrix, and the film says so.

## Challenges I ran into

**A blocked receive does not give you the return address for free.** The obvious approach — assume a five-byte `call` and subtract — breaks the moment the compiler emits a different encoding. I read the actual in-flight caller return address from the stack, then verified a call instruction really ends there before proceeding. That check turned a fragile assumption into a verified precondition.

**`rcvid` is 64-bit and truncation is silent.** `witness_diff` and the reply-stall filter both need the full value. `$rdi` matching against a truncated 32-bit value would have attached to the wrong reply, or none at all.

**A resource manager hides its receive inside libc.** `dispatch_block` never surfaces a `MsgReceive` symbol in user code. The evidence instead preserves `dispatch_block_chid + 147` inside libc, plus the actual libc entry PC and `$rdi` for each stall record.

**PIE made the crash line look unresolvable.** The runtime PC `0x1a2d2d2c11` is not a file offset. Subtracting the computed load base `0x1a2d2d2000` gives file VMA `0xc11`, which the versioned `addr2line-2.43.0` resolves to `actuator_ctl.c:64`. I kept the whole derivation in the card rather than presenting only the final line number.

**The experimental mode had to fail closed.** For `--secpol=secure`, attaching needs verified grants for `PROCMGR_AID_XPROCESS_DEBUG=64` and `PROCMGR_AID_XPROCESS_MEM_READ=65`. When those are not proven, the plan reports `STRUCTURAL` with `execution_permitted=false` instead of attempting the run and reporting a puzzling failure. Structural evidence is never dressed up as functional proof.

**A second reason to distrust "it passed".** The offline replay had to keep `crash1` failing. A replay that quietly agrees with the repair would be worthless, so the card and the replay both state that the baseline capture must stay FAIL and only the repaired rerun flips.

## Accomplishments I'm proud of

- **12 live captures, 0 dropped kernel control events**, 12 of 12 witness records verified, on a real QNX 8.0.0 x86_64 guest under QEMU.
- **A real bug, not a planted one.** `crash1` exits 139 with SIGSEGV, `$rax=0`, and `actuator_ctl.c:64`. `safe1` exits 0 with `ACTUATOR_SAFE torque=0.0`.
- **35 MCP calls across 9 of 9 tools**, including one deliberate `-32602` approval refusal that proves the gate is real.
- **11.1283824 s** for the complete timed evidence bundle against a declared 15 s budget — the tool's own stage, not a QNX measurement.
- **92 of 92 files** covered by `SHA256SUMS`, with offline replay reproducing all 12 records with no guest and no virtual machine.
- **113 tests**, covering approval expiry, forgery, tamper and reuse, PIE arithmetic, corrupt traces, malformed and deeply nested JSON-RPC, traversal and injection negatives, SVG/PNG byte identity, and offline replay.
- **Interoperability without a dependency.** Standard `.pcapng`, twelve byte-exact 16-byte EPBs, and an optional Lua dissector. The built-in inspector needs no external application.
- **Honest scope.** Everything is stated against the one QEMU/TCG configuration that was actually measured, and the ARM build is labelled a compile check.

## What I learned

**A timing bug becomes tractable when you can name the exact boundary.** "The server crashed" is not a hypothesis. "This server died immediately after receiving occurrence 1 of this `MsgReceive`, at this `rcvid`" is. Once the claim is that specific, an automated experiment can test it and a human can audit the test.

**Approval has to be cryptographically boring.** The interesting part of an agent gate is not the prompt telling the agent to be careful. It is that the token is bound to a hash, scoped, single-use, and short-lived, and that the failure path is exercised on purpose in the demo.

**Provenance beats prose.** I ended up preferring a raw 16-byte record with an offset, a hash, and two independent tool confirmations over any amount of readable explanation. Explanation is for humans afterwards; the record is what settles the argument.

## What's next

1. Extend the manifest format so teams can describe additional receive and reply sites without touching the nine-tool interface.
2. Broaden the compile-only IPC example set and add more packet filters over the same `LINKTYPE_USER0` records.
3. Add capture-digest and cited-record regression checks to CI so verdict, offset, and card bytes are diffed on every change.
4. Run the matrix on aarch64le hardware and record a bundle for it, replacing today's compile-only ARM claim.
````

### Q2 · Built with — exactly 25 tags

Paste these individually. The list deliberately uses `pcapng` and `lua` rather than a `Wireshark` tag.

```text
QNX 8.0
QNX SDP 8.0
C11
qcc
QEMU
tracelogger
qconn
pdebug
GDB
secpol
mkqnximage
Python
MCP
JSON-RPC
pcapng
lua
SVG
FFmpeg
Chromium DevTools Protocol
edge-tts
addr2line
aarch64le
SCHED_SPORADIC
Agent Skills
MIT License
```

### Q3 · Try it out URLs

```text
https://github.com/pauljones0/qnx-witness
https://github.com/pauljones0/qnx-witness/blob/main/codelab/qnx-witness.md
https://github.com/pauljones0/qnx-witness/blob/main/CODELAB.md
```

### Q4 · Image gallery — upload in this order

| # | File | Ready-to-paste caption |
| --- | --- | --- |
| 01 | [01-hero-witness-card.png](./assets/gallery/01-hero-witness-card.png) | The whole project in one frame: the server dies mid-request, and the answer arrives as a FAIL to PASS receipt. The Witness Card shown here is the real rendered card from the checked-in bundle. |
| 02 | [02-agent-plans-human-approves.png](./assets/gallery/02-agent-plans-human-approves.png) | The agent plans, a human approves. On the left, `witness_plan` returns `execution_permitted: false` with `spec_hash 29ecffa7f77ed13c…`. On the right, `witness_run` without a token is refused with `-32602`, and `approve` without `--spec-hash` is rejected. |
| 03 | [03-live-qemu-crash.png](./assets/gallery/03-live-qemu-crash.png) | A real bug on a real QNX 8.0.0 x86_64 guest. The planner is killed at the receive boundary, the actuator controller never checks the failed `MsgSend`, and it dereferences a NULL pointer: the stock core dumper names SIGSEGV at `main`, `$rax=0x0`, and `addr2line` resolves it to `actuator_ctl.c:64`. Nothing here is reconstructed. |
| 04 | [04-kernel-bytes-citation.png](./assets/gallery/04-kernel-bytes-citation.png) | The verdict pinned to kernel bytes. 191,279 kernel records, zero dropped control events, decompressed offset 2337995, and the exact 16 bytes `1a08000056069fc310702e0009000000`, independently confirmed by both `traceprinter` and `od`. |
| 05 | [05-patch-rebuild-upload.png](./assets/gallery/05-patch-rebuild-upload.png) | Patch, rebuild with `qcc`, prove it. The same `spec_hash` now flips from `crash1` FAIL `exit 139` SIGSEGV to `safe1` PASS `exit 0` `ACTUATOR_SAFE torque=0.0`. The dry-run-first patch is sandboxed and leaves the source unmodified, a real `qcc -Wall -Wextra -Werror` build passes on both x86_64 and aarch64le, and the upload is verified by downloading it again for a SHA-256 match. |
| 06 | [06-offline-replay.png](./assets/gallery/06-offline-replay.png) | Re-checked offline, without the target. `SHA256SUMS` covers 92 of 92 files, all 12 records replay, and the fresh card PNG is byte-identical to the retained one. `crash1` deliberately stays FAIL. |
| 07 | [07-codelab.png](./assets/gallery/07-codelab.png) | The free QNX Codelabs-format tutorial: seven runnable steps from indexing unfamiliar C to offline replay, with the exact frontmatter a `claat` export expects. |

Every image is **1920 × 1080** and below **5 MB**. Each one is a render of the retained recorded evidence in `artifacts/live-e2e/`; none of them invent a capture.

### Q5 · Demo video URL

```text
PASTE THE PUBLIC YOUTUBE URL HERE BEFORE SUBMITTING
```

Upload guide:

1. Upload `assets/qnx-witness-demo.mp4`. It is **2:09** at **1920 × 1080**, **30 fps**, H.264/AAC, with burned-in captions and a matching subtitle track.
2. Set visibility to **Public**. Private and Unlisted do not satisfy the form instructions.
3. Upload [assets/youtube-thumbnail.png](./assets/youtube-thumbnail.png) as the custom thumbnail (**1280 × 720**).
4. Upload [assets/qnx-witness-demo.vtt](./assets/qnx-witness-demo.vtt) as English subtitles. A `.srt` copy is at [assets/qnx-witness-demo.srt](./assets/qnx-witness-demo.srt).
5. Paste the description, chapter timestamps, and tags from [YOUTUBE_COPY.md](./YOUTUBE_COPY.md). That file already carries the §4.6(i) scope paragraph and the Wireshark® notice.
6. Play the public video in a signed-out browser and confirm the five chapter marks: **0:00** the question, **0:19** plan and approval, **0:45** the real crash, **1:10** patch and rebuild, **1:37** offline evidence.
7. Paste the resulting `https://www.youtube.com/watch?v=…` URL into Q5 and into the README placeholder.

## Step 3 — Additional info

### Q1 · Submitter Type

```text
Individual
```

### Q2 · Submitter Country of Residence

```text
Canada
```

Select only Canada.

### Q3 · Organization name

Leave blank.

### Q4 · Is the project new or did it exist before November 2, 2026?

```text
New
```

### Q5 · If it existed before, explain the prior state and changes

```text
N/A
```

### Q6 · Category

```text
Developer Tooling & Host Tools
```

This entry targets one category prize and one bonus prize, which the rules allow.

### Q7 · Public code repository URL

```text
https://github.com/pauljones0/qnx-witness
```

The repository includes the [MIT License](./LICENSE), the Python host package, both C11 workloads, the disposable-image scripts, the complete capture bundle, and build/run instructions.

### Q8 · Build and run instructions

#### Prerequisites

- **QNX SDP 8.0 / QNX Everywhere 8.0.0**, installed and sourced from `$HOME/qnx800`.
- **QEMU** for the x86_64 target: `qemu-system-x86_64`.
- **Python 3.10 or later**. Verification and replay use the standard library only.
- **OpenSSH**, `make`, `patch`, and `/usr/bin/rsvg-convert`.
- A Linux host for the supplied shell commands and the `mkqnximage` workflow.

#### Verify the checked-in evidence with no target at all

```bash
git clone https://github.com/pauljones0/qnx-witness.git
cd qnx-witness
bin/qnx-witness verify artifacts/live-e2e
bin/qnx-witness replay artifacts/live-e2e
(cd artifacts/live-e2e && sha256sum -c SHA256SUMS)
scripts/preflight_check.py
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -B -m unittest discover -s tests -v
```

`replay` reevaluates all twelve application records and their raw witness offsets, re-renders the retained SVG, and requires a byte-identical PNG. Expect `92/92` in the manifest and `113 passed` from the suite.

#### Build both target architectures

```bash
source "$HOME/qnx800/qnxsdk-env.sh"
scratch="${XDG_CACHE_HOME:-$HOME/.cache}/qnx-witness-live"
mkdir -p "$scratch"
scripts/build_targets.sh "$scratch"
```

This runs `make -B -C <workload> OUT=... all armcheck` for `robot-safe-stop`, `vault-resmgr`, and `examples/sensor_echo`. `all` builds with `qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror`. `armcheck` compile-checks the same sources with `qcc -Vgcc_ntoaarch64le`. The run is expected to end with `DUAL_ARCH_OK`.

#### Build the disposable guest image and run the live matrix

```bash
mkdir -p "$scratch/ssh"
ssh-keygen -q -t ed25519 -N '' -f "$scratch/ssh/id_ed25519"
scripts/build_qemu_image.sh "$scratch" "$scratch/ssh/id_ed25519.pub"
/usr/bin/python3 scripts/run_live_e2e.py --scratch "$scratch" \
  --ssh-port 2231 --qconn-port 8031 --pdebug-port 48031
```

`build_qemu_image.sh` calls `mkqnximage --clean --type=qemu --arch=x86_64 --secpol=no` and restricts `PATH` to the QNX host tools plus `/usr/bin:/bin`. The live driver boots with `-accel tcg,thread=single -cpu max -smp 1 -m 512`, drives the full matrix through MCP, and exports `artifacts/live-e2e/`. Always build a fresh disposable image; never experiment against a golden one.

#### Drive it from an agent

```bash
bin/qnx-witness mcp-serve
```

`.mcp.json` registers the same server for MCP-capable clients, and `skills/qnx-witness/SKILL.md` is the Agent Skills package.

#### Explore the bundle by hand

```bash
bin/qnx-witness index examples/sensor_echo --secpol=secure
bin/qnx-witness plan --manifest workloads/robot-safe-stop/workload.witness.json --run crash1
bin/qnx-witness observe --run-dir artifacts/live-e2e --run crash1 --limit 1
bin/qnx-witness diff --run-dir artifacts/live-e2e
bin/qnx-witness card --run-dir artifacts/live-e2e --out ./card.svg
```

### Q9 · How the project meets the main technology requirement

QNX Witness is a host-based developer tool for QNX 8.0 that runs native QNX 8.0 programs on a QNX 8.0.0 x86_64 guest to answer a QNX-specific question about Neutrino message passing. Every product and API below is implemented in the repository. Film times refer to the 2:09 master, chapter marks listed in `YOUTUBE_COPY.md`.

| QNX 8.0 product or API | Verified implementation | Guest output and demo evidence |
| --- | --- | --- |
| **QNX SDP 8.0 / QNX Everywhere 8.0.0; qcc; x86_64 and aarch64le** | `workloads/robot-safe-stop/Makefile:4` defines `CFLAGS = -V$(VARIANT) -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror`; line 5 defines `ARMFLAGS = -Vgcc_ntoaarch64le …`; `scripts/build_targets.sh:16` runs `make -B -C "$repo/$workload" OUT="$build" all armcheck`. | `artifacts/live-e2e/logs/build_dualarch.txt` ends `DUAL_ARCH_OK` for `robot-safe-stop`, `vault-resmgr`, and `sensor_echo`. `live_summary.json` records `target = QNX 8.0.0 x86_64`. Film **01:10–01:37** shows the `qcc` rebuild inside the repair loop. |
| **Neutrino message passing: `MsgReceive`, `MsgReceivev`, `MsgReply`, `MsgReplyv`, `rcvid`, pulses** | `workloads/robot-safe-stop/planner_srv.c:82` calls `MsgReceive(att->chid, &buf, sizeof buf, NULL)` and returns `rcvid_t`; line 103 calls `MsgReply(rcvid, rsp.status ? EOK : EINVAL, &rsp, sizeof rsp)`. `qnx_witness/gdb_choreo.py:116` reads the caller return site and line 120 reads the signed 64-bit `rcvid`; real pulses return `rcvid=0` and are skipped. | `artifacts/live-e2e/logs/index_robot-safe-stop.json` reports the receive site `planner_srv.c:82 MsgReceive` and the reply site `planner_srv.c:103 MsgReply`. `live_summary.json` records 12 captures and 0 dropped control events. Film **00:00–00:19** states the boundary, and **00:45–01:10** shows the kill landing there. |
| **Resource managers: `resmgr_attach` / `secpol_resmgr_attach` and `dispatch_block`** | `workloads/vault-resmgr/vault_service.c:66–70` selects `resmgr_attach` or `secpol_resmgr_attach` for the same resource; line 86 calls `dispatch_block(context)`. The `resmgr` plans reach the libc reply path at `dispatch_block_chid + 147`. | `artifacts/live-e2e/logs/index_vault-resmgr.json` records the boundary; the `resmgr1–3` and `resmgr_stall1` witness records each carry an actual libc entry PC and matching `$rdi`. Film **00:45–01:10** shows the crash and stall verdicts side by side. |
| **Security policy: `secpol`, secure-mode `mkqnximage`, `PROCMGR_AID_*`** | `scripts/build_qemu_image.sh:23` runs `mkqnximage --clean --type=qemu --arch=x86_64 --secpol=no`. `qnx_witness/index.py:75` computes the policy mode. Attaching under `--secpol=secure` requires proven grants for `PROCMGR_AID_XPROCESS_DEBUG = 64` and `PROCMGR_AID_XPROCESS_MEM_READ = 65`. | `artifacts/live-e2e/logs/index_sensor-echo.json` shows the `STRUCTURAL` outcome with `execution_permitted=false` when the grants are unproven, so the tool fails closed instead of guessing. Film **00:19–00:45** shows the approval gate that governs the same decision. |
| **`tracelogger` / native `.kev` kernel tracing and `traceprinter`** | `qnx_witness/kev.py:32` `read_capture` accepts `.kev` and `.kev.gz`; line 75 `scan_bytes` walks records; line 127 `select_witness` picks the record for the operation and PID; line 141 `_traceprinter` runs the official dumper; line 170 `verify_capture` cross-checks with `od`. | `artifacts/live-e2e/logs/kev_verify_crash1.txt` records `records=191279`, `_TRACE_CONTROL_DROPPED=0`, `witness_offset=2337995`, `hex16=1a08000056069fc310702e0009000000`, `od_match=True`, `traceprinter_match=True`. Film **01:37–02:09** shows those bytes and both confirmations. |
| **`qconn`, `pdebug`, and GDB attach** | `qnx_witness/qemu_guest.py:95` defines the guest lifecycle, line 324 `ssh_run`, line 341 `qconn_probe`; `qnx_witness/gdb_choreo.py:116` and `120` are the two reads that make the experiment exact. `witness_probe` reports SSH identity, native qconn framing, pdebug readiness, and policy mode. | `artifacts/live-e2e/logs/qconn_mcp_probe.txt` is the probe transcript; `artifacts/live-e2e/*.gdb.log` holds the per-run debugger logs. Film **00:45–01:10** shows the debugger stopped at the receive boundary. |
| **Core dumps, PIE load base, and `addr2line`** | `qnx_witness/core_cite.py:70` `cite_core`, line 15 `pie_file_vma`, line 42 `parse_gdb_frame`, line 61 `_with_sdp` for the versioned toolchain binary. | `artifacts/live-e2e/logs/crash_frame.txt` records SIGSEGV, `$rax=0`, runtime PC `0x1a2d2d2c11`, `main+400`, load base `0x1a2d2d2000`, file VMA `0xc11`, resolved by `x86_64-pc-nto-qnx8.0.0-addr2line-2.43.0` to `actuator_ctl.c:64`. Film **00:45–01:10** shows the decode. |
| **`SCHED_SPORADIC` and fail-closed scheduling** | `workloads/robot-safe-stop/planner_srv.c:54` calls `sched_setscheduler(0, SCHED_SPORADIC, &param)`; lines 59–64 re-read the effective policy and abort unless it matches. | The planner refuses to accept messages unless `SCHED_SPORADIC` is confirmed, so a scheduling misconfiguration cannot be silently mistaken for an IPC verdict. Film **00:45–01:10** shows the planner alive and serving before the kill. |
| **QNX Codelabs authoring format** | `codelab/qnx-witness.md` carries `id`, `title`, `summary`, `categories`, `tags`, `platforms`, `published`, `featured`, `status`, `authors`, `feedback_link`, and seven runnable steps. `CODELAB.md` is the long-form procedure. | The metadata block matches what a `claat` export expects. Film **01:37–02:09** shows the codelab and the offline replay together. |

**Scope discipline.** Only two operations are executable: `kill_after_receive` and `stall_before_reply`. Unsupported operations, missing secure-policy abilities, unknown manifests, and absent approvals all fail closed. Every tool rejects unknown or missing argument keys with `-32602`.

**License compliance.** All results and timings are scoped to QNX Witness running on the included QNX 8.0 x86_64 QEMU TCG configuration. The 11.1283824 s figure is this tool's own end-to-end evidence stage against its own 15 s budget. No measurement, benchmark, or functional evaluation of the QNX operating system itself is published or implied, consistent with QNX Non-Commercial License §4.6(i). ARM support is a compile check only.

### Q10 · Upstream project URL — Open-Source Contribution & Ports only

Leave blank (this is not an Open-Source Contribution & Ports entry).

### Q11 · Pull request URL — Open-Source Contribution & Ports only

Leave blank (this is not an Open-Source Contribution & Ports entry).

### Q12 · Codelab URL

```text
https://github.com/pauljones0/qnx-witness/blob/main/codelab/qnx-witness.md
```

For the **Best Codelab / Tutorial** bonus prize. The tutorial is authored with the frontmatter a `claat` export requires, so it can be published in the official `qnx/codelabs` layout without edits.

### Q13 · Likelihood of using QNX again

```text
Very likely
```

### Q14 · Skills or knowledge gained from the hackathon

```text
Significantly
```

### Q15 · AI tools disclosure

I used AI coding, test-generation, and copy-editing assistants for implementation suggestions, refactors, test cases, and editorial revisions across C11, Python, the MCP server, the launch scripts, and the submission materials. I reviewed the resulting changes and verified the delivered work with the native build, MCP, protocol, packet, browser, capture-integrity, and video QA commands listed above.

The launch film's narration was synthesized with **edge-tts**. Music and sound effects are synthesized for this film; no third-party music or samples are used. The film's frames were rendered from a retained recording with a headless Chromium session driven over the DevTools Protocol.

The gallery stills in `assets/gallery/` are renders of the retained recorded evidence in `artifacts/live-e2e/`, produced with the same renderer. They are not new captures and do not represent a synthetic guest output. The timer and verdict values shown in them come from the checked-in `demo_timing.json`, `live_summary.json`, and `kev_verify_crash1.txt`.

Inside the product, **QNX Witness is not a model.** It executes a declared operation and judges the outcome from exit status, console markers, the stock dumper core, and raw kernel records. The AI agent is the caller that plans and requests; the tool's verdicts remain deterministic and replayable without any model present.

### Q16 · Age-of-majority confirmation

- [x] I am at least the age of majority where I reside.

### Q17 · Eligible-jurisdiction confirmation

- [x] I am from an eligible jurisdiction to compete.

### Q18 · Promotion-entity affiliation confirmation

- [x] I am not an employee, representative, or agent of the Promotion Entities of this hackathon (sponsor, administrator, or any affiliates).

## Step 4 — Submit

### Official Rules and Devpost Terms checkbox

- [x] I have read and agree to be bound by the Official Rules and the Devpost Terms of Service.

### Final checklist before pressing "Submit project"

- [ ] Step 1 name is 50 characters, pitch is 136 characters, and the 1500 × 1000 thumbnail is uploaded.
- [ ] Step 2 About is pasted from the fenced block above, with its seven sub-headings intact.
- [ ] Step 2 has exactly 25 tags, three Try it out URLs, and all seven gallery images with the captions above.
- [ ] The demo video is **public on YouTube**, plays in a signed-out browser, and its URL has replaced the placeholder in Step 2 Q5.
- [ ] Step 3 selects `Individual`, `Canada`, `New`, and `Developer Tooling & Host Tools`; organization, Q10, and Q11 are blank.
- [ ] Q8 states QNX 8.0.0, x86_64 QEMU, the aarch64le compile check, the exact toolchain flags, and both the offline and live commands.
- [ ] Q9 keeps the source line numbers, the guest log filenames, and the film chapter marks.
- [ ] Q12 uses the codelab URL for the Best Codelab bonus entry.
- [ ] The public repository shows the [MIT License](./LICENSE) in its About section and stays free to test through judging.
- [ ] `bin/qnx-witness verify artifacts/live-e2e` and `replay` both pass, `sha256sum -c SHA256SUMS` reports 92 of 92 OK, and the suite reports 113 passed.
- [ ] The page contains no cross-OS benchmark and retains the nominative Wireshark® notice below.
- [ ] Q16–Q18 and the Official Rules checkbox are checked. Editing stays open until the deadline.

---

**Trademark notice:** Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.
