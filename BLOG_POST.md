---
slug: qnx-ipc-failure-witness
title: "The Server Died Right After It Received the Message"
description: "How an AI agent plans one QNX 8.0 IPC experiment, a human approves it, and a kernel trace settles the argument about who crashed and why."
keywords: ["QNX 8.0", "IPC", "message passing", "kernel tracing", "AI agent", "crash forensics"]
readingTime: "8 min"
author: "Paul Jones"
---

# The Server Died Right After It Received the Message

The controller crashed with exit 139, and the planner next to it was already gone.

On QNX, processes talk by passing messages. A client sends a request, a server receives it, does the work, replies. Almost every embedded team eventually asks the same question about that exchange: **what happens if the server dies right after it accepts the message, or freezes right before it replies?**

That window is a few microseconds wide. It needs a live kernel to reproduce, so the usual answer is a code review and a guess. And the guess is often wrong in a specific, dangerous way: the client that never checked the failed `MsgSend` keeps running with a NULL pointer and then crashes somewhere else entirely, usually with a stack trace that points at the wrong function.

[![QNX Witness launch film: the server dies mid-request, FAIL becomes PASS](./assets/youtube-thumbnail.png)](./assets/qnx-witness-demo.mp4)

*Two minutes, narrated: [watch the launch film](./assets/qnx-witness-demo.mp4) ([captions](./assets/qnx-witness-demo.vtt)).*

![The Witness Card: one experiment, one verdict, pinned to kernel bytes](./assets/gallery/01-hero-witness-card.png)

| Live captures | Raw kernel records | Dropped control events | Crash → repair | QNX OS benchmarks |
| --- | --- | --- | --- | --- |
| **12** | **2,355,740** | **0** | `exit 139` → `exit 0` | **0** |

[Capture manifest](./artifacts/live-e2e/SHA256SUMS) · [Field-by-field Devpost answers](./SUBMISSION_ANSWERS.md)

## Make the question specific enough to test

"The server crashed" is not a hypothesis. Nothing can be run against it, and nothing can be audited afterwards.

"This server died immediately after receiving occurrence 1 of this `MsgReceive`, at this `rcvid`" is a hypothesis. It names a boundary, an occurrence, and an operation. Once a claim is that narrow, an experiment can test it and a human can check the test.

That is the whole design of QNX Witness. An AI coding agent connects over the Model Context Protocol, scans ordinary C for the receive and reply sites, and writes exactly one canonical experiment. The plan gets a SHA-256 fingerprint and `mutated_or_executed` stays `false`. Nothing has run.

![The agent plans, a human approves](./assets/gallery/02-agent-plans-human-approves.png)

Then a human issues a short-lived, single-use approval token scoped to that exact fingerprint. The agent cannot mint one. In the shipped run the gate was exercised on purpose: a `witness_run` call without a token was refused with `-32602`, and the refusal is part of the recorded evidence rather than something the write-up merely asserts.

The interesting part of an agent gate is not the instruction telling the agent to be careful. It is that the token is bound to a hash, scoped, single-use, and short-lived, and that the failure path gets tested.

## Read the real return address, not a guessed one

The obvious way to find a receive boundary is to assume a five-byte `call` instruction and subtract. That works until the compiler emits a different encoding.

The guest runs under QEMU with `pdebug` attached. The choreography reads the in-flight caller return address straight from the stack as `*(uint64_t *)$rsp`, then verifies a call instruction genuinely ends there before letting the receive return. Only after that natural return is `$rax` read as the signed 64-bit `rcvid`. The selected server is then killed with `slay -9`, or held at the real libc `MsgReply` / `MsgReplyv` entry with `$rdi` equal to that same `rcvid`.

Two details matter more than they look. The first is that `rcvid` is 64-bit, and truncating it would silently attach a reply-stall to the wrong reply or to none. The second is that a resource manager hides its receive inside libc: `dispatch_block` never surfaces a `MsgReceive` symbol in user code at all. The evidence therefore preserves `dispatch_block_chid + 147` inside libc plus the actual libc entry PC and `$rdi` for each stall record, instead of pretending a user-space symbol exists.

## The verdict comes from the kernel, not the prose

Twelve experiments ran on one disposable QNX 8.0.0 x86_64 guest, in a `--secpol=no` image built with `mkqnximage`. Five killed the planner right after a raw receive. One stalled it before the reply. Three killed an unmodified resource manager after dispatch. One stalled the resource manager at `MsgReplyv`, occurrence 2. One produced the organic failure, and one proved the repair.

The organic failure is the one worth following. The actuator controller sends a command to the planner. The planner dies mid-request. The controller logs `ESRCH` from the failed `MsgSend` and never writes a reply, so `cfg` stays NULL. Then the ordinary apply path reads `cfg->torque`.

![A real bug on a real QNX guest](./assets/gallery/03-live-qemu-crash.png)

The stock core dumper names SIGSEGV at `main` with `$rax=0x0`. The runtime PC is `0x1a2d2d2c11`, which is not a file offset. Subtracting the computed load base `0x1a2d2d2000` gives file VMA `0xc11`, which `addr2line` resolves to `actuator_ctl.c:64`. The whole derivation stays in the card rather than presenting only the final line number, because the arithmetic is the part a reviewer might want to dispute.

Every verdict in the bundle is pinned to one exact kernel trace record with a decompressed offset, checked independently by `traceprinter` and by `od` on the decompressed bytes. For the crash capture that is 191,279 records, zero dropped control events, decompressed offset 2337995.

![The verdict pinned to kernel bytes](./assets/gallery/04-kernel-bytes-citation.png)

Provenance beat prose at every step. I ended up preferring a raw trace record with an offset, a hash, and two independent tool confirmations over any amount of readable explanation. Explanation is for humans afterwards; the record is what settles the argument.

## Repair, then rerun under the same fingerprint

The patch is dry-run first, applied inside an explicit sandbox that leaves the source unmodified, rebuilt with `qcc -Wall -Wextra -Werror`, uploaded to the guest, then downloaded again and hashed to prove the bytes arrived intact. The ARM build is a `qcc -Vgcc_ntoaarch64le` compile check and is labelled as such.

![Patch, rebuild with qcc, prove it](./assets/gallery/05-patch-rebuild-upload.png)

Then the identical experiment reruns under the same spec hash. `crash1` FAIL `exit 139` becomes `safe1` PASS `exit 0` with `ACTUATOR_SAFE torque=0.0`.

One thing I deliberately kept: the offline replay must continue to report `crash1` as FAIL. A replay that quietly agreed with the repair would prove nothing. The baseline capture has to stay a failure and only the repaired rerun may flip.

## Turn the target off

The bundle is hash-locked at 92 of 92 files. With no guest and no virtual machine, `verify` and `replay` re-check every hash, reevaluate all twelve application records against their raw witness offsets, and re-render the retained SVG with `rsvg-convert` while requiring byte-for-byte equality with the retained PNG.

![Re-checked offline, without the target](./assets/gallery/06-offline-replay.png)

That is the property I care about most, and it is the one that makes the tool usable in a review. A teammate who does not trust the agent, does not have QNX installed, and does not want to boot anything can still check the claim. If the bundle is tampered with, replay fails.

## What I would not claim

The whole matrix runs in one QEMU/TCG configuration. Reported outcomes are scenario evidence for that configuration. The aarch64le target is compile-checked only. There is no measurement of the QNX operating system itself anywhere in this project, no cross-platform comparison, and no benchmark: every timing quoted describes QNX Witness, the host tool, against its own budget.

Structural evidence is likewise never dressed up as functional proof. For a secure-policy image, `pdebug` attach needs verified grants for `PROCESS_DEBUG` and `PROCESS_MEM_READ`. When those are not proven the plan reports `STRUCTURAL` with `execution_permitted: false` instead of attempting the run and reporting a puzzling failure.

## Take it apart yourself

The codelab is seven runnable steps, from indexing unfamiliar C through to offline replay: [codelab/qnx-witness.md](./codelab/qnx-witness.md). The evidence bundle in `artifacts/live-e2e/` verifies with a standard-library Python 3.10 install and nothing else:

```bash
git clone https://github.com/pauljones0/qnx-witness.git
cd qnx-witness
bin/qnx-witness verify artifacts/live-e2e
bin/qnx-witness replay artifacts/live-e2e
(cd artifacts/live-e2e && sha256sum -c SHA256SUMS)
```

If you only want the shortest version of the argument: a timing bug becomes tractable when you can name the exact boundary, and a claim becomes checkable when you can point at the exact bytes.

QNX Witness writes standard `.pcapng` files and ships an optional Lua dissector for teams that open captures in Wireshark®. Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation.
