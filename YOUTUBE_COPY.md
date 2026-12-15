# QNX Witness — YouTube and launch copy

Upload [qnx-witness-demo.mp4](./assets/qnx-witness-demo.mp4) with [youtube-thumbnail.png](./assets/youtube-thumbnail.png) as the custom thumbnail and [qnx-witness-demo.vtt](./assets/qnx-witness-demo.vtt) as the English subtitle track. A plain `.srt` copy sits beside it at [qnx-witness-demo.srt](./assets/qnx-witness-demo.srt) for tools that want that format.

## Title options

1. The Server Dies Mid-Request: Can Your QNX Robot Survive It? (QNX 8.0)
2. QNX Witness: Let an AI Agent Break Your Robot on Purpose — Then Prove the Fix
3. One Killed Server, One Real Crash: Debugging QNX IPC Boundaries with Evidence

## YouTube description

```text
On QNX, programs talk by passing messages. So the question every robot team should ask is: what happens if the server dies right after it accepts a command?

QNX Witness answers it with a real experiment on a real QNX 8.0 guest, and gives you a receipt for every claim.

An AI coding agent connects over MCP, scans the C code, and plans one precise experiment: kill the planner the instant it receives a command. The plan gets a SHA-256 fingerprint and nothing runs yet. Only a human can approve it, and a forged or reused approval is refused. Then a disposable QNX 8.0 guest boots, the debugger waits at the exact receive boundary, and the kernel trace starts recording.

The planner dies — and the actuator controller crashes too, because it never checked the failed send and read a NULL pointer. The crash dump is pulled back and decoded offline straight to actuator_ctl.c:64.

Then the repair: a reviewed patch applied in a sandbox after a dry run, rebuilt with qcc and warnings as errors, uploaded to the guest, and downloaded again to prove the bytes match. Same experiment, same fingerprint. This time the controller cuts torque to zero and exits cleanly. FAIL becomes PASS.

Every verdict points to the exact 16 bytes in the kernel trace, checked by two independent tools. Twelve live captures, zero dropped events. Then turn the target off: verify and replay re-check every hash and every verdict offline.

What you will see

- 0:00 The question: the server dies right after it accepts a command.
- 0:19 An agent plans one experiment; a human approves it; a forged approval is refused.
- 0:45 A real bug, caught on a real QNX 8.0 guest, decoded to one line of C.
- 1:10 Patch, rebuild with qcc, rerun, and prove FAIL becomes PASS.
- 1:37 Evidence you can check without the target: kernel bytes, hashes, offline replay.

Open the source https://github.com/pauljones0/qnx-witness
Read the codelab https://github.com/pauljones0/qnx-witness/blob/main/codelab/qnx-witness.md
Follow Paul Jones https://github.com/pauljones0

QNX Non-Commercial Development License §4.6(i). Every experiment, verdict and timing in this film describes QNX Witness, the tool built for this project, running on QNX 8.0.0 x86_64 under QEMU with TCG. The 11.13 s bundle figure is this tool's own end-to-end evidence stage against its own 15 s budget. No measurement, benchmark or functional evaluation of the QNX operating system itself is published or implied. ARM support is a compile check only.

Capture provenance: the checked-in bundle in artifacts/live-e2e/ was recorded on 2026-12-10 and is hash-locked by SHA256SUMS at 92 of 92 files. The timings shown in this film come from that bundle; the fail-to-pass rerun seen on screen is from a separate fresh live run of the same matrix.

Narration: synthesized for this film (edge-tts). Music and sound effects: synthesized for this film, no third-party samples.
Wireshark® is a registered trademark of the Wireshark Foundation. QNX Witness is an independent project and is not affiliated with or endorsed by the Wireshark Foundation. QNX Witness writes standard .pcapng files and ships an optional Lua dissector for teams that open captures in Wireshark®.
```

<!-- TODO: add Devpost URL -->
<!-- TODO: add LinkedIn URL -->
<!-- TODO: add the published YouTube URL here and in README.md and DEVPOST_SUBMISSION.md -->

## Chapter timestamps to paste into the description

```text
0:00 What if the server dies mid-request?
0:19 An agent plans it, a human approves it
0:45 A real bug, caught on real QNX
1:10 Patch, rebuild, rerun, prove
1:37 Evidence you can check without the target
```

## Tags

QNX, QNX 8.0, IPC, message passing, kernel tracing, secpol, GDB, AI agent, MCP, developer tooling, embedded systems, crash dump, codelab, hackathon

## LinkedIn

On QNX, programs talk by passing messages. So what happens if the server dies right after it accepts a command?

I built QNX Witness to answer that with evidence instead of a hunch. An AI coding agent plans one precise experiment — kill the planner the instant it receives a command — and a human has to approve it before anything runs. A disposable QNX 8.0 guest boots, the debugger stops at the exact receive boundary, and the kernel trace records what happened.

The planner died, and the actuator controller crashed with it: it never checked the failed send and read a NULL pointer. The crash dump decoded straight to actuator_ctl.c:64. Then a reviewed patch, a real qcc rebuild, a byte-verified upload, and the identical experiment rerun. FAIL became PASS under the same fingerprint.

Every verdict cites the exact 16 bytes in the kernel trace, and the whole bundle replays offline without the target.

Watch the two-minute film, then build it from the codelab: https://github.com/pauljones0/qnx-witness

<!-- TODO: add YouTube URL -->
<!-- TODO: add Devpost URL -->

## X thread

**1/3**

On QNX, programs talk by passing messages. What happens if a server dies right after it accepts a command? Most teams find out in the field. QNX Witness makes it an experiment you can run on purpose, with a human approval gate. https://github.com/pauljones0/qnx-witness

**2/3**

A real QNX 8.0 guest, a real crash. The planner died mid-request, the actuator controller never checked the failed send, and it read a NULL pointer. The crash dump decoded to actuator_ctl.c:64. A reviewed patch, a real qcc rebuild, and the same experiment rerun: FAIL → PASS.

**3/3**

Every verdict is pinned to the exact 16 bytes in the kernel trace, checked by two independent tools. Turn the target off and verify + replay still re-check every hash. Free codelab, nine MCP tools, standard-library Python: https://github.com/pauljones0/qnx-witness/blob/main/codelab/qnx-witness.md
