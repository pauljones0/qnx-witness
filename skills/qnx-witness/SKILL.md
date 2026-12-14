---
name: qnx-witness
description: "Guide for running human-approved QNX 8.0 IPC fault experiments with the qnx-witness MCP server: index MsgReceive/MsgReceivev/dispatch_block sites, plan kill_after_receive or stall_before_reply, run under GDB on a QEMU guest, repair a crash with qcc, and verify a hash-locked evidence bundle offline. Read this whenever a user asks what happens if a QNX server dies after receive or stalls before reply, debugs a QNX IPC crash, ESRCH, or blocked MsgSend, or wants kernel-trace (.kev) evidence for a QNX fix."
---

# QNX Witness

QNX Witness answers one precise question with target state, not prose: what happens if a selected QNX server exits right after receiving a message, or stalls right before replying?

## Setup

The MCP server is the stdio command `bin/qnx-witness-mcp` (pure Python 3.10+ standard library). The repository root ships `.mcp.json`, so clients that read project MCP configs pick it up automatically. Live runs need a licensed QNX SDP 8.0 (`QNX_ROOT`, default `$HOME/qnx800`) and `qemu-system-x86_64`; offline verification needs neither.

Check the environment before claiming anything about it:

```bash
bin/qnx-witness verify artifacts/live-e2e   # expect "verdict": "PASS"
```

## Rules

1. **Never fabricate an approval token.** `witness_run`, `witness_apply_patch`, and `witness_rebuild_upload` require a one-use, scoped token that only the human issues with `bin/qnx-witness approve --spec ... --spec-hash ...`. Show the spec and hash from `witness_plan`, then wait.
2. **Report only what tools return.** Verdicts, byte offsets, record SHA-256 values, and crash frames come from tool output. Never paraphrase a FAIL into a PASS.
3. **STRUCTURAL is not proof.** On `--secpol=secure`, attach requires `PROCMGR_AID_XPROCESS_DEBUG` (64) and `PROCMGR_AID_XPROCESS_MEM_READ` (65). Without proof, plans are non-executable; say so.
4. **Scope claims** to the QNX 8.0 x86_64 QEMU TCG configuration. Make no cross-operating-system comparisons or benchmarks.

## Workflow

Use the MCP prompts for the guided paths:

| Prompt | Use when |
|---|---|
| `audit_ipc_boundary` | Exploring one receive boundary in a workload |
| `repair_ipc_crash` | Taking a defective run through patch, rebuild, rerun, and diff |
| `assess_secpol_structural` | Explaining a secure-policy STRUCTURAL result |

Tool order for a full loop: `witness_probe` → `witness_index` → `witness_plan` → (human approval) → `witness_run` → `witness_observe` → `witness_apply_patch` → `witness_rebuild_upload` → `witness_run` → `witness_diff` → `witness_export`.

## Adding a workload

Write a `workload.witness.json` next to the C sources declaring each experiment's spec, client, and expectation. The server never infers a plan from a binary name. Run `witness_index` first; only `SUPPORTED` workspaces can execute.
