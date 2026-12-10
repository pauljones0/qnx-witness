# gdb_choreo.py — deterministic IPC receive-boundary interposition executed by
# GDB 14.2 embedded Python (PY_OK) against a live QNX 8.0 x86_64 QEMU guest.
#
# The choreography implements machine return-PC interposition derived entirely
# from live registers, stack, and disassembly — never from symbol lookup:
#
#   1. attach <pid> over the legacy QNX Debugging Protocol (target qnx
#      HOST:PORT). The attach stop lands inside the kernel-blocked MsgReceive
#      stub (observed live: pc = <MsgReceive+13>, the `ret`; $rax = 14, the
#      MsgReceivev kernel call number).
#   2. At that stop the leaf stub has pushed nothing, so *(uint64_t*)$rsp is
#      the caller's return address for the in-flight receive:
#        raw MsgReceive() loop      -> a return site inside the server binary
#        dispatch_block() resmgr    -> dispatch_block_chid+0x93 INSIDE libc
#                                      (dispatch_block_chid calls MsgReceive@plt)
#   3. The call instruction ending exactly at that return site is verified by
#      disassembly (x/2i ret_site-5 -> `call <MsgReceive@plt>`), giving the
#      persistent receive call-site breakpoint; ret_site remains the captured
#      entry-stop value for every receive, regardless of call encoding.
#   4. Per receive: tbreak *ret_site; continue — the blocking receive
#      completes NATURALLY (never `finish` from a breakpoint planted on the
#      syscall instruction: that empirically aborts the blocking receive
#      with -1), then (long long)$rax is the full 64-bit rcvid:
#        0    -> pulse: skipped, never counted, never targeted
#        > 0  -> real message: occurrence k of the experiment phase
#        < 0  -> error return: recorded, re-armed, bounded
#   5. Control phase: WIT_CONTROL_MESSAGES control-client messages are served
#      transparently under the debugger (proving debugger innocence), then the
#      harness switches the receive counter to the experiment phase.
#   6. At the declared occurrence: emit the WITNESS boundary marker (message
#      in hand, no reply sent), then the declared action:
#        kill  — the harness delivers `slay -9 <pid>` on the guest console
#                channel (the deterministic kill channel; GDB `signal
#                SIGKILL` empirically leaves the process alive on this stack
#                and is never used), then this script detaches immediately so
#                the pending SIGKILL lands with the message in hand, before
#                any reply.
#        stall — arm libc MsgReply and MsgReplyv entry breakpoints filtered
#                by (long long)$rdi == captured_rcvid, continue, hold for the
#                declared interval (client watchdogs expire kernel-side), then
#                detach.
#
# Parameters arrive via environment variables set by the host harness:
#   WIT_CTL_SOCKET        unix socket back to the harness (JSON lines)
#   WIT_TARGET_PID        server pid to attach
#   WIT_SERVER_ELF        host-side unmodified server ELF (for `file`)
#   WIT_PDEBUG_HOST/PORT pdebug TCP endpoint for `target qnx`
#   WIT_MODE              kill | stall
#   WIT_CONTROL_MESSAGES  control-client messages served before experiment phase
#   WIT_OCCURRENCE        experiment-phase message occurrence at the boundary
#   WIT_STALL_MS          stall hold for MODE=stall
#
# All protocol events are newline-delimited JSON on the control socket.

import gdb  # noqa: E402  (GDB embedded Python)

import json
import os
import re
import socket
import sys
import time


def log(*args):
    print("[CHOREO]", *args, file=sys.stderr, flush=True)


CTL_PATH = os.environ.get("WIT_CTL_SOCKET")
TARGET_PID = int(os.environ.get("WIT_TARGET_PID", "0"))
SERVER_ELF = os.environ.get("WIT_SERVER_ELF", "")
PDEBUG_HOST = os.environ.get("WIT_PDEBUG_HOST", "127.0.0.1")
PDEBUG_PORT = os.environ.get("WIT_PDEBUG_PORT", "48031")
MODE = os.environ.get("WIT_MODE", "kill")
CONTROL_MESSAGES = int(os.environ.get("WIT_CONTROL_MESSAGES", "0"))
OCCURRENCE = int(os.environ.get("WIT_OCCURRENCE", "1"))
STALL_MS = int(os.environ.get("WIT_STALL_MS", "5000"))


ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
ctl.connect(CTL_PATH)
ctl_file = ctl.makefile("rw")


def emit(ev, **fields):
    obj = {"ev": ev}
    obj.update(fields)
    ctl_file.write(json.dumps(obj) + "\n")
    ctl_file.flush()
    log("emit", json.dumps(obj))


def recv_cmd():
    line = ctl_file.readline()
    if not line:
        raise RuntimeError("control socket closed by harness")
    return json.loads(line)


def gexec(cmd, echo=True):
    log("gdb:", cmd)
    return gdb.execute(cmd, to_string=not echo)


def show_state(label):
    """Print a compact stop-state block into the gdb transcript."""
    print("\n[STOP] %s" % label, flush=True)
    try:
        gexec("x/i $pc")
        gexec("info symbol $pc")
        gexec("p (long long)$rax")
    except gdb.error:
        pass


def read_ret_pc():
    return int(gdb.parse_and_eval("*(unsigned long long *)$rsp"))


def read_rcvid():
    return int(gdb.parse_and_eval("(long long)$rax"))


def info_sym(addr):
    try:
        return gdb.execute("info symbol %d" % addr, to_string=True).strip()
    except gdb.error:
        return "unknown"


def disasm_pairs(start_addr, count):
    """Disassemble count instructions from start_addr and return
    [(addr, text), ...]."""
    out = gdb.execute("x/%di %d" % (count, start_addr), to_string=True)
    pairs = []
    for line in out.splitlines():
        m = re.match(r"\s*(?:=>)?\s*0x([0-9a-f]+)(?:\s+<[^>]*>)?:\s*(.*)", line)
        if m:
            pairs.append((int(m.group(1), 16), m.group(2).strip()))
    return pairs


def resolve_receive_boundary():
    """Derive the receive call site + return site from the attach stop.

    At the attach stop the thread is blocked inside the leaf MsgReceive stub
    at its `ret`, so *(uint64_t*)$rsp is the caller's return address for the
    in-flight receive. The `call <MsgReceive@plt>` instruction ending exactly
    at that address is verified by disassembly (byte-scanned backwards if the
    direct -5 probe does not verify).
    """
    pc = int(gdb.parse_and_eval("$pc"))
    rsp = int(gdb.parse_and_eval("$rsp"))
    ret_site = int(gdb.parse_and_eval("*(unsigned long long *)$rsp"))
    stub_sym = info_sym(pc)
    ret_sym = info_sym(ret_site)
    emit("attach_stop", pc=pc, rsp=rsp, ret_site=ret_site, pc_symbol=stub_sym,
         ret_site_symbol=ret_sym)
    gexec("x/2i %d" % pc)
    gexec("x/2i %d" % (ret_site - 5))

    call_site = None
    evidence = ""
    # Direct probe: a rel32 call is 5 bytes, so the call ends at ret_site.
    pairs = disasm_pairs(ret_site - 5, 2)
    if (len(pairs) == 2 and "call" in pairs[0][1]
            and pairs[1][0] == ret_site):
        call_site = pairs[0][0]
        evidence = "call@%#x -> ret@%#x: %s" % (pairs[0][0], ret_site,
                                                pairs[0][1])
    else:
        # Byte-scan backwards for a call instruction ending at ret_site.
        for back in range(16, 1, -1):
            pairs = disasm_pairs(ret_site - back, 6)
            for i in range(len(pairs) - 1):
                if "call" in pairs[i][1] and pairs[i + 1][0] == ret_site:
                    call_site = pairs[i][0]
                    evidence = "call@%#x -> ret@%#x: %s" % (
                        pairs[i][0], ret_site, pairs[i][1])
                    break
            if call_site is not None:
                break
    if call_site is None:
        raise RuntimeError(
            "cannot verify a call instruction ending at ret_site %#x "
            "(pc sym: %s, ret sym: %s)" % (ret_site, stub_sym, ret_sym))
    return call_site, ret_site, evidence, stub_sym, ret_sym


def libc_load_bias(attach_pc):
    """Resolve the attached libc's relocation from the live MsgReceive stop."""
    attach_symbol = info_sym(attach_pc)
    match = re.search(r"MsgReceive \+ (\d+)", attach_symbol)
    if not match:
        raise RuntimeError("attach stop is not a MsgReceive offset: %s"
                           % attach_symbol)
    receive_offset = int(match.group(1))
    for obj in gdb.objfiles():
        if not obj.filename.endswith("/libc.so.6"):
            continue
        symbol = obj.lookup_global_symbol("MsgReceive",
                                          gdb.SYMBOL_FUNCTIONS_DOMAIN)
        if symbol is not None:
            address = int(symbol.value().address)
            bias = attach_pc - receive_offset - address
            if bias & 0xfff:
                raise RuntimeError("libc bias is not page aligned: %#x" % bias)
            return bias, obj.filename
    raise RuntimeError("attached libc.so.6 has no MsgReceive symbol")


def arm_reply_breakpoints(captured_rcvid, attach_pc):
    """Stop at libc MsgReply/MsgReplyv only for the captured SysV rcvid."""
    bias, libc_path = libc_load_bias(attach_pc)
    breakpoints = []
    records = []
    for name in ("MsgReply", "MsgReplyv"):
        obj = next(obj for obj in gdb.objfiles() if obj.filename == libc_path)
        symbol = obj.lookup_global_symbol(name, gdb.SYMBOL_FUNCTIONS_DOMAIN)
        if symbol is None:
            raise RuntimeError("attached libc has no %s symbol" % name)
        address = int(symbol.value().address) + bias
        symbol_at_address = info_sym(address)
        if name not in symbol_at_address or "libc.so.6" not in symbol_at_address:
            raise RuntimeError("bad %s resolution %#x: %s"
                               % (name, address, symbol_at_address))
        bp = gdb.Breakpoint("*%d" % address)
        bp.condition = "(long long)$rdi == %d" % captured_rcvid
        breakpoints.append(bp)
        records.append({"function": name, "addr": address,
                        "symbol": symbol_at_address,
                        "condition": bp.condition})
        gexec("x/2i %d" % address)
    gexec("info breakpoints")
    return breakpoints, records


def main():
    gexec("set pagination off")
    gexec("set confirm off")
    gexec("set print thread-events off")
    gexec("set remotetimeout 120")
    # An externally generated SIGKILL (slay -9) must be passed through to the
    # target if the debug session routes it through gdb.
    gexec("handle SIGKILL nostop noprint pass")
    gexec("handle SIGTERM nostop noprint pass")

    t_start = time.time()
    # Load the host-side ELF first so `attach` resolves symbols/DWARF from the
    # unmodified build (the guest path is not readable from the host).
    if SERVER_ELF:
        gexec("file %s" % SERVER_ELF)
    gexec("target qnx %s:%s" % (PDEBUG_HOST, PDEBUG_PORT))
    gexec("attach %d" % TARGET_PID)
    emit("attached", pid=TARGET_PID,
         elapsed_ms=int((time.time() - t_start) * 1000))
    show_state("after_attach")
    attach_pc = int(gdb.parse_and_eval("$pc"))

    call_site, ret_site, call_evidence, stub_sym, ret_sym = \
        resolve_receive_boundary()
    gexec("break *%d" % call_site)
    emit("callsite_armed", call_site=call_site, ret_site=ret_site,
         evidence=call_evidence, stub_symbol=stub_sym,
         ret_site_symbol=ret_sym,
         note="ret_site comes from *(uint64_t *)$rsp at entry; every receive "
              "uses that captured address, independent of call encoding")

    # Let the in-flight (pre-attach) receive complete naturally at its
    # return site: this is control-client message #1.
    gexec("tbreak *%d" % ret_site)
    gexec("continue")
    show_state("inflight_receive_return")
    emit("entry_hit", phase="control", ret_site=ret_site)

    phase = "control"
    control_budget = CONTROL_MESSAGES
    occurrence = 0
    pulse_skips = 0
    recv_errors = 0
    rcvid = read_rcvid()
    first = True

    while True:
        if first:
            # Currently stopped at the in-flight receive's return site.
            first = False
        else:
            # Currently stopped at the receive call-site breakpoint.
            if phase == "control" and control_budget == 0:
                cmd = recv_cmd()
                if cmd.get("cmd") != "phase" or cmd.get("phase") != "experiment":
                    raise RuntimeError("expected phase command, got %r" % (cmd,))
                phase = "experiment"
                emit("phase_switched", phase="experiment")
            gexec("tbreak *%d" % (ret_site))
            gexec("continue")  # the blocking receive completes naturally
            show_state("receive_return")
            rcvid = read_rcvid()

        if rcvid == 0:
            if phase == "experiment":
                pulse_skips += 1
                show_state("pulse_skip_%d" % pulse_skips)
                emit("pulse_skip", n=pulse_skips, rcvid=0, ret_pc=ret_site)
            else:
                emit("control_pulse_skip", ret_pc=ret_site)
            gexec("continue")  # server handles the pulse and re-enters receive
            continue
        if rcvid < 0:
            recv_errors += 1
            emit("recv_error", rcvid=rcvid, ret_pc=ret_site, n=recv_errors)
            if recv_errors >= 10:
                raise RuntimeError(
                    "MsgReceive keeps returning %d (10x) — aborting" % rcvid)
            gexec("continue")
            continue

        if phase == "control" and control_budget > 0:
            control_budget -= 1
            emit("control_receive", remaining=control_budget, rcvid=rcvid)
            gexec("continue")
            continue

        occurrence += 1
        emit("receive_return", occurrence=occurrence, rcvid=rcvid,
             ret_pc=ret_site, ret_symbol=info_sym(ret_site))
        if occurrence < OCCURRENCE:
            gexec("continue")
            continue
        break

    # Boundary: the target message is in hand; no reply has been sent.
    print("\n===== WITNESS:receive-return rcvid=%d occurrence=%d =====" %
          (rcvid, occurrence))
    emit("boundary", occurrence=occurrence, rcvid=rcvid,
         ret_pc=ret_site, ret_symbol=info_sym(ret_site),
         call_site=call_site, call_evidence=call_evidence,
         elapsed_ms=int((time.time() - t_start) * 1000),
         pulses_skipped=pulse_skips)

    if MODE == "kill":
        # The harness issues `slay -9 <pid>` on the guest console channel and
        # confirms; then detach immediately so the kill lands with the
        # received message still unreplied.
        cmd = recv_cmd()
        if cmd.get("cmd") != "slay_sent":
            raise RuntimeError("expected slay_sent, got %r" % (cmd,))
        emit("slay_confirmed", pid=TARGET_PID)
        detach_error = None
        try:
            gexec("detach")
        except gdb.error as exc:
            detach_error = str(exc)
        emit("detached", detach_error=detach_error,
             elapsed_ms=int((time.time() - t_start) * 1000))
    elif MODE == "stall":
        reply_bps, reply_records = arm_reply_breakpoints(rcvid, attach_pc)
        emit("reply_callsite_armed", captured_rcvid=rcvid,
             breakpoints=reply_records,
             evidence="libc MsgReply and MsgReplyv entry breakpoints; "
                      "SysV AMD64 rcvid is (long long)$rdi")
        gexec("continue")
        reply_pc = int(gdb.parse_and_eval("$pc"))
        reply_rdi = int(gdb.parse_and_eval("(long long)$rdi"))
        reply_symbol = info_sym(reply_pc)
        if reply_rdi != rcvid or "libc.so.6" not in reply_symbol:
            raise RuntimeError("reply entry mismatch: pc=%#x rdi=%d symbol=%s"
                               % (reply_pc, reply_rdi, reply_symbol))
        reply_function = ("MsgReplyv" if "MsgReplyv" in reply_symbol
                          else "MsgReply")
        emit("reply_entry", pc=reply_pc, rcvid=reply_rdi,
             function=reply_function, symbol=reply_symbol)
        show_state("libc_reply_entry_stall_hold")
        emit("stall_hold", ms=STALL_MS)
        time.sleep(STALL_MS / 1000.0)
        emit("stall_release")
        gexec("delete")
        detach_error = None
        try:
            gexec("detach")
        except gdb.error as exc:
            detach_error = str(exc)
        emit("detached", detach_error=detach_error,
             elapsed_ms=int((time.time() - t_start) * 1000))
    else:
        raise RuntimeError("unknown mode %r" % MODE)

    emit("done", pulses_skipped=pulse_skips, occurrences=occurrence,
         recv_errors=recv_errors,
         total_elapsed_ms=int((time.time() - t_start) * 1000))
    gdb.execute("quit")


main()
