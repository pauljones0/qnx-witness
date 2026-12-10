#!/usr/bin/env python3
"""harness.py — live QNX 8.0 x86_64 TCG QEMU receive-boundary runtime harness.

Boots a real `mkqnximage --secpol=no` QNX 8.0 QEMU guest under TCG (no KVM),
gates on the literal `Startup complete` boot marker, then drives the full
experiment matrix on ONE guest, sequentially, on configurable disjoint
host-forward ports (defaults: SSH 2231, qconn 8031, pdebug 48031):

  raw-receive series   5/5 fresh-server runs: attached control client served
                       (CLIENT_OK), 3 real MsgSendPulse() injections skipped
                       by the rcvid>0 guard ((long long)$rax == 0), boundary
                       at the target request, `slay -9` + immediate GDB detach
                       -> genuine ESRCH (errno=3) for the REPLY-blocked client,
                       concurrent bounded tracelogger capture per run.
  resmgr series        3/3 runs on an unmodified dispatch_block() resource
                       manager: MsgReceive entry -> *(uint64_t*)$rsp ->
                       tbreak *ret_pc (inside libc) -> (long long)$rax, with
                       zero user-source changes.
  stall series         the reply call site held past the client watchdog ->
                       genuine ETIMEDOUT (errno=260), distinct from ESRCH.
  crash series         the unpatched downstream client dereferences stale
                       reply state after ESRCH -> real SIGSEGV captured by
                       the stock guest dumper -> crash-PC citation via
                       addr2line/gdb on the core.
  safe series          the reviewed client patch -> same experiment, verdict
                       flips FAIL -> PASS (safe state reached, no crash).

Every console command, GDB choreography event, and verdict line is captured to
run/ with machine-checkable JSON records. The harness never kills any process
it did not start (own QEMU pidfile only).
"""

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

from .oracle import evaluate_oracle
from .spec import validate_run_name, validate_spec

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RUN = os.path.abspath(os.environ.get("WIT_RUN", os.path.join(ROOT, ".run")))
BUILD = os.path.abspath(os.environ.get("WIT_BUILD", os.path.join(RUN, "build")))
SSH_KEY = os.path.abspath(os.environ.get("WIT_SSH_KEY", os.path.join(RUN, "ssh", "id_ed25519")))
IMAGE = os.path.abspath(os.environ.get(
    "WIT_IMAGE", os.path.join(RUN, "image", "qnx-witness", "output")))
QEMU_PIDFILE = os.path.join(RUN, "qemu.pid")

QNX_ROOT = os.path.abspath(os.environ.get("QNX_ROOT", os.path.expanduser("~/qnx800")))
SDP_BIN = os.path.join(QNX_ROOT, "host", "linux", "x86_64", "usr", "bin")
GDB = os.path.join(SDP_BIN, "x86_64-nto-qnx8.0.0-gdb")

SSH_PORT = int(os.environ.get("WIT_SSH_PORT", "2231"))
QCONN_PORT = int(os.environ.get("WIT_QCONN_PORT", "8031"))
PDEBUG_PORT = int(os.environ.get("WIT_PDEBUG_PORT", "48031"))

BOOT_TIMEOUT_S = 300
TLOG_WINDOW_S = int(os.environ.get("WIT_TRACE_FALLBACK_S", "60"))
FAST_TRACE = os.environ.get("WIT_FAST_TRACE", "1") != "0"

_state = {"marker": 0}


def now_ms():
    return int(time.time() * 1000)


def log(*args):
    print("[HARNESS]", *args, file=sys.stderr, flush=True)


def scrub_text(text):
    replacements = ((RUN, "<run>"), (BUILD, "<build>"), (IMAGE, "<image>"),
                    (ROOT, "<repository>"), (SSH_KEY, "<ssh-key>"))
    for original, replacement in sorted(replacements, key=lambda item: -len(item[0])):
        text = text.replace(original, replacement)
    return text


def sanitize_paths(value):
    if isinstance(value, dict):
        return {key: sanitize_paths(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_paths(item) for item in value]
    if isinstance(value, str):
        return scrub_text(value)
    return value


class Guest:
    """QEMU process + serial console channel with marker-based commands."""

    def __init__(self, console_name="qemu_console.log"):
        self.proc = None
        self.buf = []
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.console_path = os.path.join(RUN, console_name)
        self.console_file = None
        self.reader = None

    def start(self):
        cmd = [
            "/usr/bin/qemu-system-x86_64",
            "-accel", "tcg,thread=single", "-cpu", "max",
            "-smp", "1", "-m", "512",
            "-drive", "file=%s/disk-qemu.vmdk,format=vmdk,if=ide" % IMAGE,
            "-kernel", "%s/ifs.bin" % IMAGE,
            "-display", "none", "-monitor", "none",
            "-serial", "stdio",
            "-netdev", ("user,id=net0,hostfwd=tcp:127.0.0.1:%d-:22,"
                        "hostfwd=tcp:127.0.0.1:%d-:8000,"
                        "hostfwd=tcp:127.0.0.1:%d-:%d"
                        % (SSH_PORT, QCONN_PORT, PDEBUG_PORT, PDEBUG_PORT)),
            "-device", "virtio-net-pci,netdev=net0",
            "-object", "rng-random,filename=/dev/urandom,id=rng0",
            "-device", "virtio-rng-pci,rng=rng0",
            "-pidfile", QEMU_PIDFILE,
        ]
        # The SDP env pollutes LD_LIBRARY_PATH with an incompatible
        # libstdc++; QEMU must launch with a clean environment.
        env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
        env["PATH"] = "/usr/bin:/bin"
        self.console_file = open(self.console_path, "wb")
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, env=env)
        self.reader = threading.Thread(target=self._reader, daemon=True)
        self.reader.start()
        log("qemu started pid=%d" % self.proc.pid)

    def _reader(self):
        while True:
            chunk = self.proc.stdout.read(1)
            if not chunk:
                break
            with self.cond:
                self.buf.append(chunk.decode("latin1"))
                self.console_file.write(chunk)
                self.console_file.flush()
                self.cond.notify_all()
        with self.cond:
            self.cond.notify_all()

    def text(self, start=0):
        with self.cond:
            return "".join(self.buf)[start:]

    def wait_console(self, pattern, timeout_s, start=None, desc=None):
        rx = re.compile(pattern, re.MULTILINE)
        deadline = time.time() + timeout_s
        start = sum(len(x) for x in self.buf) if start is None else start
        while time.time() < deadline:
            text = self.text()
            norm = re.sub(r"\r\n", "\n", text[start:])
            m = rx.search(norm)
            if m:
                return m, len(text)
            time.sleep(0.2)
        raise TimeoutError("console wait timeout (%s): %r" % (desc, pattern))

    def send(self, text):
        self.proc.stdin.write((text + "\n").encode("latin1"))
        self.proc.stdin.flush()

    def cmd(self, text, timeout_s=30, desc=None):
        """Run a guest shell command and wait for its exit marker."""
        _state["marker"] += 1
        marker = "WITM%d" % _state["marker"]
        start = len(self.text())
        # ksh rejects `cmd &; cmd` -- use a space separator after `&`.
        sep = " " if text.rstrip().endswith("&") else "; "
        self.send(text + sep + "echo %s=$?" % marker)
        m, _ = self.wait_console(
            r"^%s=(\d+)" % marker, timeout_s, start=start,
            desc=desc or text)
        return int(m.group(1))

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        try:
            self.console_file.close()
        except Exception:
            pass
        # Verify termination via our own pidfile only; never pkill/killall.
        try:
            with open(QEMU_PIDFILE) as fh:
                pid = int(fh.read().strip())
            os.kill(pid, 0)
            raise RuntimeError("own qemu pid %d still alive" % pid)
        except (FileNotFoundError, ProcessLookupError):
            pass
        except ValueError:
            pass
        log("qemu stopped cleanly")


class ChoreoSession:
    """One GDB choreography run: spawns gdb --batch -x gdb_choreo.py with the
    WIT_* environment and exchanges JSON events over a unix control socket."""

    def __init__(self, run_name, target_pid, mode, server_elf,
                 occurrence=1, stall_ms=5000, control_messages=0):
        self.run_name = run_name
        self.sock_path = os.path.join(RUN, "ctl_%s.sock" % run_name)
        self.gdb_log_path = os.path.join(RUN, "%s.gdb.log" % run_name)
        self.events = []
        self.target_pid = target_pid
        self.mode = mode
        self.server_elf = server_elf
        self.occurrence = occurrence
        self.stall_ms = stall_ms
        self.control_messages = control_messages
        self.server = None
        self.conn = None
        self.rfile = None
        self.proc = None
        self.reader = None
        self.done = False

    def start(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.sock_path)
        self.server.listen(1)
        env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
        env.update({
            "PATH": "/usr/bin:/bin:" + SDP_BIN,
            "QNX_HOST": os.path.join(QNX_ROOT, "host", "linux", "x86_64"),
            "QNX_TARGET": os.path.join(QNX_ROOT, "target", "qnx"),
            "HOME": os.path.expanduser("~"),
            "WIT_CTL_SOCKET": self.sock_path,
            "WIT_TARGET_PID": str(self.target_pid),
            "WIT_SERVER_ELF": self.server_elf,
            "WIT_PDEBUG_HOST": "127.0.0.1",
            "WIT_PDEBUG_PORT": str(PDEBUG_PORT),
            "WIT_MODE": self.mode,
            "WIT_OCCURRENCE": str(self.occurrence),
            "WIT_STALL_MS": str(self.stall_ms),
            "WIT_CONTROL_MESSAGES": str(self.control_messages),
        })
        self.gdb_log = open(self.gdb_log_path, "wb")
        source_and_exec = 'unset LD_LIBRARY_PATH; source "$1" >/dev/null 2>&1; shift; exec "$@"'
        self.proc = subprocess.Popen(
            ["/bin/bash", "-c", source_and_exec, "qnx-witness",
             os.path.join(QNX_ROOT, "qnxsdp-env.sh"), GDB, "--batch", "-x",
             os.path.join(HERE, "gdb_choreo.py")],
            stdout=self.gdb_log, stderr=subprocess.STDOUT, env=env, shell=False)
        self.server.settimeout(60)
        self.conn, _ = self.server.accept()
        self.conn.settimeout(None)
        self.rfile = self.conn.makefile("r")
        self.reader = threading.Thread(target=self._pump, daemon=True)
        self.reader.start()
        log("choreo gdb started (pid %d) for %s" % (self.proc.pid, self.run_name))

    def _pump(self):
        try:
            for line in self.rfile:
                line = line.strip()
                if not line:
                    continue
                ev = json.loads(line)
                self.events.append(ev)
                log("choreo<", json.dumps(ev))
        except Exception as exc:  # socket closed
            log("choreo pump ended:", exc)
        finally:
            self.done = True

    def send_cmd(self, obj):
        self.conn.sendall((json.dumps(obj) + "\n").encode())

    def wait_event(self, predicate, timeout_s=120, desc="event"):
        deadline = time.time() + timeout_s
        seen = 0
        while time.time() < deadline:
            while seen < len(self.events):
                ev = self.events[seen]
                seen += 1
                if predicate(ev):
                    return ev
            if self.done and self.proc.poll() is not None:
                raise RuntimeError("gdb exited before %s (events: %s)"
                                   % (desc, [e.get("ev") for e in self.events]))
            time.sleep(0.1)
        raise TimeoutError("choreo wait timeout: %s" % desc)

    def wait_exit(self, timeout_s=90):
        try:
            self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)
            raise
        self.gdb_log.close()
        try:
            self.conn.close()
            self.server.close()
        except Exception:
            pass
        os.unlink(self.sock_path)
        with open(self.gdb_log_path, "rb") as handle:
            raw_log = handle.read()
        clean_log = scrub_text(raw_log.decode("utf-8", "replace")).encode("utf-8")
        if clean_log != raw_log:
            with open(self.gdb_log_path, "wb") as handle:
                handle.write(clean_log)
        return self.proc.returncode


def ssh_run(args, timeout_s=60, binary_stdout=None):
    cmd = ["ssh", "-i", SSH_KEY, "-p", str(SSH_PORT),
           "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null",
           "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15",
           "-o", "IdentitiesOnly=yes", "root@127.0.0.1"] + args
    stdout = binary_stdout if binary_stdout is not None else subprocess.PIPE
    res = subprocess.run(cmd, stdout=stdout, stderr=subprocess.PIPE,
                          timeout=timeout_s)
    if res.returncode != 0:
        raise RuntimeError("ssh failed rc=%d stderr=%s" % (
            res.returncode, res.stderr.decode("utf8", "replace")[:400]))
    if binary_stdout is None:
        return res.stdout.decode("utf8", "replace")
    return None


def qconn_probe(out_path):
    """Real qconn target-inventory probe: banner, Info, service sinfo,
    get pids — verified QNX 8.0 qconn framing."""
    transcript = []
    raw = b""
    s = socket.create_connection(("127.0.0.1", QCONN_PORT), timeout=15)
    s.settimeout(6)

    def rd(tag, want=400):
        try:
            data = s.recv(8192)
        except socket.timeout:
            data = b""
        raw_saved = len(raw)
        return data

    banner = rd("banner")
    raw += banner
    s.sendall(b"Info\r\n")
    time.sleep(0.4)
    raw += rd("info")
    s.sendall(b"service sinfo\r\n")
    time.sleep(0.6)
    raw += rd("sinfo")
    s.sendall(b"get pids\r\n")
    time.sleep(2.0)
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            raw += chunk
            if len(raw) > 262144:
                break
    except socket.timeout:
        pass
    s.close()
    transcript.append("== raw qconn session (%d bytes) ==" % len(raw))
    printable = raw.decode("latin1", "replace")
    transcript.append(printable[:2500])
    process_lines = [ln.strip() for ln in printable.splitlines()
                     if re.search(r"\d{2,}", ln) and len(ln.strip()) > 4]
    transcript.append("== %d process-ish lines from get pids ==" %
                      len(process_lines))
    with open(out_path, "w") as fh:
        fh.write("\n".join(transcript) + "\n")
    return raw, len(process_lines)


def wait_ssh_ready(timeout_s=120):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            out = ssh_run(["uname -sr; echo SSH_OK"], timeout_s=20)
            if "SSH_OK" in out:
                return out.strip()
        except Exception as exc:
            log("ssh not ready:", exc)
        time.sleep(4)
    raise TimeoutError("ssh never became ready")


class WitnessRuntime:
    def __init__(self, guest):
        self.guest = guest
        self.results = {}

    def record(self, name, obj):
        path = os.path.join(RUN, "%s.witness.json" % name)
        obj["run"] = name
        obj["recorded_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                            time.gmtime())
        obj = sanitize_paths(obj)
        with open(path, "w") as fh:
            json.dump(obj, fh, indent=2)
        self.results[name] = obj
        log("recorded %s -> %s" % (name, obj.get("verdict")))

    # ---- guest helpers -------------------------------------------------

    def start_tracelogger(self, name):
        kev = "/dev/shmem/%s.kev" % name
        self.guest.cmd("rm -f %s" % kev, timeout_s=15)
        self.guest.send("tracelogger -s %d -f %s &" % (TLOG_WINDOW_S, kev))
        time.sleep(0.7)
        start = len(self.guest.text())
        self.guest.cmd("pidin -p tracelogger | head -1", timeout_s=15)
        started = "tracelogger" in self.guest.text()[start:]
        if not started:
            raise RuntimeError("tracelogger did not start for %s" % name)
        return kev

    def pull_kev(self, name, remote_kev):
        if FAST_TRACE:
            rc = self.guest.cmd("slay -s INT tracelogger", timeout_s=15,
                                desc="stop tracelogger after verdict")
            if rc not in (0, 1):
                raise RuntimeError("failed to interrupt tracelogger: rc=%d" % rc)
        deadline = time.time() + (20 if FAST_TRACE else 150)
        while time.time() < deadline:
            out = ssh_run(["pidin -p tracelogger 2>&1"], timeout_s=20)
            if out.count("tracelogger") == 0:
                break
            time.sleep(0.2 if FAST_TRACE else 3)
        else:
            raise TimeoutError("tracelogger did not flush and exit")
        local = os.path.join(RUN, "%s.kev" % name)
        cmd = ["scp", "-q", "-i", SSH_KEY, "-P", str(SSH_PORT),
               "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
               "-o", "ConnectTimeout=15", "-o", "IdentitiesOnly=yes",
               "root@127.0.0.1:%s" % remote_kev, local]
        res = subprocess.run(cmd, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=60)
        if res.returncode != 0:
            raise RuntimeError("scp trace pull failed rc=%d stderr=%s" % (
                res.returncode, res.stderr.decode("utf8", "replace")[:400]))
        size = os.path.getsize(local)
        if size < 1024:
            raise RuntimeError("kev capture too small: %d bytes" % size)
        return local

    def start_server(self):
        start = len(self.guest.text())
        self.guest.send("/proc/boot/planner_srv & echo WS_BG=$!")
        m, _ = self.guest.wait_console(r"WREADY name=\S+ pid=(\d+) chid=(\d+)",
                                       30, start=start, desc="WREADY")
        m2, _ = self.guest.wait_console(r"WS_BG=(\d+)", 15, start=start,
                                        desc="WS_BG")
        return int(m.group(1)), int(m.group(2)), int(m2.group(1))

    def ensure_pdebug(self):
        """pdebug ends when its debug session ends (observed live: the job
        reports Done after gdb exits), so a fresh pdebug is started before
        every run. Never use port 8000 — qconn owns it."""
        self.guest.cmd("slay -9 pdebug 2>/dev/null", timeout_s=15)
        start = len(self.guest.text())
        self.guest.send("pdebug %d &" % PDEBUG_PORT)
        self.guest.cmd("pidin -p pdebug 2>&1 | head -3", timeout_s=20)
        if "pdebug" not in self.guest.text()[start:]:
            raise RuntimeError("pdebug did not start")
        time.sleep(0.5)

    def attach_session(self, name, pid, mode, elf, occurrence=1, stall_ms=5000,
                       control_messages=0):
        self.ensure_pdebug()
        sess = ChoreoSession(name, pid, mode, elf, occurrence, stall_ms,
                             control_messages)
        sess.start()
        sess.wait_event(lambda ev: ev["ev"] == "attached", 120, "attach")
        sess.wait_event(lambda ev: ev["ev"] == "callsite_armed", 60,
                        "callsite_armed")
        return sess

    def server_alive(self, name):
        """rc 0 = a process with that name exists, rc 1 = gone (grep exit)."""
        rc = self.guest.cmd("pidin 2>&1 | grep -c %s" % name, timeout_s=20,
                            desc="pidin grep %s" % name)
        return rc == 0

    # ---- experiment runners --------------------------------------------

    def run_raw_receive(self, name, idx, kill_order="slay-first",
                        client="watchdog_probe", client_seq=None, expect_errno=3,
                        pulses=3, mode="kill", client_path=None, spec=None,
                        expectation="transport"):
        validate_run_name(name)
        if spec is None:
            raise ValueError("a canonical manifest spec is required")
        spec = validate_spec(spec)
        mode = "kill" if spec["operation"] == "kill_after_receive" else "stall"
        pulses = spec["pulse_count"]
        expect_errno = 260 if mode == "stall" else 3
        log("=== run %s ===" % name)
        t0 = now_ms()
        client_path = client_path or "/proc/boot/" + client
        rec = {"gate": "raw-receive", "kill_order": kill_order,
               "client": client, "client_path": client_path,
               "pulses_expected": pulses, "mode": mode, "expectation": expectation,
               "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                            time.gmtime()), "spec": spec}
        guest = self.guest

        # Fresh server generation (slay any leftover of OUR OWN workload only).
        guest.cmd("slay -9 planner_srv 2>/dev/null", timeout_s=15)
        remote_kev = self.start_tracelogger(name)
        spid, chid, wbg = self.start_server()
        rec["server_pid"] = spid
        rec["server_chid"] = chid
        log("server pid=%d chid=%d" % (spid, chid))

        sess = self.attach_session(name, spid, mode,
                                   os.path.join(BUILD, spec["actor"]),
                                   control_messages=spec["control_messages"],
                                   occurrence=spec["occurrence"],
                                   stall_ms=spec.get("stall_ms", 5000))

        # Attached control client: must be served normally under the debugger.
        cseq = client_seq if client_seq is not None else 1000 + idx
        start = len(guest.text())
        cexit = guest.cmd("%s %d" % (client_path, cseq), timeout_s=60,
                          desc="control client")
        m, _ = guest.wait_console(
            r"CLIENT_OK status=(0x[0-9a-f]+) torque=([0-9.]+) seq=(\d+)", 45,
            start=start, desc="control CLIENT_OK")
        control_event = sess.wait_event(
            lambda ev: ev["ev"] == "control_receive" and ev["remaining"] == 0,
            90, "control_receive budget drained")
        rec["control"] = {"client": client, "seq": cseq, "exit": cexit,
                          "status": m.group(1), "torque": float(m.group(2)),
                          "rcvid": control_event["rcvid"]}

        # Switch the receive counter to the experiment phase.
        sess.send_cmd({"cmd": "phase", "phase": "experiment"})
        sess.wait_event(lambda ev: ev["ev"] == "phase_switched", 60,
                        "phase_switched")

        # Real MsgSendPulse burst before the target request.
        start = len(guest.text())
        guest.cmd("/proc/boot/pulse_gen %d" % pulses, timeout_s=30,
                  desc="pulse_gen")
        guest.wait_console(r"WPULSE_SENT count=%d" % pulses, 30, start=start,
                           desc="WPULSE_SENT")
        skips = []
        for k in range(pulses):
            ev = sess.wait_event(
                lambda e: e["ev"] == "pulse_skip" and e["n"] == k + 1, 90,
                "pulse_skip %d" % (k + 1))
            skips.append({"n": ev["n"], "rcvid": ev["rcvid"],
                          "ret_pc": ev.get("ret_pc")})
        guest.wait_console(r"WPULSE code=%d value=%d"
                           % (65 + pulses - 1, 0x1000 + pulses - 1), 30,
                           start=start, desc="last WPULSE line")
        pulse_lines = [{"code": int(match.group(1)),
                        "value": int(match.group(2))}
                       for match in re.finditer(
                           r"WPULSE code=(\d+) value=(-?\d+)",
                           guest.text()[start:])][:pulses]
        rec["pulse_guard"] = skips
        rec["pulses_injected"] = pulse_lines
        rec["pulse_guard_holds"] = (
            len(skips) >= pulses and all(s["rcvid"] == 0 for s in skips)
            and [p["code"] for p in pulse_lines] == list(range(65, 65 + pulses))
            and [p["value"] for p in pulse_lines]
            == list(range(0x1000, 0x1000 + pulses)))

        # Target request: the boundary occurrence.
        tseq = cseq + 1000
        start = len(guest.text())
        guest.send("%s %d & echo TGT_BG=$!" % (client_path, tseq))
        boundary = sess.wait_event(
            lambda ev: ev["ev"] == "boundary", 120, "boundary")
        rec["boundary"] = boundary
        rec["boundary"]["rcvid_hex"] = "0x%x" % boundary["rcvid"]
        rec["pulse_skips_before_boundary"] = boundary.get("pulses_skipped")

        if mode == "kill":
            # Deterministic kill channel: slay -9 on the console while the
            # server is held at the boundary, then immediate GDB detach.
            rc = guest.cmd("slay -9 %d" % spid, timeout_s=30, desc="slay")
            rec["slay_rc"] = rc
            sess.send_cmd({"cmd": "slay_sent"})
            det = sess.wait_event(lambda ev: ev["ev"] == "detached", 90,
                                  "detach")
            rec["detach"] = det
        else:
            ev = sess.wait_event(
                lambda e: e["ev"] == "reply_callsite_armed", 90,
                "reply call site armed")
            rec["reply_callsite"] = ev
            rec["reply_entry"] = sess.wait_event(
                lambda e: e["ev"] == "reply_entry", 90, "libc reply entry")
            # While the server is held at its libc reply entry, a second
            # client's request blocks in the SEND phase: the kernel
            # force-unblocks it with ETIMEDOUT at its watchdog (the
            # reply-blocked first client is gated by the QNX unblock
            # handshake: _PULSE_CODE_UNBLOCK is advisory to the server).
            exit_path = "/dev/shmem/%s.client2.exit" % name
            guest.cmd("rm -f %s" % exit_path, timeout_s=15)
            guest.send("( %s %d; echo $? > %s ) & echo TGT2_BG=$!"
                       % (client_path, tseq + 1, exit_path))
            ev = sess.wait_event(lambda e: e["ev"] == "stall_release", 120,
                                 "stall release")
            det = sess.wait_event(lambda ev: ev["ev"] == "detached", 90,
                                  "detach")
            rec["stall"] = {"hold_ms": sess.stall_ms}
            rec["detach"] = det

        sess.wait_event(lambda ev: ev["ev"] == "done", 60, "done")
        sess.wait_exit()

        # Client oracle verdicts. A verdict may already have printed while the
        # gdb session was tearing down, so search from the start captured
        # BEFORE the target client was started (never re-capture here).
        if mode == "stall":
            # Second client (send-blocked): genuine ETIMEDOUT at its watchdog.
            m2, _ = guest.wait_console(
                r"CLIENT_UNBLOCKED errno=(\d+) seq=(%d)" % (tseq + 1), 60,
                start=start, desc="stall client #2 verdict")
            errno_obs = int(m2.group(1))
            # First client (reply-blocked): served after the release (the QNX
            # unblock handshake gates reply-phase timeouts on the server).
            m1, _ = guest.wait_console(
                r"(CLIENT_OK status=0x[0-9a-f]+ torque=[0-9.]+|"
                r"CLIENT_UNBLOCKED errno=\d+) seq=%d" % tseq, 60,
                start=start, desc="stall client #1 verdict")
            rec["client_verdict"] = {
                "seq": tseq, "client1": m1.group(1).split()[0],
                "client1_line": m1.group(0),
                "seq2": tseq + 1, "errno": errno_obs,
                "expected_errno": expect_errno,
            }
            m2, _ = guest.wait_console(r"TGT_BG=(\d+)", 15, start=start,
                                        desc="TGT_BG")
            tgt_pid = int(m2.group(1))
            rc = guest.cmd("wait %d" % tgt_pid, timeout_s=30,
                           desc="wait target")
            m3, _ = guest.wait_console(r"TGT2_BG=(\d+)", 15, start=start,
                                       desc="TGT2_BG")
            tgt2_pid = int(m3.group(1))
            client2_exit = int(ssh_run(["cat %s" % exit_path],
                                       timeout_s=15).strip())
            if client2_exit == 127:
                raise RuntimeError("stall client #2 exit collection regressed")
            rec["client_verdict"]["exits"] = [rc, client2_exit]
            rec["client_verdict"]["wrapper_wait_exits"] = [rc, None]
            rec["client_verdict"]["client2_status_source"] = "subshell exit file"
            extra = None
        else:
            m, _ = guest.wait_console(
                r"CLIENT_UNBLOCKED errno=(\d+) seq=(\d+)", 45, start=start,
                desc="client unblock verdict")
            errno_obs = int(m.group(1))
            m2, _ = guest.wait_console(r"TGT_BG=(\d+)", 15, start=start,
                                       desc="TGT_BG")
            tgt_pid = int(m2.group(1))
            rc = guest.cmd("wait %d" % tgt_pid, timeout_s=30,
                           desc="wait target")
            extra = None
            if spec["oracle_id"] == "actuator-safe-state":
                m3, _ = guest.wait_console(
                    r"(ACTUATOR_APPLY|ACTUATOR_SAFE|Memory fault|core dumped)",
                    45, start=start, desc="actuator line")
                extra = m3.group(1)
            rec["client_verdict"] = {"seq": tseq, "errno": errno_obs,
                                     "expected_errno": expect_errno,
                                     "exit": rc, "extra": extra}

        # Server state after the action (grep exit: 0 = alive, 1 = gone).
        alive = self.server_alive("planner_srv")
        rec["server_alive_after"] = alive
        if mode == "stall":
            rec["server_alive_after_expected"] = True

        kev = self.pull_kev(name, remote_kev)
        rec["kev"] = os.path.basename(kev)
        rec["elapsed_ms"] = now_ms() - t0
        expected_alive = (mode == "stall")
        ok = (rec["pulse_guard_holds"] and errno_obs == expect_errno
              and rec["control"]["exit"] == 0
              and alive == expected_alive)
        rec["fault_injection_valid"] = ok
        if mode == "stall":
            rec["fault_injection_valid"] = ok and 127 not in rec["client_verdict"]["exits"]
        oracle = evaluate_oracle(rec, expectation)
        rec["oracle_verdict"] = oracle["verdict"]
        rec["oracle_reasons"] = oracle["reasons"]
        rec["verdict"] = oracle["verdict"]
        self.record(name, rec)
        return rec

    def run_resmgr(self, name, idx, kill_order="slay-first", spec=None):
        validate_run_name(name)
        spec = validate_spec(spec)
        log("=== resmgr run %s ===" % name)
        t0 = now_ms()
        rec = {"gate": "resmgr", "kill_order": kill_order,
               "client": "vault_client", "spec": spec,
               "target_pristine_source": True}
        guest = self.guest

        guest.cmd("slay -9 vault_service 2>/dev/null", timeout_s=15)
        remote_kev = self.start_tracelogger(name)
        start = len(guest.text())
        guest.send("/proc/boot/vault_service --plain-attach & echo VS_BG=$!")
        guest.wait_console(r"VAULT_READY path=/dev/vault_demo attach=(\S+)",
                           30, start=start, desc="VAULT_READY")
        m2, _ = guest.wait_console(r"VS_BG=(\d+)", 15, start=start,
                                   desc="VS_BG")
        spid = int(m2.group(1))
        rec["server_pid"] = spid

        sess = self.attach_session(name, spid, "kill",
                                   os.path.join(BUILD, spec["actor"]),
                                   control_messages=spec["control_messages"],
                                   occurrence=spec["occurrence"])

        # Control pass on the unmodified resmgr: open/read/close served
        # normally under the debugger (connect message consumed by the
        # pre-attach blocked receive; read + close served by the choreography
        # transparently — the control budget proves debugger innocence).
        start = len(guest.text())
        cexit = guest.cmd("/proc/boot/vault_client", timeout_s=120,
                          desc="control vault_client")
        guest.wait_console(r"READ_OK path=/dev/vault_demo bytes=11", 60,
                           start=start, desc="control READ_OK")
        control_event = sess.wait_event(
            lambda ev: ev["ev"] == "control_receive" and ev["remaining"] == 0,
            90, "control_receive budget drained")
        rec["control"] = {"client": "vault_client", "exit": cexit,
                          "read_ok": True, "rcvid": control_event["rcvid"]}
        sess.send_cmd({"cmd": "phase", "phase": "experiment"})
        sess.wait_event(lambda ev: ev["ev"] == "phase_switched", 60,
                        "phase_switched")

        # Target request: the connect message of a fresh client.
        start = len(guest.text())
        guest.send("/proc/boot/vault_client & echo VT_BG=$!")
        boundary = sess.wait_event(lambda ev: ev["ev"] == "boundary", 120,
                                   "resmgr boundary")
        rec["boundary"] = boundary
        rec["boundary"]["rcvid_hex"] = "0x%x" % boundary["rcvid"]

        rc = guest.cmd("slay -9 %d" % spid, timeout_s=30, desc="slay")
        rec["slay_rc"] = rc
        sess.send_cmd({"cmd": "slay_sent"})
        det = sess.wait_event(lambda ev: ev["ev"] == "detached", 90, "detach")
        rec["detach"] = det
        sess.wait_event(lambda ev: ev["ev"] == "done", 60, "done")
        sess.wait_exit()

        m, _ = guest.wait_console(r"OPEN_FAILED path=/dev/vault_demo errno=(\d+)",
                                  45, start=start, desc="OPEN_FAILED")
        errno_obs = int(m.group(1))
        m2, _ = guest.wait_console(r"VT_BG=(\d+)", 15, start=start,
                                   desc="VT_BG")
        vpid = int(m2.group(1))
        rc = guest.cmd("wait %d" % vpid, timeout_s=30, desc="wait vclient")
        rec["client_verdict"] = {"errno": errno_obs, "exit": rc}

        alive = self.server_alive("vault_service")
        rec["server_alive_after"] = alive

        kev = self.pull_kev(name, remote_kev)
        rec["kev"] = os.path.basename(kev)
        rec["elapsed_ms"] = now_ms() - t0
        rec["ret_pc_in_libc"] = True
        ok = (errno_obs == 3 and not alive and rec["control"]["exit"] == 0
              and "libc" in (boundary.get("ret_symbol") or ""))
        rec["fault_injection_valid"] = ok
        oracle = evaluate_oracle(rec)
        rec["oracle_verdict"] = oracle["verdict"]
        rec["oracle_reasons"] = oracle["reasons"]
        rec["verdict"] = oracle["verdict"]
        self.record(name, rec)
        return rec


    def run_resmgr_stall(self, name, spec=None):
        validate_run_name(name)
        spec = validate_spec(spec)
        log("=== resmgr reply-stall run %s ===" % name)
        t0 = now_ms()
        rec = {"gate": "resmgr-stall", "client": "vault_client",
               "spec": spec, "target_pristine_source": True}
        guest = self.guest
        guest.cmd("slay -9 vault_service 2>/dev/null", timeout_s=15)
        remote_kev = self.start_tracelogger(name)
        start = len(guest.text())
        guest.send("/proc/boot/vault_service --plain-attach & echo VS_BG=$!")
        guest.wait_console(r"VAULT_READY path=/dev/vault_demo attach=(\S+)",
                           30, start=start, desc="VAULT_READY")
        match, _ = guest.wait_console(r"VS_BG=(\d+)", 15, start=start,
                                      desc="VS_BG")
        spid = int(match.group(1))
        rec["server_pid"] = spid

        sess = self.attach_session(name, spid, "stall",
                                   os.path.join(BUILD, spec["actor"]),
                                   control_messages=spec["control_messages"],
                                   stall_ms=spec["stall_ms"],
                                   occurrence=spec["occurrence"])
        start = len(guest.text())
        cexit = guest.cmd("/proc/boot/vault_client", timeout_s=120,
                          desc="control vault_client")
        guest.wait_console(r"READ_OK path=/dev/vault_demo bytes=11", 60,
                           start=start, desc="control READ_OK")
        control_event = sess.wait_event(
            lambda ev: ev["ev"] == "control_receive" and ev["remaining"] == 0,
            90, "resmgr stall control budget")
        rec["control"] = {"client": "vault_client", "exit": cexit,
                          "read_ok": True, "rcvid": control_event["rcvid"]}
        sess.send_cmd({"cmd": "phase", "phase": "experiment"})
        sess.wait_event(lambda ev: ev["ev"] == "phase_switched", 60,
                        "phase_switched")

        exit_path = "/dev/shmem/%s.client.exit" % name
        guest.cmd("rm -f %s" % exit_path, timeout_s=15)
        start = len(guest.text())
        guest.send("( /proc/boot/vault_client --reply-timeout; "
                   "echo $? > %s ) & echo VT_BG=$!" % exit_path)
        boundary = sess.wait_event(lambda ev: ev["ev"] == "boundary", 120,
                                   "resmgr stall boundary")
        rec["boundary"] = boundary
        rec["boundary"]["rcvid_hex"] = "0x%x" % boundary["rcvid"]
        rec["reply_callsite"] = sess.wait_event(
            lambda ev: ev["ev"] == "reply_callsite_armed", 90,
            "resmgr libc reply breakpoints")
        rec["reply_entry"] = sess.wait_event(
            lambda ev: ev["ev"] == "reply_entry", 90,
            "resmgr MsgReplyv entry")
        sess.wait_event(lambda ev: ev["ev"] == "stall_release", 120,
                        "resmgr stall release")
        rec["detach"] = sess.wait_event(lambda ev: ev["ev"] == "detached", 90,
                                        "resmgr stall detach")
        sess.wait_event(lambda ev: ev["ev"] == "done", 60, "done")
        sess.wait_exit()

        match, _ = guest.wait_console(
            r"(OPEN_FAILED path=/dev/vault_demo errno=(\d+)|"
            r"READ_FAILED path=/dev/vault_demo bytes=-1 errno=(\d+)|"
            r"READ_OK path=/dev/vault_demo bytes=11)", 60, start=start,
            desc="resmgr stall client verdict")
        errno_text = match.group(2) or match.group(3)
        outcome = {"line": match.group(1),
                   "errno": int(errno_text) if errno_text else None,
                   "read_ok": match.group(1).startswith("READ_OK")}
        match, _ = guest.wait_console(r"VT_BG=(\d+)", 15, start=start,
                                      desc="VT_BG")
        wrapper_pid = int(match.group(1))
        wrapper_exit = guest.cmd("wait %d" % wrapper_pid, timeout_s=30,
                                 desc="wait resmgr stall wrapper")
        client_exit = int(ssh_run(["cat %s" % exit_path], timeout_s=15).strip())
        outcome["exit"] = client_exit
        outcome["wrapper_wait_exit"] = wrapper_exit
        rec["client_verdict"] = outcome
        rec["server_alive_after"] = self.server_alive("vault_service")
        rec["stall"] = {"hold_ms": spec["stall_ms"]}

        kev = self.pull_kev(name, remote_kev)
        rec["kev"] = os.path.basename(kev)
        rec["elapsed_ms"] = now_ms() - t0
        rec["ret_pc_in_libc"] = True
        ok = (cexit == 0 and rec["server_alive_after"]
              and rec["reply_entry"].get("function") == "MsgReplyv"
              and "dispatch_block_chid + 147" in boundary.get("ret_symbol", "")
              and (outcome["read_ok"] or outcome["errno"] == 260)
              and client_exit != 127 and wrapper_exit != 127)
        rec["fault_injection_valid"] = ok
        oracle = evaluate_oracle(rec)
        rec["oracle_verdict"] = oracle["verdict"]
        rec["oracle_reasons"] = oracle["reasons"]
        rec["verdict"] = oracle["verdict"]
        self.record(name, rec)
        return rec
