"""Offline core-frame extraction and position-independent VMA arithmetic."""

from __future__ import annotations

import gzip
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

HEX_RE = re.compile(r"0x[0-9a-fA-F]+")


def pie_file_vma(runtime_pc: int, main_offset: int, file_main_vma: int) -> dict[str, int]:
    values = (runtime_pc, main_offset, file_main_vma)
    if any(type(value) is not int or value < 0 for value in values):
        raise ValueError("addresses and offsets must be non-negative integers")
    if main_offset > runtime_pc:
        raise ValueError("main offset exceeds runtime PC")
    runtime_main = runtime_pc - main_offset
    load_base = runtime_main - file_main_vma
    file_vma = runtime_pc - load_base
    if load_base < 0 or load_base % 4096:
        raise ValueError("derived PIE load base is negative or not page aligned")
    if file_vma < 0:
        raise ValueError("derived file VMA is negative")
    return {"runtime_pc": runtime_pc, "runtime_main": runtime_main,
            "file_main_vma": file_main_vma, "load_base": load_base, "file_vma": file_vma}


def parse_nm(text: str, symbol: str = "main") -> int:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", symbol):
        raise ValueError("invalid symbol")
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == symbol:
            return int(parts[0], 16)
    raise ValueError(f"symbol {symbol} is absent from nm output")


def parse_gdb_frame(text: str) -> dict[str, Any]:
    register = re.search(r"^rip\s+(0x[0-9a-fA-F]+)\s+[^<]*<main\+(\d+)>", text, re.MULTILINE)
    if register is None:
        register = re.search(r"^\$rip\s*=\s*[^0]*?(0x[0-9a-fA-F]+).*?<main\+(\d+)>", text, re.MULTILINE)
    if register is None:
        raise ValueError("GDB output lacks a rip <main+offset> citation")
    pc = int(register.group(1), 16)
    offset = int(register.group(2))
    source = re.search(r"#0\s+0x[0-9a-fA-F]+.*? at ([^:\n]+):(\d+)", text)
    if source is None:
        raise ValueError("GDB output lacks frame-zero source attribution")
    rax = re.search(r"^rax\s+(0x[0-9a-fA-F]+)", text, re.MULTILINE)
    signal = re.search(r"\$_siginfo\.si_signo\s*=\s*(\d+)|\$\d+\s*=\s*(\d+)", text)
    return {"runtime_pc": pc, "main_offset": offset,
            "source": f"{Path(source.group(1)).name}:{source.group(2)}",
            "rax": int(rax.group(1), 16) if rax else None,
            "signal": int(next(group for group in signal.groups() if group)) if signal else None}


def _with_sdp(executable: str, arguments: list[str]) -> list[str]:
    parts = Path(executable).resolve().parents
    env = parts[5] / "qnxsdp-env.sh" if len(parts) > 5 else Path("unavailable")
    if not env.is_file():
        return [executable, *arguments]
    command = 'unset LD_LIBRARY_PATH; source "$1" >/dev/null 2>&1; shift; exec "$@"'
    return ["/bin/bash", "-c", command, "qnx-witness", str(env), executable, *arguments]


def cite_core(core: str | Path, executable: str | Path, output_dir: str | Path,
              *, gdb: str, addr2line: str, nm: str = "nm",
              source_dir: str | Path | None = None) -> dict[str, Any]:
    core_path, executable_path = Path(core).resolve(strict=True), Path(executable).resolve(strict=True)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    if core_path.suffix == ".gz":
        expanded = out / "crash1.core"
        with gzip.open(core_path, "rb") as source, expanded.open("wb") as target:
            shutil.copyfileobj(source, target)
        core_path = expanded
    args = [gdb, "--batch", "-ex", "set pagination off"]
    if source_dir is not None:
        args += ["-ex", f"set substitute-path . {Path(source_dir).resolve(strict=True)}"]
    args += ["-ex", f"core {core_path}", "-ex", f"file {executable_path}",
             "-ex", "bt", "-ex", "frame 0", "-ex", "info registers rip rax rdi rsi",
             "-ex", "x/i $pc", "-ex", "p $_siginfo.si_signo"]
    result = subprocess.run(_with_sdp(gdb, args[1:]), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=90, shell=False)
    gdb_text = result.stdout
    (out / "crash1.core.gdb.txt").write_text(gdb_text, encoding="utf-8")
    if result.returncode != 0:
        raise ValueError("GDB core inspection failed")
    frame = parse_gdb_frame(gdb_text)
    nm_result = subprocess.run([nm, str(executable_path)], check=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, timeout=30, shell=False)
    frame.update(pie_file_vma(frame["runtime_pc"], frame["main_offset"],
                              parse_nm(nm_result.stdout)))
    address = f"0x{frame['file_vma']:x}"
    a2l = subprocess.run(_with_sdp(addr2line, ["-e", str(executable_path), "-f", "-C", address]),
                         check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, timeout=30, shell=False)
    lines = [line for line in a2l.stdout.splitlines() if line.strip()]
    if len(lines) < 2 or ":" not in lines[-1] or "??" in lines[-1]:
        raise ValueError("addr2line returned no source citation")
    frame["addr2line"] = {"function": lines[-2], "source": lines[-1], "file_vma": address,
                          "output": a2l.stdout}
    frame["tools"] = {"gdb": Path(gdb).name, "addr2line": Path(addr2line).name,
                      "nm": Path(nm).name}
    frame["runtime_pc_hex"] = f"0x{frame['runtime_pc']:x}"
    frame["load_base_hex"] = f"0x{frame['load_base']:x}"
    frame["verified"] = frame["signal"] == 11
    if not frame["verified"]:
        raise ValueError("core does not record SIGSEGV")
    log = (f"GDB_EXECUTABLE={Path(gdb).name}\n" + gdb_text
           + f"\nPIE load base: 0x{frame['load_base']:x}\n"
           + f"crash PC file VMA: 0x{frame['runtime_pc']:x} - 0x{frame['load_base']:x} = {address}\n"
           + f"ADDR2LINE_EXECUTABLE={Path(addr2line).name}\nADDR2LINE_FILE_VMA={address}\n"
           + a2l.stdout + "CRASH_FRAME_DONE\n")
    (out / "crash_frame.txt").write_text(log, encoding="utf-8")
    return frame
