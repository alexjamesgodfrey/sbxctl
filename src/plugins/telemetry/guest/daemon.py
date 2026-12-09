#!/usr/bin/env python3
"""In-sandbox telemetry daemon for sbxctl.

Collects hardware resource metrics (CPU, memory, swap, disk, power/energy, network,
load, uptime, process count) and live agent session status via the Program Status
Protocol (OSC 7501) from both Rex terminal blocks and a local Unix socket, then
reports JSON snapshots to the control plane.
"""
from __future__ import annotations

import argparse
import base64
import grp
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

PSP_STATES = ("idle", "working", "done", "blocked", "error", "clear")
PSP_KINDS = ("permission", "question", "auth")
PSP_MAX_SEQUENCE_BYTES = 4096
PSP_MAX_ID_BYTES = 128
PSP_MAX_ID_SEGMENTS = 8
PSP_MAX_APP_BYTES = 32
PSP_MAX_TITLE_BYTES = 192
PSP_MAX_MSG_BYTES = 2048

RAPL_TOP_RE = re.compile(r"^intel-rapl:\d+$")
NON_SPACE_ASCII_RE = re.compile(r"^[\x21-\x7e]+$")
PRINTABLE_ASCII_RE = re.compile(r"^[\x20-\x7e]+$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def read_text(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def read_int(path: str) -> int | None:
    raw = read_text(path)
    if raw is None:
        return None
    s = raw.strip()
    try:
        return int(s)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Program Status Protocol (OSC 7501)


def is_valid_id(val: str) -> bool:
    if not val or len(val.encode("utf-8")) > PSP_MAX_ID_BYTES:
        return False
    segs = val.split("/")
    if len(segs) > PSP_MAX_ID_SEGMENTS:
        return False
    return all(s and NON_SPACE_ASCII_RE.match(s) and s not in (".", "..") for s in segs)


def is_valid_app(val: str) -> bool:
    return bool(val) and len(val.encode("utf-8")) <= PSP_MAX_APP_BYTES and bool(PRINTABLE_ASCII_RE.match(val))


def decode_b64_utf8(val: str, max_bytes: int) -> str | None:
    if val == "":
        return ""
    if len(val) % 4 != 0 or not BASE64_RE.match(val):
        return None
    try:
        raw = base64.b64decode(val, validate=True)
    except Exception:
        return None
    if base64.b64encode(raw).decode("ascii") != val:
        return None
    if len(raw) > max_bytes:
        return None
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def parse_osc7501(seq: str) -> dict[str, Any] | str | None:
    if len(seq.encode("utf-8")) > PSP_MAX_SEQUENCE_BYTES:
        return None
    if seq.startswith("\x1b]7501;"):
        body = seq[len("\x1b]7501;") :]
    elif seq.startswith("\x9d7501;"):
        body = seq[len("\x9d7501;") :]
    else:
        return None

    if body.endswith("\x07") or body.endswith("\x9c"):
        body = body[:-1]
    elif body.endswith("\x1b\\"):
        body = body[:-2]
    else:
        return None

    if not body:
        return None
    for ch in body:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            return None
    if body == "?":
        return "query"

    rec: dict[str, Any] = {}
    for part in body.split(":"):
        eq = part.find("=")
        if eq <= 0:
            return None
        key, val = part[:eq], part[eq + 1 :]
        if key == "state":
            if val not in PSP_STATES:
                return None
            rec["state"] = val
        elif key == "id":
            if not is_valid_id(val):
                return None
            rec["id"] = val
        elif key == "kind":
            if val not in PSP_KINDS:
                return None
            rec["kind"] = val
        elif key == "progress":
            if not re.match(r"^(?:0|[1-9][0-9]*)$", val):
                return None
            n = int(val)
            if n < 0 or n > 100:
                return None
            rec["progress"] = n
        elif key == "app":
            if not is_valid_app(val):
                return None
            rec["app"] = val
        elif key == "title":
            decoded = decode_b64_utf8(val, PSP_MAX_TITLE_BYTES)
            if decoded is None:
                return None
            rec["title"] = decoded
        elif key == "msg":
            decoded = decode_b64_utf8(val, PSP_MAX_MSG_BYTES)
            if decoded is None:
                return None
            rec["msg"] = decoded

    state = rec.get("state")
    if not state:
        return None
    if "kind" in rec and state != "blocked":
        return None
    if "progress" in rec and state not in ("working", "blocked"):
        return None
    return rec


def extract_osc7501(chunk: str) -> list[dict[str, Any] | str]:
    out: list[dict[str, Any] | str] = []
    cursor = 0
    n = len(chunk)
    while cursor < n:
        esc_idx = chunk.find("\x1b]7501;", cursor)
        c1_idx = chunk.find("\x9d7501;", cursor)
        if esc_idx >= 0 and (c1_idx < 0 or esc_idx <= c1_idx):
            start = esc_idx
            body_start = esc_idx + 7
        elif c1_idx >= 0:
            start = c1_idx
            body_start = c1_idx + 6
        else:
            break

        end = -1
        term_len = 0
        interrupted = False
        i = body_start
        while i < n:
            ch = chunk[i]
            if ch in ("\x07", "\x9c"):
                end = i
                term_len = 1
                break
            if ch == "\x1b":
                if i + 1 < n and chunk[i + 1] == "\\":
                    end = i
                    term_len = 2
                else:
                    cursor = i
                    interrupted = True
                break
            if ch == "\x9d":
                cursor = i
                interrupted = True
                break
            i += 1

        if interrupted:
            continue
        if end < 0:
            break
        parsed = parse_osc7501(chunk[start : end + term_len])
        if parsed is not None:
            out.append(parsed)
        cursor = end + term_len
    return out


class PspTracker:
    """Tracks direct OSC 7501 records sent over the local Unix socket."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], dict[str, Any]] = {}

    def apply_record(
        self,
        session_id: str,
        rec: dict[str, Any],
        pid: int | None = None,
        cwd: str | None = None,
        label: str | None = None,
    ) -> bool:
        state = rec.get("state")
        if state not in PSP_STATES:
            return False
        rid = str(rec.get("id") or "")
        app = rec.get("app")
        ts = now_iso()

        with self._lock:
            if state == "clear":
                removed = False
                to_del = []
                for key, existing in self._records.items():
                    if key[0] != session_id:
                        continue
                    if "id" in rec and key[1] != rid and not key[1].startswith(f"{rid}/"):
                        continue
                    if app is not None and existing.get("app") != app:
                        continue
                    to_del.append(key)
                for key in to_del:
                    del self._records[key]
                    removed = True
                return removed

            entry = {
                "source": "psp",
                "sessionId": session_id,
                "recordId": rid,
                "app": app if isinstance(app, str) and is_valid_app(app) else None,
                "state": state,
                "kind": rec.get("kind") if state == "blocked" and rec.get("kind") in PSP_KINDS else None,
                "progress": rec.get("progress")
                if state in ("working", "blocked") and isinstance(rec.get("progress"), int)
                else None,
                "title": rec.get("title") if isinstance(rec.get("title"), str) else None,
                "msg": rec.get("msg") if isinstance(rec.get("msg"), str) else None,
                "label": label,
                "pid": pid if isinstance(pid, int) and pid > 0 else None,
                "cwd": cwd,
                "updatedAt": ts,
            }
            key = (session_id, rid)
            prev = self._records.get(key)
            self._records[key] = entry
            if prev is None:
                return True
            comparable_prev = {k: v for k, v in prev.items() if k != "updatedAt"}
            comparable_next = {k: v for k, v in entry.items() if k != "updatedAt"}
            return comparable_prev != comparable_next

    def prune_dead_pids(self, proc_root: str) -> bool:
        removed = False
        with self._lock:
            to_del = []
            for key, entry in self._records.items():
                if entry.get("state") not in ("working", "blocked"):
                    continue
                pid = entry.get("pid")
                if not isinstance(pid, int) or pid <= 0:
                    continue
                if not is_pid_alive(proc_root, pid):
                    to_del.append(key)
            for key in to_del:
                del self._records[key]
                removed = True
        return removed

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._records.values()]


def is_pid_alive(proc_root: str, pid: int) -> bool:
    stat_text = read_text(os.path.join(proc_root, str(pid), "stat"))
    if stat_text is None:
        return False
    rparen = stat_text.rfind(")")
    if rparen >= 0:
        rest = stat_text[rparen + 1 :].strip().split()
        if rest and rest[0] in ("Z", "X"):
            return False
    return True


def pid_cwd(proc_root: str, pid: int | None) -> str | None:
    if not pid or pid <= 0:
        return None
    try:
        return os.readlink(os.path.join(proc_root, str(pid), "cwd"))
    except OSError:
        return None


def normalize_json_record(obj: dict[str, Any]) -> dict[str, Any] | None:
    state = obj.get("state")
    if not isinstance(state, str) or state not in PSP_STATES:
        return None
    rec: dict[str, Any] = {"state": state}
    if "id" in obj and obj["id"] is not None:
        val = str(obj["id"])
        if not is_valid_id(val):
            return None
        rec["id"] = val
    if "kind" in obj and obj["kind"] is not None:
        val = str(obj["kind"])
        if val not in PSP_KINDS or state != "blocked":
            return None
        rec["kind"] = val
    if "progress" in obj and obj["progress"] is not None:
        p = obj["progress"]
        if not isinstance(p, int) or isinstance(p, bool) or p < 0 or p > 100 or state not in ("working", "blocked"):
            return None
        rec["progress"] = p
    if "app" in obj and obj["app"] is not None:
        val = str(obj["app"])
        if not is_valid_app(val):
            return None
        rec["app"] = val
    if "title" in obj and obj["title"] is not None:
        val = str(obj["title"])
        if len(val.encode("utf-8")) > PSP_MAX_TITLE_BYTES:
            return None
        rec["title"] = val
    if "msg" in obj and obj["msg"] is not None:
        val = str(obj["msg"])
        if len(val.encode("utf-8")) > PSP_MAX_MSG_BYTES:
            return None
        rec["msg"] = val
    return rec


# ---------------------------------------------------------------------------
# Rex collector


def _run_json(cmd: list[str], env: dict[str, str], timeout: float = 3.0) -> Any | None:
    try:
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        return json.loads(res.stdout)
    except ValueError:
        return None


def _rex_record_fields(raw: dict[str, Any]) -> dict[str, Any] | None:
    state = raw.get("state")
    if not isinstance(state, str) or state not in PSP_STATES or state == "clear":
        return None
    kind = raw.get("kind") if state == "blocked" and raw.get("kind") in PSP_KINDS else None
    progress = raw.get("progress")
    if not (state in ("working", "blocked") and isinstance(progress, int) and not isinstance(progress, bool) and 0 <= progress <= 100):
        progress = None
    app = raw.get("app") if isinstance(raw.get("app"), str) and is_valid_app(raw["app"]) else None
    rid = raw.get("id") if isinstance(raw.get("id"), str) and is_valid_id(raw["id"]) else ""
    title = raw.get("title") if isinstance(raw.get("title"), str) and raw["title"].strip() else None
    msg = raw.get("msg") if isinstance(raw.get("msg"), str) and raw["msg"].strip() else None
    updated = raw.get("updated_at") or raw.get("updatedAt") or raw.get("reported_at")
    if not isinstance(updated, str) or not updated.strip():
        updated = now_iso()
    return {
        "recordId": rid,
        "app": app,
        "state": state,
        "kind": kind,
        "progress": progress,
        "title": title,
        "msg": msg,
        "updatedAt": updated,
    }


def collect_rex_sessions(rex_cmd: str, rex_sock: str | None, proc_root: str) -> list[dict[str, Any]]:
    if rex_sock and not os.path.exists(rex_sock):
        return []
    env = dict(os.environ)
    if rex_sock:
        env["REX_SERVER"] = f"unix://{rex_sock}"

    sessions_raw = _run_json([rex_cmd, "session", "ls", "--json"], env)
    session_names: list[str] = []
    if isinstance(sessions_raw, dict) and isinstance(sessions_raw.get("sessions"), list):
        for s in sessions_raw["sessions"]:
            if isinstance(s, dict):
                name = s.get("name") or s.get("session") or s.get("id")
                if isinstance(name, str) and name:
                    session_names.append(name)
            elif isinstance(s, str) and s:
                session_names.append(s)
    elif isinstance(sessions_raw, list):
        for s in sessions_raw:
            if isinstance(s, dict) and isinstance(s.get("name"), str):
                session_names.append(s["name"])
            elif isinstance(s, str):
                session_names.append(s)

    if not session_names:
        sbx_name = os.environ.get("SBX_NAME", "").strip()
        if sbx_name:
            session_names = [sbx_name]

    blocks: list[tuple[str, str, str | None]] = []
    seen_block_ids: set[str] = set()
    if session_names:
        for sess in session_names:
            bl_raw = _run_json([rex_cmd, "block", "ls", "-s", sess, "--json"], env)
            items = bl_raw.get("blocks", []) if isinstance(bl_raw, dict) else (bl_raw if isinstance(bl_raw, list) else [])
            for b in items:
                if not isinstance(b, dict):
                    continue
                bid = b.get("block_id") or b.get("id")
                if not isinstance(bid, str) or not bid or bid in seen_block_ids:
                    continue
                seen_block_ids.add(bid)
                label = b.get("label") if isinstance(b.get("label"), str) and b["label"].strip() else None
                blocks.append((sess, bid, label))
    else:
        bl_raw = _run_json([rex_cmd, "block", "ls", "--json"], env)
        items = bl_raw.get("blocks", []) if isinstance(bl_raw, dict) else (bl_raw if isinstance(bl_raw, list) else [])
        for b in items:
            if not isinstance(b, dict):
                continue
            bid = b.get("block_id") or b.get("id")
            if not isinstance(bid, str) or not bid or bid in seen_block_ids:
                continue
            seen_block_ids.add(bid)
            sess = str(b.get("session") or os.environ.get("SBX_NAME") or "default")
            label = b.get("label") if isinstance(b.get("label"), str) and b["label"].strip() else None
            blocks.append((sess, bid, label))

    out: list[dict[str, Any]] = []
    for sess, bid, label in blocks:
        ps = _run_json([rex_cmd, "block", "call", "program_status", "-b", bid], env)
        if not isinstance(ps, dict):
            continue
        raw_records: list[dict[str, Any]] = []
        if isinstance(ps.get("records"), list):
            raw_records = [r for r in ps["records"] if isinstance(r, dict)]
        elif isinstance(ps.get("record"), dict):
            raw_records = [ps["record"]]
        elif isinstance(ps.get("state"), str):
            raw_records = [ps]

        parsed_records = [r for r in (_rex_record_fields(item) for item in raw_records) if r is not None]
        if not parsed_records:
            continue

        proc_info = _run_json([rex_cmd, "block", "call", "process", "-b", bid], env, timeout=2.0)
        pid = None
        if isinstance(proc_info, dict):
            child = proc_info.get("child")
            if isinstance(child, dict) and isinstance(child.get("pid"), int) and child["pid"] > 0:
                pid = child["pid"]
        cwd = pid_cwd(proc_root, pid)
        for r in parsed_records:
            out.append(
                {
                    "source": "rex",
                    "sessionId": f"{sess}:{bid}",
                    "recordId": r["recordId"],
                    "app": r["app"],
                    "state": r["state"],
                    "kind": r["kind"],
                    "progress": r["progress"],
                    "title": r["title"],
                    "msg": r["msg"],
                    "label": label,
                    "pid": pid,
                    "cwd": cwd,
                    "updatedAt": r["updatedAt"],
                }
            )
    return out


# ---------------------------------------------------------------------------
# Hardware metrics collector


class HardwareCollector:
    """Collects Linux hardware metrics from /proc, /sys, and cgroups without external deps."""

    def __init__(
        self,
        proc_root: str = "/proc",
        sys_root: str = "/sys",
        cgroup_root: str = "/sys/fs/cgroup",
        disk_path: str | None = None,
    ) -> None:
        self.proc_root = proc_root
        self.sys_root = sys_root
        self.cgroup_root = cgroup_root
        self.disk_path = disk_path

        self._prev_time: float | None = None
        self._prev_cpu_cg_usec: int | None = None
        self._prev_proc_stat: tuple[int, int] | None = None
        self._prev_rapl: dict[str, tuple[int, int]] = {}
        self._prev_net: tuple[int, int] | None = None
        self._energy_joules: float = 0.0
        self._energy_started: bool = False

    def _effective_disk_path(self) -> str:
        if self.disk_path and os.path.exists(self.disk_path):
            return self.disk_path
        wd = os.environ.get("SBX_WORKDIR", "")
        if wd and os.path.exists(wd):
            return wd
        if os.path.exists("/work"):
            return "/work"
        return "/"

    def _host_cpu_count(self) -> float | None:
        info = read_text(os.path.join(self.proc_root, "cpuinfo"))
        if info:
            cnt = sum(1 for line in info.splitlines() if line.startswith("processor") and ":" in line)
            if cnt > 0:
                return float(cnt)
        # Only fall back to os.cpu_count() when using the real /proc root.
        if self.proc_root == "/proc":
            c = os.cpu_count()
            return float(c) if c else None
        return None

    def _cpu_count(self) -> float | None:
        host = self._host_cpu_count()
        cg2_max = read_text(os.path.join(self.cgroup_root, "cpu.max"))
        if cg2_max:
            parts = cg2_max.strip().split()
            if len(parts) == 2 and parts[0] != "max":
                try:
                    quota, period = int(parts[0]), int(parts[1])
                    if quota > 0 and period > 0:
                        eff = quota / period
                        return round(min(eff, host) if host else eff, 4)
                except ValueError:
                    pass

        for rel in ("cpu/cpu.cfs_quota_us", "cpu.cfs_quota_us"):
            q_val = read_int(os.path.join(self.cgroup_root, rel))
            p_val = read_int(os.path.join(self.cgroup_root, rel.replace("quota", "period")))
            if q_val and q_val > 0 and p_val and p_val > 0:
                eff = q_val / p_val
                return round(min(eff, host) if host else eff, 4)

        return host

    def _read_cg_cpu_usec(self) -> int | None:
        cg2_stat = read_text(os.path.join(self.cgroup_root, "cpu.stat"))
        if cg2_stat:
            for line in cg2_stat.splitlines():
                if line.startswith("usage_usec "):
                    try:
                        return int(line.split()[1])
                    except (IndexError, ValueError):
                        pass
        for rel in ("cpuacct/cpuacct.usage", "cpuacct.usage"):
            ns = read_int(os.path.join(self.cgroup_root, rel))
            if ns is not None and ns >= 0:
                return ns // 1000
        return None

    def _read_proc_stat_ticks(self) -> tuple[int, int] | None:
        raw = read_text(os.path.join(self.proc_root, "stat"))
        if not raw:
            return None
        for line in raw.splitlines():
            if line.startswith("cpu "):
                nums = []
                for tok in line.split()[1:]:
                    try:
                        nums.append(int(tok))
                    except ValueError:
                        return None
                if len(nums) < 4:
                    return None
                total = sum(nums)
                idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
                return (total - idle, total)
        return None

    def _read_meminfo(self) -> dict[str, int]:
        raw = read_text(os.path.join(self.proc_root, "meminfo"))
        out: dict[str, int] = {}
        if not raw:
            return out
        for line in raw.splitlines():
            if ":" not in line:
                continue
            k, rest = line.split(":", 1)
            toks = rest.strip().split()
            if not toks:
                continue
            try:
                val = int(toks[0])
            except ValueError:
                continue
            unit = toks[1].lower() if len(toks) > 1 else ""
            out[k.strip()] = val * 1024 if unit == "kb" else val
        return out

    def _memory(self) -> tuple[int | None, int | None, int | None, float | None, int | None, int | None]:
        mi = self._read_meminfo()
        host_total = mi.get("MemTotal")

        # Try cgroup v2 when memory.max is finite.
        cg2_max_raw = read_text(os.path.join(self.cgroup_root, "memory.max"))
        cg2_cur = read_int(os.path.join(self.cgroup_root, "memory.current"))
        if cg2_max_raw is not None and cg2_cur is not None:
            s = cg2_max_raw.strip()
            if s != "max":
                try:
                    cg_limit = int(s)
                    if 0 < cg_limit < (1 << 50):
                        mem_total = min(cg_limit, host_total) if host_total else cg_limit
                        inact = 0
                        stat_raw = read_text(os.path.join(self.cgroup_root, "memory.stat"))
                        if stat_raw:
                            for line in stat_raw.splitlines():
                                if line.startswith("inactive_file "):
                                    inact = int(line.split()[1])
                                    break
                        mem_used = max(0, cg2_cur - inact)
                        mem_avail = max(0, mem_total - mem_used)
                        mem_pct = round(min(100.0, (mem_used / mem_total) * 100.0), 2) if mem_total > 0 else None
                        swap_used, swap_total = self._swap(mi, cg2=True)
                        return mem_used, mem_total, mem_avail, mem_pct, swap_used, swap_total
                except ValueError:
                    pass

        # Try cgroup v1 when memory.limit_in_bytes is finite.
        for lim_rel, use_rel, stat_rel in (
            ("memory/memory.limit_in_bytes", "memory/memory.usage_in_bytes", "memory/memory.stat"),
            ("memory.limit_in_bytes", "memory.usage_in_bytes", "memory.stat"),
        ):
            cg1_lim = read_int(os.path.join(self.cgroup_root, lim_rel))
            cg1_use = read_int(os.path.join(self.cgroup_root, use_rel))
            if cg1_lim and cg1_use is not None and 0 < cg1_lim < (1 << 50):
                mem_total = min(cg1_lim, host_total) if host_total else cg1_lim
                inact = 0
                stat_raw = read_text(os.path.join(self.cgroup_root, stat_rel))
                if stat_raw:
                    for line in stat_raw.splitlines():
                        if line.startswith("total_inactive_file ") or line.startswith("inactive_file "):
                            inact = int(line.split()[1])
                            break
                mem_used = max(0, cg1_use - inact)
                mem_avail = max(0, mem_total - mem_used)
                mem_pct = round(min(100.0, (mem_used / mem_total) * 100.0), 2) if mem_total > 0 else None
                swap_used, swap_total = self._swap(mi, cg2=False)
                return mem_used, mem_total, mem_avail, mem_pct, swap_used, swap_total

        if host_total and host_total > 0:
            avail = mi.get("MemAvailable")
            if avail is None and "MemFree" in mi:
                avail = mi["MemFree"] + mi.get("Buffers", 0) + mi.get("Cached", 0)
            if avail is not None:
                avail = min(avail, host_total)
                used = max(0, host_total - avail)
                pct = round(min(100.0, (used / host_total) * 100.0), 2)
            else:
                used = None
                pct = None
            swap_used, swap_total = self._swap(mi, cg2=False)
            return used, host_total, avail, pct, swap_used, swap_total

        return None, None, None, None, None, None

    def _swap(self, mi: dict[str, int], cg2: bool) -> tuple[int | None, int | None]:
        if cg2:
            s_max_raw = read_text(os.path.join(self.cgroup_root, "memory.swap.max"))
            s_cur = read_int(os.path.join(self.cgroup_root, "memory.swap.current"))
            if s_max_raw is not None and s_cur is not None and s_max_raw.strip() != "max":
                try:
                    s_max = int(s_max_raw.strip())
                    if s_max >= 0:
                        return s_cur, s_max
                except ValueError:
                    pass
        if "SwapTotal" in mi:
            st = mi["SwapTotal"]
            sf = mi.get("SwapFree", 0)
            return max(0, st - sf), st
        return None, None

    def _read_rapl_domains(self) -> dict[str, tuple[int, int]]:
        powercap = os.path.join(self.sys_root, "class", "powercap")
        out: dict[str, tuple[int, int]] = {}
        try:
            entries = sorted(os.listdir(powercap))
        except OSError:
            return out
        for entry in entries:
            if not RAPL_TOP_RE.match(entry):
                continue
            d = os.path.join(powercap, entry)
            energy = read_int(os.path.join(d, "energy_uj"))
            if energy is None or energy < 0:
                continue
            max_range = read_int(os.path.join(d, "max_energy_range_uj")) or 0
            out[entry] = (energy, max_range)
        return out

    def _read_power_supply_watts(self) -> float | None:
        base = os.path.join(self.sys_root, "class", "power_supply")
        try:
            entries = sorted(os.listdir(base))
        except OSError:
            return None
        total = 0.0
        found = False
        for entry in entries:
            d = os.path.join(base, entry)
            p_now = read_int(os.path.join(d, "power_now"))
            if p_now is not None and p_now >= 0:
                total += p_now / 1_000_000.0
                found = True
                continue
            c_now = read_int(os.path.join(d, "current_now"))
            v_now = read_int(os.path.join(d, "voltage_now"))
            if c_now is not None and v_now is not None and c_now >= 0 and v_now > 0:
                total += (c_now * v_now) / 1_000_000_000_000.0
                found = True
        return round(total, 3) if found else None

    def _read_hwmon_watts(self) -> float | None:
        base = os.path.join(self.sys_root, "class", "hwmon")
        try:
            entries = sorted(os.listdir(base))
        except OSError:
            return None
        total = 0.0
        found = False
        for entry in entries:
            d = os.path.join(base, entry)
            try:
                files = sorted(os.listdir(d))
            except OSError:
                continue
            seen_idx: set[str] = set()
            for fname in files:
                m = re.match(r"^(power\d+)_(input|average)$", fname)
                if not m or m.group(1) in seen_idx:
                    continue
                val = read_int(os.path.join(d, fname))
                if val is not None and val >= 0:
                    seen_idx.add(m.group(1))
                    total += val / 1_000_000.0
                    found = True
        return round(total, 3) if found else None

    def _read_gpus(self) -> list[dict[str, Any]] | None:
        if not os.path.exists("/dev/nvidia0"):
            return None
        try:
            res = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=index,power.draw,utilization.gpu,memory.used,memory.total",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if res.returncode != 0 or not res.stdout.strip():
            return None
        gpus: list[dict[str, Any]] = []
        for line in res.stdout.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 5:
                continue
            try:
                idx = int(parts[0])
            except ValueError:
                continue

            def opt_float(s: str) -> float | None:
                try:
                    return float(s)
                except ValueError:
                    return None

            gpus.append(
                {
                    "index": idx,
                    "powerWatts": opt_float(parts[1]),
                    "utilizationPercent": opt_float(parts[2]),
                    "memoryUsedMiB": opt_float(parts[3]),
                    "memoryTotalMiB": opt_float(parts[4]),
                }
            )
        return gpus or None

    def _read_net_bytes(self) -> tuple[int, int] | None:
        raw = read_text(os.path.join(self.proc_root, "net", "dev"))
        if not raw:
            return None
        rx = 0
        tx = 0
        found = False
        for line in raw.splitlines()[2:]:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            if iface.strip() == "lo":
                continue
            cols = rest.split()
            if len(cols) < 9:
                continue
            try:
                rx += int(cols[0])
                tx += int(cols[8])
                found = True
            except ValueError:
                continue
        return (rx, tx) if found else None

    def _detect_runtime(self, load_avg: list[float] | None) -> str:
        ver = (read_text(os.path.join(self.proc_root, "version")) or "").lower()
        if "gvisor" in ver:
            return "gvisor"
        cg1 = read_text(os.path.join(self.proc_root, "1", "cgroup")) or ""
        if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv") or "docker" in cg1 or "kubepods" in cg1 or "containerd" in cg1:
            return "container"
        dmi = (read_text(os.path.join(self.sys_root, "class", "dmi", "id", "product_name")) or "").lower()
        cpuinfo = (read_text(os.path.join(self.proc_root, "cpuinfo")) or "").lower()
        if any(k in dmi for k in ("kvm", "qemu", "nitro", "firecracker", "virtual")) or "hypervisor" in cpuinfo:
            return "vm"
        if load_avg is None and self.proc_root == "/proc":
            return "gvisor"
        return "linux"

    def collect(self) -> dict[str, Any]:
        now_mono = time.monotonic()
        dt = (now_mono - self._prev_time) if (self._prev_time is not None and now_mono > self._prev_time) else None

        cpu_count = self._cpu_count()
        cg_usec = self._read_cg_cpu_usec()
        proc_stat = self._read_proc_stat_ticks()

        cpu_cores_used: float | None = None
        cpu_percent: float | None = None
        if dt is not None and dt > 0:
            if cg_usec is not None and self._prev_cpu_cg_usec is not None and cg_usec >= self._prev_cpu_cg_usec:
                cpu_cores_used = round((cg_usec - self._prev_cpu_cg_usec) / 1_000_000.0 / dt, 4)
                if cpu_count and cpu_count > 0:
                    cpu_percent = round(min(100.0, (cpu_cores_used / cpu_count) * 100.0), 2)
            elif proc_stat is not None and self._prev_proc_stat is not None:
                d_act = proc_stat[0] - self._prev_proc_stat[0]
                d_tot = proc_stat[1] - self._prev_proc_stat[1]
                if d_act >= 0 and d_tot > 0:
                    cpu_percent = round(min(100.0, (d_act / d_tot) * 100.0), 2)
                    if cpu_count and cpu_count > 0:
                        cpu_cores_used = round((cpu_percent / 100.0) * cpu_count, 4)

        self._prev_cpu_cg_usec = cg_usec
        self._prev_proc_stat = proc_stat

        # Load average
        load_avg: list[float] | None = None
        la_raw = read_text(os.path.join(self.proc_root, "loadavg"))
        if la_raw:
            parts = la_raw.strip().split()
            if len(parts) >= 3:
                try:
                    load_avg = [round(float(parts[0]), 2), round(float(parts[1]), 2), round(float(parts[2]), 2)]
                except ValueError:
                    load_avg = None

        # Memory & swap
        mem_used, mem_total, mem_avail, mem_pct, swap_used, swap_total = self._memory()

        # Disk
        disk_used = disk_total = disk_avail = None
        disk_pct = None
        try:
            st = os.statvfs(self._effective_disk_path())
            if st.f_blocks > 0:
                disk_total = st.f_blocks * st.f_frsize
                disk_avail = st.f_bavail * st.f_frsize
                disk_used = max(0, disk_total - st.f_bfree * st.f_frsize)
                disk_pct = round(min(100.0, (disk_used / disk_total) * 100.0), 2)
        except OSError:
            pass

        # Power & energy
        rapl_now = self._read_rapl_domains()
        power_watts: float | None = None
        power_source = "none"
        rapl_delta_j = 0.0
        if rapl_now and self._prev_rapl and dt is not None and dt > 0:
            used_rapl = False
            for dom, (cur_uj, max_uj) in rapl_now.items():
                if dom not in self._prev_rapl:
                    continue
                prev_uj, prev_max = self._prev_rapl[dom]
                duj = cur_uj - prev_uj
                if duj < 0:
                    wrap = max_uj or prev_max
                    if wrap > 0:
                        duj += wrap
                if duj >= 0:
                    rapl_delta_j += duj / 1_000_000.0
                    used_rapl = True
            if used_rapl:
                power_watts = round(rapl_delta_j / dt, 3)
                power_source = "rapl"
                self._energy_joules += rapl_delta_j
                self._energy_started = True
        self._prev_rapl = rapl_now

        gpus = self._read_gpus()
        if power_watts is None:
            ps_w = self._read_power_supply_watts()
            if ps_w is not None:
                power_watts = ps_w
                power_source = "power_supply"
            else:
                hw_w = self._read_hwmon_watts()
                if hw_w is not None:
                    power_watts = hw_w
                    power_source = "hwmon"
                elif gpus:
                    gpu_w = [g["powerWatts"] for g in gpus if isinstance(g.get("powerWatts"), (int, float))]
                    if gpu_w:
                        power_watts = round(sum(gpu_w), 3)
                        power_source = "gpu"

        estimated_power_watts: float | None = None
        if cpu_count is not None:
            ram_gib = (mem_total / (1024 ** 3)) if mem_total else 0.0
            cores = cpu_cores_used if cpu_cores_used is not None else 0.0
            estimated_power_watts = round(2.0 * cpu_count + 8.0 * cores + 0.375 * ram_gib, 2)

        if power_source == "none" and estimated_power_watts is not None:
            power_source = "estimated"

        if power_source != "rapl" and dt is not None and dt > 0:
            watts = power_watts if power_watts is not None else estimated_power_watts
            if watts is not None:
                self._energy_joules += watts * dt
                self._energy_started = True

        energy_joules = round(self._energy_joules, 3) if self._energy_started else (0.0 if power_source != "none" else None)

        # Network
        net_now = self._read_net_bytes()
        net_rx = net_now[0] if net_now else None
        net_tx = net_now[1] if net_now else None
        net_rx_bps = net_tx_bps = None
        if net_now and self._prev_net and dt is not None and dt > 0:
            if net_now[0] >= self._prev_net[0]:
                net_rx_bps = round((net_now[0] - self._prev_net[0]) / dt, 2)
            if net_now[1] >= self._prev_net[1]:
                net_tx_bps = round((net_now[1] - self._prev_net[1]) / dt, 2)
        self._prev_net = net_now

        # Uptime, bootedAt, processCount
        uptime_seconds: int | None = None
        up_raw = read_text(os.path.join(self.proc_root, "uptime"))
        if up_raw:
            try:
                uptime_seconds = int(float(up_raw.strip().split()[0]))
            except (IndexError, ValueError):
                uptime_seconds = None
        booted_raw = read_int("/run/sbx/booted")
        booted_at = (
            datetime.fromtimestamp(booted_raw, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            if booted_raw
            else (
                datetime.fromtimestamp(time.time() - uptime_seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")
                if uptime_seconds is not None
                else None
            )
        )
        if uptime_seconds is None and booted_raw:
            uptime_seconds = max(0, int(time.time() - booted_raw))

        proc_count: int | None = None
        try:
            proc_count = sum(1 for name in os.listdir(self.proc_root) if name.isdigit())
        except OSError:
            pass

        self._prev_time = now_mono

        return {
            "cpuPercent": cpu_percent,
            "cpuCoresUsed": cpu_cores_used,
            "cpuCount": cpu_count,
            "loadAvg": load_avg,
            "memoryUsedBytes": mem_used,
            "memoryTotalBytes": mem_total,
            "memoryAvailableBytes": mem_avail,
            "memoryPercent": mem_pct,
            "swapUsedBytes": swap_used,
            "swapTotalBytes": swap_total,
            "diskUsedBytes": disk_used,
            "diskTotalBytes": disk_total,
            "diskAvailableBytes": disk_avail,
            "diskPercent": disk_pct,
            "powerWatts": power_watts,
            "estimatedPowerWatts": estimated_power_watts,
            "energyJoules": energy_joules,
            "powerSource": power_source,
            "netRxBytes": net_rx,
            "netTxBytes": net_tx,
            "netRxBps": net_rx_bps,
            "netTxBps": net_tx_bps,
            "uptimeSeconds": uptime_seconds,
            "bootedAt": booted_at,
            "processCount": proc_count,
            "runtime": self._detect_runtime(load_avg),
            "gpu": gpus,
        }


# ---------------------------------------------------------------------------
# Daemon runtime


def write_atomic_json(path: str, data: dict[str, Any]) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"))
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def read_token(path: str) -> str:
    raw = read_text(path)
    return raw.strip() if raw else ""


def post_report(url: str, token: str, payload: dict[str, Any], timeout: float = 10.0) -> tuple[bool, str, dict[str, Any] | None]:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "content-type": "application/json",
            "authorization": f"Bearer {token}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            parsed: dict[str, Any] | None = None
            if raw:
                try:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        parsed = data
                except ValueError:
                    pass
            if 200 <= resp.status < 300:
                return True, "", parsed
            return False, f"HTTP {resp.status}", parsed
    except urllib.error.HTTPError as err:
        detail = ""
        try:
            detail = err.read().decode("utf-8", errors="replace").strip()[:200]
        except Exception:
            pass
        return False, f"HTTP {err.code}{f': {detail}' if detail else ''}", None
    except Exception as err:
        return False, str(err), None


class SessionSyncWorker:
    """Exports new or updated coding-agent transcripts and indexes them on the control plane."""

    def __init__(
        self,
        sessions_url: str,
        token_file: str,
        sources_file: str,
        state_file: str,
    ) -> None:
        self.sessions_url = sessions_url.strip()
        self.token_file = token_file
        self.sources_file = sources_file
        self.state_file = state_file
        self._lock = threading.Lock()

    def _load_sources(self) -> dict[str, Any] | None:
        raw = read_text(self.sources_file)
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except ValueError:
            return None

    def _load_state(self) -> dict[str, dict[str, str]]:
        raw = read_text(self.state_file)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                return {}
            out: dict[str, dict[str, str]] = {}
            for k, v in data.items():
                if isinstance(k, str) and isinstance(v, dict):
                    out[k] = {str(sk): str(sv) for sk, sv in v.items() if isinstance(sk, str) and isinstance(sv, str)}
            return out
        except ValueError:
            return {}

    def _git_info(self, workdir: str) -> tuple[str | None, str | None]:
        if not workdir or not os.path.isdir(workdir):
            return None, None
        commit: str | None = None
        branch: str | None = None
        try:
            r = subprocess.run(
                ["git", "-C", workdir, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if r.returncode == 0:
                sha = r.stdout.strip()
                if re.fullmatch(r"[0-9a-fA-F]{40}", sha):
                    commit = sha.lower()
            rb = subprocess.run(
                ["git", "-C", workdir, "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if rb.returncode == 0:
                br = rb.stdout.strip()
                if br and br != "HEAD":
                    branch = br[:200]
        except (OSError, subprocess.TimeoutExpired):
            pass
        return branch, commit

    def sync_once(self, timeout: float = 15.0) -> dict[str, Any]:
        with self._lock:
            cfg = self._load_sources()
            if not cfg:
                return {"ok": True, "ingested": 0, "skipped": 0, "sent": 0, "sources": 0}
            sources = cfg.get("sources")
            if not isinstance(sources, list) or not sources:
                return {"ok": True, "ingested": 0, "skipped": 0, "sent": 0, "sources": 0}
            if not self.sessions_url:
                return {"ok": False, "ingested": 0, "skipped": 0, "sent": 0, "sources": len(sources), "error": "no sessions URL"}
            token = read_token(self.token_file)
            if not token:
                return {"ok": False, "ingested": 0, "skipped": 0, "sent": 0, "sources": len(sources), "error": "no telemetry token"}

            workdir = str(cfg.get("workdir") or os.environ.get("SBX_WORKDIR") or "").strip()
            repo = str(cfg.get("repo") or "").strip()
            cfg_branch = str(cfg.get("branch") or "").strip() or None
            git_branch, git_commit = self._git_info(workdir)
            branch = git_branch or cfg_branch

            known = self._load_state()
            collected: list[dict[str, Any]] = []
            warnings: list[str] = []

            for src in sources:
                if not isinstance(src, dict):
                    continue
                harness = str(src.get("harness") or "").strip().lower()
                command = str(src.get("command") or "").strip()
                if not harness or not command:
                    continue
                known_for_harness = known.get(harness, {})
                try:
                    res = subprocess.run(
                        ["bash", "-c", command],
                        input=json.dumps(known_for_harness),
                        capture_output=True,
                        text=True,
                        timeout=45,
                        check=False,
                    )
                except (OSError, subprocess.TimeoutExpired) as err:
                    warnings.append(f"{harness}: {err}")
                    continue
                if res.returncode != 0:
                    err_tail = (res.stderr or res.stdout or "").strip().splitlines()
                    warnings.append(f"{harness}: {err_tail[-1][:160] if err_tail else f'exit {res.returncode}'}")
                    continue
                for line in res.stdout.splitlines():
                    if not line.strip():
                        continue
                    try:
                        item = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(item, dict):
                        continue
                    sid = item.get("id")
                    transcript = item.get("transcript")
                    if not isinstance(sid, str) or not sid.strip() or not isinstance(transcript, str) or not transcript.strip():
                        continue
                    updated_at = item.get("updatedAt") if isinstance(item.get("updatedAt"), str) and item["updatedAt"].strip() else now_iso()
                    entry: dict[str, Any] = {
                        "harness": harness,
                        "id": sid.strip()[:200],
                        "title": (str(item.get("title") or "").strip() or sid.strip())[:300],
                        "updatedAt": updated_at,
                        "transcript": transcript[:2_000_000],
                    }
                    if isinstance(item.get("createdAt"), str) and item["createdAt"].strip():
                        entry["createdAt"] = item["createdAt"].strip()
                    if isinstance(item.get("cwd"), str) and item["cwd"].strip():
                        entry["cwd"] = item["cwd"].strip()[:500]
                    collected.append(entry)

            if not collected:
                out: dict[str, Any] = {"ok": True, "ingested": 0, "skipped": 0, "sent": 0, "sources": len(sources)}
                if warnings:
                    out["warnings"] = warnings
                return out

            # Chunk into batches <= 1.5 MiB and <= 25 sessions so requests stay well below the 4 MiB server limit.
            batches: list[list[dict[str, Any]]] = []
            cur: list[dict[str, Any]] = []
            cur_bytes = 0
            for item in collected:
                est = len(json.dumps(item, separators=(",", ":")).encode("utf-8"))
                if cur and (len(cur) >= 25 or cur_bytes + est > 1_500_000):
                    batches.append(cur)
                    cur = []
                    cur_bytes = 0
                cur.append(item)
                cur_bytes += est
            if cur:
                batches.append(cur)

            total_ingested = 0
            total_skipped = 0
            total_sent = 0
            for batch in batches:
                payload: dict[str, Any] = {
                    "repo": repo,
                    **({"branch": branch} if branch else {}),
                    **({"commit": git_commit} if git_commit else {}),
                    "sessions": batch,
                }
                ok, err_msg, resp = post_report(self.sessions_url, token, payload, timeout=timeout)
                if not ok:
                    return {
                        "ok": False,
                        "ingested": total_ingested,
                        "skipped": total_skipped,
                        "sent": total_sent,
                        "sources": len(sources),
                        "error": err_msg,
                        **({"warnings": warnings} if warnings else {}),
                    }
                if resp:
                    total_ingested += int(resp.get("ingested") or 0)
                    total_skipped += int(resp.get("skipped") or 0)
                total_sent += len(batch)
                for item in batch:
                    known.setdefault(item["harness"], {})[item["id"]] = item["updatedAt"]
                write_atomic_json(self.state_file, known)

            result: dict[str, Any] = {
                "ok": True,
                "ingested": total_ingested,
                "skipped": total_skipped,
                "sent": total_sent,
                "sources": len(sources),
            }
            if warnings:
                result["warnings"] = warnings
            return result


class SessionSyncThread(threading.Thread):
    """Background loop that periodically syncs coding-agent transcripts to the control plane."""

    def __init__(self, worker: SessionSyncWorker, interval: float, stop_event: threading.Event, log_fn: Any) -> None:
        super().__init__(daemon=True)
        self.worker = worker
        self.interval = max(10.0, float(interval))
        self.stop_event = stop_event
        self.log = log_fn

    def run(self) -> None:
        if self.stop_event.wait(2.0):
            return
        failing = False
        while not self.stop_event.is_set():
            res = self.worker.sync_once(timeout=15.0)
            if res.get("ok"):
                if failing:
                    self.log("session search sync recovered")
                    failing = False
            else:
                if not failing:
                    self.log(f"warning: session search sync failed: {res.get('error', 'unknown error')}")
                    failing = True
            if self.stop_event.wait(self.interval):
                break


class SocketServer(threading.Thread):
    """Receives raw OSC 7501 escape sequences or JSON lines over a Unix socket."""

    def __init__(self, sock_path: str, tracker: PspTracker, proc_root: str, wake_event: threading.Event) -> None:
        super().__init__(daemon=True)
        self.sock_path = sock_path
        self.tracker = tracker
        self.proc_root = proc_root
        self.wake_event = wake_event
        self._stop = threading.Event()
        self._srv: socket.socket | None = None

    def start_listening(self) -> None:
        parent = os.path.dirname(self.sock_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        try:
            os.unlink(self.sock_path)
        except FileNotFoundError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.sock_path)
        try:
            gid = grp.getgrnam("sbx").gr_gid
            os.chown(self.sock_path, -1, gid)
        except (KeyError, PermissionError, OSError):
            pass
        os.chmod(self.sock_path, 0o660)
        srv.listen(64)
        srv.settimeout(0.5)
        self._srv = srv

    def _handle_conn(self, conn: socket.socket) -> None:
        pid: int | None = None
        try:
            cred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("iii"))
            peer_pid, _uid, _gid = struct.unpack("iii", cred)
            if peer_pid > 0:
                pid = peer_pid
        except OSError:
            pid = None
        cwd = pid_cwd(self.proc_root, pid)

        chunks: list[bytes] = []
        total = 0
        conn.settimeout(1.0)
        try:
            while total < 65536:
                data = conn.recv(4096)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if b"\n" in data or b"\x07" in data or b"\x1b\\" in data or b"\x9c" in data:
                    if len(data) < 4096:
                        break
        except socket.timeout:
            pass
        except OSError:
            pass

        text = b"".join(chunks).decode("utf-8", errors="replace")
        if not text:
            try:
                conn.close()
            except OSError:
                pass
            return

        changed = False
        default_session = f"pid:{pid}" if pid else "local"

        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                except ValueError:
                    obj = None
                if isinstance(obj, dict):
                    sess = str(obj.get("session") or default_session)[:128]
                    lbl = obj.get("label") if isinstance(obj.get("label"), str) and obj["label"].strip() else None
                    if "pid" in obj:
                        raw_pid = obj.get("pid")
                        rec_pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0 else None
                    else:
                        rec_pid = pid
                    rec_cwd = obj.get("cwd") if isinstance(obj.get("cwd"), str) and obj["cwd"].strip() else cwd
                    if isinstance(obj.get("osc"), str):
                        for parsed in extract_osc7501(obj["osc"]):
                            if parsed == "query":
                                try:
                                    conn.sendall(b"\x1b]7501;states=idle,working,done,blocked,error,clear:kinds=permission,question,auth\x1b\\")
                                except OSError:
                                    pass
                            elif isinstance(parsed, dict):
                                changed |= self.tracker.apply_record(sess, parsed, pid=rec_pid, cwd=rec_cwd, label=lbl)
                    else:
                        rec = normalize_json_record(obj)
                        if rec:
                            changed |= self.tracker.apply_record(sess, rec, pid=rec_pid, cwd=rec_cwd, label=lbl)
                    continue

            for parsed in extract_osc7501(line):
                if parsed == "query":
                    try:
                        conn.sendall(b"\x1b]7501;states=idle,working,done,blocked,error,clear:kinds=permission,question,auth\x1b\\")
                    except OSError:
                        pass
                elif isinstance(parsed, dict):
                    changed |= self.tracker.apply_record(default_session, parsed, pid=pid, cwd=cwd)

        try:
            conn.close()
        except OSError:
            pass

        if changed:
            self.wake_event.set()

    def run(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
        try:
            os.unlink(self.sock_path)
        except FileNotFoundError:
            pass
        except OSError:
            pass


class RexEventWatcher(threading.Thread):
    """Watches `rex events` and wakes the reporter on program_status changes."""

    def __init__(self, rex_cmd: str, rex_sock: str | None, wake_event: threading.Event) -> None:
        super().__init__(daemon=True)
        self.rex_cmd = rex_cmd
        self.rex_sock = rex_sock
        self.wake_event = wake_event
        self._stop = threading.Event()
        self._proc: subprocess.Popen[str] | None = None

    def run(self) -> None:
        while not self._stop.is_set():
            if self.rex_sock and not os.path.exists(self.rex_sock):
                self._stop.wait(2.0)
                continue
            env = dict(os.environ)
            if self.rex_sock:
                env["REX_SERVER"] = f"unix://{self.rex_sock}"
            try:
                self._proc = subprocess.Popen(
                    [self.rex_cmd, "events", "--json"],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                )
            except OSError:
                self._stop.wait(5.0)
                continue

            assert self._proc.stdout is not None
            try:
                for line in self._proc.stdout:
                    if self._stop.is_set():
                        break
                    if "program_status" in line:
                        self.wake_event.set()
            except Exception:
                pass
            if self._proc is not None:
                try:
                    self._proc.wait(timeout=1.0)
                except Exception:
                    pass
                self._proc = None
            if not self._stop.is_set():
                self._stop.wait(5.0)

    def stop(self) -> None:
        self._stop.set()
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=1.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass


def merge_sessions(rex_sessions: list[dict[str, Any]], psp_sessions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in rex_sessions + psp_sessions:
        key = (str(item["source"]), str(item["sessionId"]), str(item["recordId"]))
        seen[key] = item
    return list(seen.values())


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="sbxctl in-sandbox telemetry daemon")
    p.add_argument("--once", action="store_true", help="Collect once, write latest.json, and exit")
    p.add_argument("--no-send", action="store_true", help="Do not POST to control plane (still writes latest.json)")
    p.add_argument("--dump-json", action="store_true", help="Print collected JSON payload to stdout")
    p.add_argument("--interval", type=float, default=float(os.environ.get("SBX_TELEMETRY_INTERVAL", "15")))
    p.add_argument("--url", default=os.environ.get("SBX_TELEMETRY_URL", ""))
    p.add_argument("--token-file", default="/run/sbx/telemetry/token")
    p.add_argument("--socket", default=os.environ.get("SBX_PSP_SOCKET", "/run/sbx/telemetry/psp.sock"))
    p.add_argument("--latest-file", default="/run/sbx/telemetry/latest.json")
    p.add_argument("--pid-file", default="/run/sbx/telemetry/daemon.pid")
    p.add_argument("--log-file", default="/var/log/sbx-telemetry.log")
    p.add_argument("--proc-root", default="/proc")
    p.add_argument("--sys-root", default="/sys")
    p.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    p.add_argument("--disk-path", default=None)
    p.add_argument("--rex-cmd", default="rex")
    p.add_argument("--rex-sock", default="/run/rex/server.sock")
    p.add_argument("--sessions-url", default=os.environ.get("SBX_TELEMETRY_SESSIONS_URL", ""))
    p.add_argument("--session-sources", default=os.environ.get("SBX_TELEMETRY_SESSION_SOURCES", "/run/sbx/telemetry/session-sources.json"))
    p.add_argument("--session-state-file", default=os.environ.get("SBX_TELEMETRY_SESSION_STATE", "/var/lib/sbx/telemetry-sessions-state.json"))
    p.add_argument("--session-interval", type=float, default=float(os.environ.get("SBX_TELEMETRY_SESSION_INTERVAL", "60")))
    p.add_argument("--sync-sessions-once", action="store_true", help="Sync new/changed session transcripts once and exit")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    interval = max(0.2, float(args.interval))
    url = args.url.strip()
    rex_sock = args.rex_sock if args.rex_sock else None
    sessions_url = args.sessions_url.strip()

    session_worker = SessionSyncWorker(
        sessions_url=sessions_url,
        token_file=args.token_file,
        sources_file=args.session_sources,
        state_file=args.session_state_file,
    )

    if args.sync_sessions_once:
        res = session_worker.sync_once(timeout=15.0)
        if args.dump_json:
            print(json.dumps(res))
        return 0 if res.get("ok") else 1

    collector = HardwareCollector(
        proc_root=args.proc_root,
        sys_root=args.sys_root,
        cgroup_root=args.cgroup_root,
        disk_path=args.disk_path,
    )
    tracker = PspTracker()

    def build_payload(event: str) -> dict[str, Any]:
        tracker.prune_dead_pids(args.proc_root)
        hw = collector.collect()
        rex_sessions = collect_rex_sessions(args.rex_cmd, rex_sock, args.proc_root)
        psp_sessions = tracker.snapshot()
        sessions = merge_sessions(rex_sessions, psp_sessions)
        if event == "stopping":
            sessions = [s for s in sessions if s.get("state") not in ("working", "blocked")]
        return {
            "event": event,
            "reportedAt": now_iso(),
            "hardware": hw,
            "sessions": sessions,
        }

    # Initial warmup baseline so the very first report has delta CPU / RAPL / net rates.
    collector.collect()
    time.sleep(0.25)

    if args.once:
        payload = build_payload("sample")
        write_atomic_json(args.latest_file, payload)
        if url and not args.no_send:
            token = read_token(args.token_file)
            if token:
                post_report(url, token, payload)
        if args.dump_json:
            print(json.dumps(payload))
        return 0

    log_dir = os.path.dirname(args.log_file)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    log_fp = open(args.log_file, "a", encoding="utf-8", buffering=1)

    def log(msg: str) -> None:
        log_fp.write(f"[telemetry] {now_iso()} {msg}\n")

    pid_dir = os.path.dirname(args.pid_file)
    if pid_dir:
        os.makedirs(pid_dir, exist_ok=True)
    with open(args.pid_file, "w", encoding="utf-8") as f:
        f.write(f"{os.getpid()}\n")

    stop_event = threading.Event()
    wake_event = threading.Event()

    def on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()
        wake_event.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    sock_server = SocketServer(args.socket, tracker, args.proc_root, wake_event)
    try:
        sock_server.start_listening()
        sock_server.start()
    except OSError as err:
        log(f"warning: failed to listen on {args.socket}: {err}")

    rex_watcher = RexEventWatcher(args.rex_cmd, rex_sock, wake_event)
    rex_watcher.start()

    session_thread: SessionSyncThread | None = None
    if sessions_url and os.path.exists(args.session_sources):
        session_thread = SessionSyncThread(session_worker, args.session_interval, stop_event, log)
        session_thread.start()

    log(f"started (interval={interval:.0f}s, reporting={'enabled' if url else 'local-only'})")
    send_failing = False
    first = True

    try:
        while not stop_event.is_set():
            event_name = "boot" if first else "sample"
            first = False
            payload = build_payload(event_name)
            try:
                write_atomic_json(args.latest_file, payload)
            except OSError as err:
                log(f"warning: failed writing {args.latest_file}: {err}")

            if url and not args.no_send:
                token = read_token(args.token_file)
                if token:
                    ok, err_msg, _ = post_report(url, token, payload)
                    if not ok and not send_failing:
                        log(f"warning: failed reporting to {url}: {err_msg}")
                        send_failing = True
                    elif ok and send_failing:
                        log("reporting recovered")
                        send_failing = False

            # Sleep until next interval or an immediate wake from PSP socket / Rex events (debounced 0.25s).
            wake_event.wait(interval)
            if stop_event.is_set():
                break
            if wake_event.is_set():
                wake_event.clear()
                stop_event.wait(0.25)

        # Final stopping flush so sleeping sandboxes clear ephemeral working/blocked states.
        stopping_payload = build_payload("stopping")
        try:
            write_atomic_json(args.latest_file, stopping_payload)
        except OSError:
            pass
        if url and not args.no_send:
            token = read_token(args.token_file)
            if token:
                post_report(url, token, stopping_payload, timeout=3.0)
        if session_thread is not None:
            session_worker.sync_once(timeout=5.0)
        log("stopped cleanly")
    finally:
        rex_watcher.stop()
        sock_server.stop()
        try:
            os.unlink(args.pid_file)
        except OSError:
            pass
        log_fp.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
