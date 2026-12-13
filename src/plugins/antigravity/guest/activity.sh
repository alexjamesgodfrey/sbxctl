# Antigravity is in use while a live `agy` process has an active swarm member, an active
# detached subagent, an active non-daemon background task, or recent conversation/brain writes.
if python3 - <<'PY' 2>/dev/null
import datetime, glob, json, os, re, sqlite3, sys, time, urllib.parse

PROC_ROOT = os.environ.get("SBX_ACTIVITY_PROC_ROOT") or "/proc"
MAX_MEMBERS_BYTES = 1024 * 1024
MAX_DETACHED_CHILDREN = 64
MAX_MESSAGE_FILES = 2000
MAX_TASK_FILES = 256
MAX_STEP_PAYLOAD_BYTES = 8192
TASK_LOG_RE = re.compile(r"^task-(\d+)\.log$")
DAEMON_FLAG_RE = re.compile(r'"IsDaemon"\s*:\s*true\b')


def proc_info(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if PROC_ROOT != "/proc":
        if not os.path.isdir(os.path.join(PROC_ROOT, str(pid))):
            return None
    else:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return None
        except PermissionError:
            pass
        except OSError:
            return None
    ppid = None
    tty_nr = 0
    try:
        with open(os.path.join(PROC_ROOT, str(pid), "stat"), "r", encoding="utf-8", errors="replace") as f:
            stat = f.read()
        rparen = stat.rfind(")")
        if rparen != -1:
            fields = stat[rparen + 1 :].strip().split()
            if fields and fields[0] in ("Z", "X"):
                return None
            if len(fields) >= 5:
                ppid = int(fields[1])
                tty_nr = int(fields[4])
    except (OSError, ValueError):
        pass
    return (ppid, tty_nr)


def inspect_live_agy():
    if not os.path.isdir(PROC_ROOT):
        return (False, False)
    try:
        entries = os.listdir(PROC_ROOT)
    except OSError:
        return (False, False)
    agy_pids = set()
    live_procs = []
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        info = proc_info(pid)
        if info is None:
            continue
        live_procs.append(info)
        try:
            with open(os.path.join(PROC_ROOT, entry, "cmdline"), "rb") as f:
                raw = f.read()
        except OSError:
            continue
        if not raw:
            continue
        args = [a.decode("utf-8", errors="replace") for a in raw.rstrip(b"\x00").split(b"\x00")]
        if args and os.path.basename(args[0]) == "agy":
            agy_pids.add(pid)
    has_agy = len(agy_pids) > 0
    has_pty_child = has_agy and any(ppid in agy_pids and tty_nr != 0 for ppid, tty_nr in live_procs)
    return (has_agy, has_pty_child)


def parse_iso(val):
    if not isinstance(val, str) or not val:
        return None
    s = re.sub(r"\.\d+", "", val.strip())
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def is_active_member(member):
    if not isinstance(member, dict):
        return False
    if str(member.get("role") or "").lower() == "coordinator":
        return False
    if member.get("killed") is True:
        return False
    desired = str(member.get("desired_state") or "").upper()
    phase = str(member.get("phase") or "").upper()
    wake_mode = str(member.get("wake_mode") or "").lower()
    if desired in ("KILLED", "STOPPED", "PAUSED", "PARKED"):
        return False
    if phase in ("KILLED", "STOPPED", "WAITING", "IDLE", "DONE", "COMPLETED", "FAILED", "ERROR"):
        return False
    if wake_mode in ("mentions", "anything"):
        return False
    return phase in ("RUNNING", "WORKING", "STARTING") or desired in ("RUNNING", "WORKING") or wake_mode == "working"


def read_messages(msg_dir):
    if not os.path.isdir(msg_dir):
        return []
    try:
        names = sorted(n for n in os.listdir(msg_dir) if n.endswith(".json") and n != "read.json")
    except OSError:
        return None
    if len(names) > MAX_MESSAGE_FILES:
        return None
    messages = []
    for name in names:
        path = os.path.join(msg_dir, name)
        try:
            st = os.stat(path)
            if st.st_size > MAX_MEMBERS_BYTES:
                continue
            with open(path, "r", encoding="utf-8") as f:
                obj = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue
        messages.append(obj)
    return messages


def load_parent_state(root_dir):
    parent_msgs = read_messages(os.path.join(root_dir, ".system_generated", "messages"))
    if parent_msgs is None:
        return None
    reported = {}
    last_restart_ts = 0.0
    for msg in parent_msgs:
        sender = msg.get("sender")
        ts = parse_iso(msg.get("timestamp"))
        if sender == "system":
            content = msg.get("content")
            if isinstance(content, str) and "background tasks have been stopped" in content.lower():
                if ts is not None and ts > last_restart_ts:
                    last_restart_ts = ts
            src = msg.get("sourceMetadata")
            rep_id = src.get("conversationId") if isinstance(src, dict) else None
        else:
            rep_id = sender
        if isinstance(rep_id, str) and rep_id:
            val = float("inf") if ts is None else ts
            if rep_id not in reported or val > reported[rep_id]:
                reported[rep_id] = val
    return (reported, last_restart_ts)


def has_nonempty_wal(path):
    wal = f"{path}-wal"
    try:
        return os.path.isfile(wal) and os.path.getsize(wal) > 0
    except OSError:
        return False


def is_daemon_task(conv_db_path, step_idx):
    if not os.path.isfile(conv_db_path):
        return False
    quoted = urllib.parse.quote(conv_db_path, safe="/")
    wal_active = has_nonempty_wal(conv_db_path)
    conn = None
    for attempt in range(2):
        try:
            conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=2.0)
            conn.execute("PRAGMA query_only = ON")
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            break
        except sqlite3.Error:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                conn = None
            if attempt == 0:
                time.sleep(0.05)

    if conn is None and not wal_active:
        try:
            conn = sqlite3.connect(f"file:{quoted}?mode=ro&immutable=1", uri=True, timeout=2.0)
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        except sqlite3.Error:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                conn = None

    if conn is None:
        return False

    try:
        row = conn.execute(
            "SELECT substr(step_payload, 1, ?) FROM steps WHERE idx = ?",
            (MAX_STEP_PAYLOAD_BYTES, step_idx),
        ).fetchone()
        if not row or row[0] is None:
            return False
        raw = row[0]
        if isinstance(raw, memoryview):
            raw = bytes(raw)
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        return bool(DAEMON_FLAG_RE.search(text))
    except sqlite3.Error:
        return False
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass


has_agy, has_agy_pty_child = inspect_live_agy()
if not has_agy:
    sys.exit(1)

booted = 0.0
try:
    with open("/run/sbx/booted", "r", encoding="utf-8") as f:
        booted = float(f.read().strip())
except (OSError, ValueError):
    booted = 0.0

brain_patterns = [
    "/root/.t3/userdata/providers/antigravity/*/antigravity-acp/brain",
    "/home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/brain",
    "/root/.gemini/antigravity-cli/brain",
    "/home/*/.gemini/antigravity-cli/brain",
]

for brain_pattern in brain_patterns:
    for brain_dir in sorted(glob.glob(brain_pattern)):
        if not os.path.isdir(brain_dir):
            continue
        try:
            root_ids = sorted(os.listdir(brain_dir))
        except OSError:
            continue
        for root_id in root_ids:
            root_dir = os.path.join(brain_dir, root_id)
            if not os.path.isdir(root_dir):
                continue

            swarm_conv_ids = set()
            members_path = os.path.join(root_dir, ".system_generated", "swarm", "members.json")
            if os.path.isfile(members_path):
                try:
                    st = os.stat(members_path)
                    if st.st_size <= MAX_MEMBERS_BYTES:
                        with open(members_path, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        members = data.get("members") if isinstance(data, dict) else None
                        if isinstance(members, dict):
                            for member in members.values():
                                if isinstance(member, dict):
                                    cid = member.get("conversation_id")
                                    if isinstance(cid, str) and cid:
                                        swarm_conv_ids.add(cid)
                            if st.st_mtime >= booted and any(is_active_member(m) for m in members.values()):
                                print("busy")
                                sys.exit(0)
                except (OSError, ValueError):
                    pass

            parent_loaded = False
            parent_state = None

            subagents_dir = os.path.join(root_dir, ".system_generated", "subagents")
            if os.path.isdir(subagents_dir):
                try:
                    sub_names = sorted(n for n in os.listdir(subagents_dir) if n.endswith(".json"))
                except OSError:
                    sub_names = []

                for sub_name in sub_names[:MAX_DETACHED_CHILDREN]:
                    child_id = sub_name[:-5]
                    if child_id in swarm_conv_ids:
                        continue
                    sub_path = os.path.join(subagents_dir, sub_name)
                    try:
                        st = os.stat(sub_path)
                    except OSError:
                        continue
                    if st.st_size > MAX_MEMBERS_BYTES or st.st_mtime < booted:
                        continue
                    try:
                        with open(sub_path, "r", encoding="utf-8") as f:
                            rec = json.load(f)
                    except (OSError, ValueError):
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if rec.get("conversationId") not in (None, child_id):
                        continue
                    if str(rec.get("state") or "").upper() != "SUBAGENT_STATE_ALIVE":
                        continue

                    if not parent_loaded:
                        parent_state = load_parent_state(root_dir)
                        parent_loaded = True
                    if parent_state is None:
                        break
                    reported = parent_state[0]

                    if child_id not in reported:
                        print("busy")
                        sys.exit(0)

                    child_msgs = read_messages(os.path.join(brain_dir, child_id, ".system_generated", "messages"))
                    if child_msgs is None:
                        continue
                    last_rep = reported[child_id]
                    for msg in child_msgs:
                        if msg.get("sender") == root_id:
                            ts = parse_iso(msg.get("timestamp"))
                            if ts is not None and ts > last_rep:
                                print("busy")
                                sys.exit(0)

            if parent_loaded and parent_state is None:
                continue

            if has_agy_pty_child:
                tasks_dir = os.path.join(root_dir, ".system_generated", "tasks")
                if os.path.isdir(tasks_dir):
                    candidates = []
                    try:
                        task_names = os.listdir(tasks_dir)
                    except OSError:
                        task_names = []
                    for name in task_names:
                        m = TASK_LOG_RE.match(name)
                        if not m:
                            continue
                        task_path = os.path.join(tasks_dir, name)
                        try:
                            st = os.stat(task_path)
                        except OSError:
                            continue
                        if st.st_mtime >= booted:
                            step_str = m.group(1)
                            candidates.append((st.st_mtime, int(step_str), step_str))
                    candidates.sort(reverse=True)
                    conv_db_path = None
                    for mtime, step_idx_int, step_idx_str in candidates[:MAX_TASK_FILES]:
                        if not parent_loaded:
                            parent_state = load_parent_state(root_dir)
                            parent_loaded = True
                        if parent_state is None:
                            break
                        reported, last_restart_ts = parent_state
                        if last_restart_ts > 0 and mtime <= last_restart_ts:
                            continue
                        if f"{root_id}/task-{step_idx_str}" in reported:
                            continue
                        if conv_db_path is None:
                            conv_db_path = os.path.join(os.path.dirname(brain_dir), "conversations", f"{root_id}.db")
                        if is_daemon_task(conv_db_path, step_idx_int):
                            continue
                        print("busy")
                        sys.exit(0)

sys.exit(1)
PY
then
  exit 0
fi

{
  find /root/.t3/userdata/providers/antigravity/*/antigravity-acp/conversations /home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/conversations /root/.gemini/antigravity-cli/conversations /home/*/.gemini/antigravity-cli/conversations \
    -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null
  find /root/.t3/userdata/providers/antigravity/*/antigravity-acp/brain /home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/brain \
    -type f -printf '%T@\n' 2>/dev/null
} | sort -n | tail -1 | cut -d. -f1
