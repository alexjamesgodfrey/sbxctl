# OpenCode is in use when a server reports active sessions, a headless `opencode run` is alive,
# or a session/message/part table changes — ignoring background catalog writes (`kv`, `project`),
# idle `opencode serve` daemons, or bare TUI processes.
python3 - <<'PY' 2>/dev/null
import base64, glob, json, os, re, sqlite3, sys, time, urllib.parse, urllib.request

TABLES = ("session_v2", "session_message", "session_part", "session", "message", "part")
COLS = ("time_updated", "time_created", "time_busy", "time_idle", "time_compacting")
LOOPBACK_HOSTS = {
    "127.0.0.1": "127.0.0.1",
    "localhost": "localhost",
    "::1": "[::1]",
    "0.0.0.0": "127.0.0.1",
    "::": "[::1]",
}
VALUE_FLAGS = {
    "-m", "--model", "-s", "--session", "--dir", "--agent",
    "--attach", "--port", "--hostname", "--format", "-f", "--file",
}
PROC_ROOT = os.environ.get("SBX_ACTIVITY_PROC_ROOT") or "/proc"


def pid_alive(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if PROC_ROOT != "/proc":
        pdir = os.path.join(PROC_ROOT, str(pid))
        if not os.path.isdir(pdir):
            return False
    else:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        except OSError:
            return False
    try:
        with open(os.path.join(PROC_ROOT, str(pid), "stat"), "r", encoding="utf-8", errors="replace") as f:
            stat = f.read()
        rparen = stat.rfind(")")
        if rparen != -1:
            fields = stat[rparen + 1 :].strip().split()
            if fields and fields[0] in ("Z", "X"):
                return False
    except OSError:
        pass
    return True


def unique_dirs(candidates):
    out = []
    seen = set()
    for d in candidates:
        if not d or not os.path.isdir(d):
            continue
        real = os.path.realpath(d)
        if real in seen:
            continue
        seen.add(real)
        out.append(d)
    return out


def check_service_files():
    state_candidates = [
        "/root/.local/state/opencode",
        *glob.glob("/home/*/.local/state/opencode"),
    ]
    xdg_state = os.environ.get("XDG_STATE_HOME")
    if xdg_state:
        state_candidates.append(os.path.join(xdg_state, "opencode"))

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for state_dir in unique_dirs(state_candidates):
        try:
            names = sorted(os.listdir(state_dir))
        except OSError:
            continue
        for name in names:
            if not re.fullmatch(r"service(?:-[A-Za-z0-9._-]+)?\.json", name):
                continue
            path = os.path.join(state_dir, name)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    info = json.load(f)
            except (OSError, ValueError):
                continue
            if not isinstance(info, dict):
                continue
            if not pid_alive(info.get("pid")):
                continue
            raw_url = info.get("url")
            if not isinstance(raw_url, str) or not raw_url:
                continue
            parsed = urllib.parse.urlsplit(raw_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue
            mapped_host = LOOPBACK_HOSTS.get(parsed.hostname.lower())
            if not mapped_host:
                continue
            port_part = f":{parsed.port}" if parsed.port else ""
            base = f"{parsed.scheme}://{mapped_host}{port_part}{parsed.path.rstrip('/')}"
            req = urllib.request.Request(f"{base}/api/session/active")
            password = info.get("password")
            if isinstance(password, str) and password:
                token = base64.b64encode(f"opencode:{password}".encode("utf-8")).decode("ascii")
                req.add_header("Authorization", f"Basic {token}")
            try:
                with opener.open(req, timeout=2.0) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            except Exception:
                continue
            active = (
                payload["data"]
                if isinstance(payload, dict) and "data" in payload and isinstance(payload["data"], (dict, list))
                else payload
            )
            if isinstance(active, (dict, list)) and len(active) > 0:
                return True
    return False


def check_headless_runs():
    if not os.path.isdir(PROC_ROOT):
        return False
    try:
        entries = os.listdir(PROC_ROOT)
    except OSError:
        return False
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if not pid_alive(pid):
            continue
        try:
            with open(os.path.join(PROC_ROOT, entry, "cmdline"), "rb") as f:
                raw = f.read()
        except OSError:
            continue
        if not raw:
            continue
        argv = raw.rstrip(b"\x00").split(b"\x00")
        args = [a.decode("utf-8", errors="replace") for a in argv]
        if not args or not args[0]:
            continue
        prog = os.path.basename(args[0])
        if prog == "opencode":
            subargs = args[1:]
        elif prog in ("node", "bun", "deno") and len(args) > 1 and os.path.basename(args[1]) == "opencode":
            subargs = args[2:]
        else:
            continue

        pre_dash = subargs[: subargs.index("--")] if "--" in subargs else subargs
        if any(a in ("-h", "--help", "-v", "--version") for a in pre_dash):
            continue

        cmd = None
        i = 0
        while i < len(pre_dash):
            arg = pre_dash[i]
            if arg in VALUE_FLAGS:
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            cmd = arg
            break
        if cmd == "run":
            return True
    return False


def has_nonempty_wal(path):
    wal = f"{path}-wal"
    try:
        return os.path.isfile(wal) and os.path.getsize(wal) > 0
    except OSError:
        return False


def open_ro(path):
    quoted = urllib.parse.quote(path, safe="/")
    wal_active = has_nonempty_wal(path)
    for attempt in range(2):
        conn = None
        try:
            conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=5.0)
            conn.execute("PRAGMA query_only = ON")
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            return conn
        except sqlite3.Error:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            if attempt == 0:
                time.sleep(0.05)

    # Only fall back to immutable=1 when no non-empty WAL exists; immutable skips -wal frames.
    if not wal_active:
        conn = None
        try:
            conn = sqlite3.connect(f"file:{quoted}?mode=ro&immutable=1", uri=True, timeout=5.0)
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            return conn
        except sqlite3.Error:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
    return None


if check_service_files() or check_headless_runs():
    print("busy")
    sys.exit(0)

data_candidates = [
    "/root/.local/share/opencode",
    *glob.glob("/home/*/.local/share/opencode"),
]
opencode_data_dir = os.environ.get("OPENCODE_DATA_DIR")
if opencode_data_dir:
    data_candidates.append(opencode_data_dir)
xdg_data = os.environ.get("XDG_DATA_HOME")
if xdg_data:
    data_candidates.append(os.path.join(xdg_data, "opencode"))

db_paths = []
seen_dbs = set()
for data_dir in unique_dirs(data_candidates):
    try:
        names = sorted(os.listdir(data_dir))
    except OSError:
        continue
    for name in names:
        if not re.fullmatch(r"opencode(?:-[A-Za-z0-9_-]+)?\.db", name):
            continue
        p = os.path.join(data_dir, name)
        if not os.path.isfile(p):
            continue
        real = os.path.realpath(p)
        if real in seen_dbs:
            continue
        seen_dbs.add(real)
        db_paths.append(p)

latest = 0
for db_path in db_paths:
    conn = open_ro(db_path)
    if conn is None:
        if has_nonempty_wal(db_path):
            try:
                mt = int(os.path.getmtime(f"{db_path}-wal"))
                if mt > latest:
                    latest = mt
            except OSError:
                pass
        continue
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        for table in TABLES:
            if table not in tables:
                continue
            cols = {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}
            present = [col for col in COLS if col in cols]
            if not present:
                continue
            exprs = ", ".join(f'MAX("{col}")' for col in present)
            row = conn.execute(f'SELECT {exprs} FROM "{table}"').fetchone()
            if not row:
                continue
            for val in row:
                if isinstance(val, (int, float)) and val > 0:
                    sec = int(val // 1000) if val > 10_000_000_000 else int(val)
                    if sec > latest:
                        latest = sec
    except sqlite3.Error:
        if has_nonempty_wal(db_path):
            try:
                mt = int(os.path.getmtime(f"{db_path}-wal"))
                if mt > latest:
                    latest = mt
            except OSError:
                pass
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass

if latest > 0:
    print(latest)
PY
