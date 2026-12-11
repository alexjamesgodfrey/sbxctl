# OpenCode is in use when a session, message, or part changes, not on background catalog writes in
# other tables (`kv`, `project`), whoever started it (T3, a terminal) and in whichever account.
python3 - /root/.local/share/opencode/opencode.db /home/*/.local/share/opencode/opencode.db <<'PY' 2>/dev/null
import os, sqlite3, sys, urllib.parse

TABLES = ("session_v2", "session_message", "session_part", "session", "message", "part")
COLS = ("time_updated", "time_created", "time_busy", "time_idle", "time_compacting")


def open_ro(path):
    quoted = urllib.parse.quote(path, safe="/")
    for suffix in ("?mode=ro", "?mode=ro&immutable=1"):
        conn = None
        try:
            conn = sqlite3.connect(f"file:{quoted}{suffix}", uri=True, timeout=2.0)
            if suffix == "?mode=ro":
                conn.execute("PRAGMA query_only = ON")
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            return conn
        except sqlite3.Error:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
    return None


latest = 0
for db_path in sys.argv[1:]:
    if not os.path.isfile(db_path):
        continue
    conn = open_ro(db_path)
    if conn is None:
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
        pass
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass

if latest > 0:
    print(latest)
PY
