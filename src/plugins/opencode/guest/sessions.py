#!/usr/bin/env python3
"""OpenCode's sessions, for the profile's knowledge store (see SessionSource in core/knowledge.ts).

stdin: {"<id>": "<updatedAt>"} for the sessions already stored. stdout: one JSON object per
session that is new or changed: what the person and OpenCode said, and OpenCode's own export of
it, which `opencode session import` takes back."""
import glob, json, os, sqlite3, subprocess, sys, urllib.parse
from datetime import datetime, timezone

known = json.load(sys.stdin) if not sys.stdin.isatty() else {}
LIMIT = 2_000_000


def opencode(cwd, *args):
    done = subprocess.run(["opencode", "--standalone", *args], cwd=cwd, capture_output=True, text=True, timeout=90)
    if done.returncode != 0 and "standalone" in (done.stderr or "").lower():
        done = subprocess.run(["opencode", *args], cwd=cwd, capture_output=True, text=True, timeout=90)
    return done.stdout if done.returncode == 0 else None


def when(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(ms, (int, float)) else ""


def opencode_db_path():
    return os.environ.get("SBX_OPENCODE_DB") or os.path.join(
        os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"),
        "opencode",
        "opencode.db",
    )


def has_nonempty_wal(path):
    wal = f"{path}-wal"
    try:
        return os.path.isfile(wal) and os.path.getsize(wal) > 0
    except OSError:
        return False


def open_ro(path):
    import time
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

    # Never open with immutable=1 while an uncheckpointed WAL exists; it hides uncommitted frames.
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


def projects_to_scan(db_path, projects, known):
    """Return only projects with unsynced OpenCode sessions so idle polls never start opencode serve."""
    if not os.path.isfile(db_path):
        return []
    conn = open_ro(db_path)
    if conn is None:
        return projects
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        session_table = "session_v2" if "session_v2" in tables else ("session" if "session" in tables else None)
        if session_table is None:
            return [] if not tables else projects
        cols = {row[1] for row in conn.execute(f'PRAGMA table_info("{session_table}")')}
        if "id" not in cols or "time_updated" not in cols:
            return projects

        dir_expr = 's."directory"' if "directory" in cols else "NULL"
        worktree_expr = "NULL"
        join_clause = ""
        if "project" in tables and "project_id" in cols:
            proj_cols = {row[1] for row in conn.execute('PRAGMA table_info("project")')}
            if "id" in proj_cols and "worktree" in proj_cols:
                worktree_expr = 'p."worktree"'
                join_clause = ' LEFT JOIN "project" p ON p."id" = s."project_id"'

        conditions = []
        if "parent_id" in cols:
            conditions.append('s."parent_id" IS NULL')
        msg_table = "session_message" if session_table == "session_v2" else "message"
        if msg_table in tables:
            msg_cols = {row[1] for row in conn.execute(f'PRAGMA table_info("{msg_table}")')}
            if "session_id" in msg_cols:
                conditions.append(f'EXISTS (SELECT 1 FROM "{msg_table}" m WHERE m."session_id" = s."id")')
        where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""

        rows = conn.execute(
            f'SELECT s."id", s."time_updated", {dir_expr}, {worktree_expr} FROM "{session_table}" s{join_clause}{where_clause}'
        ).fetchall()
    except sqlite3.Error:
        return projects
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass

    real_projects = [
        (proj, rp, "/" if rp == os.sep else rp + os.sep)
        for proj in projects
        for rp in (os.path.realpath(proj),)
    ]
    matched = set()
    for sid, updated_ms, directory, worktree in rows:
        if not sid or known.get(sid) == when(updated_ms):
            continue
        paths = [p for p in (directory, worktree) if isinstance(p, str) and p]
        if not paths:
            return projects
        for p in paths:
            rp = os.path.realpath(p)
            for proj, rproj, prefix in real_projects:
                if rp == rproj or rp.startswith(prefix):
                    matched.add(proj)
    return [proj for proj in projects if proj in matched]


projects = [
    p
    for p in dict.fromkeys([os.environ.get("SBX_WORKDIR", "")] + sorted(p.rstrip("/") for p in glob.glob("/work/*/")))
    if p and os.path.isdir(p)
]
if not projects:
    sys.exit(0)

seen = set()
# OpenCode lists the sessions of the directory it is asked from: the repos.
for project in projects_to_scan(opencode_db_path(), projects, known):
    try:
        listed = json.loads(opencode(project, "session", "list", "--format", "json", "-n", "200") or "[]")
    except ValueError:
        continue
    for session in listed:
        sid, updated = session.get("id"), when(session.get("updated"))
        if not sid or sid in seen or known.get(sid) == updated:
            continue
        seen.add(sid)
        native = opencode(project, "session", "export", sid)
        try:
            exported = json.loads(native or "")
        except ValueError:
            continue
        turns, size = [], 0
        for message in exported.get("messages", []):
            kind = message.get("type")
            if kind == "user":
                said = message.get("text") or ""
            elif kind == "assistant":
                said = "\n\n".join(p.get("text", "") for p in message.get("content") or [] if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str))
            else:
                continue
            said = said.strip()
            if not said or size > LIMIT:
                continue
            turns.append(f"## {'User' if kind == 'user' else 'OpenCode'}\n\n{said}")
            size += len(said)
        if not turns:
            continue
        first = turns[0].split("\n\n", 1)[1].strip().splitlines()[0]
        print(json.dumps({"id": sid, "title": first[:120], "updatedAt": updated, "createdAt": when(session.get("created")), "cwd": session.get("directory") or project, "transcript": "\n\n".join(turns) + "\n", "native": native}))
