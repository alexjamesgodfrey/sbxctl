# T3 is in use while any active run, subagent, background task, PR watch, or workflow run is alive;
# reads statev2.sqlite directly (read-only) when present and falls back to `t3 thread list`.
if python3 - <<'PY' 2>/dev/null
import datetime, glob, json, os, re, sqlite3, sys, time, urllib.parse

PROC_ROOT = os.environ.get("SBX_ACTIVITY_PROC_ROOT") or "/proc"


def pid_alive(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if PROC_ROOT != "/proc":
        if not os.path.isdir(os.path.join(PROC_ROOT, str(pid))):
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


def discover_proc_t3_bases():
    extra_bases = []
    live_proc_bases = set()
    if not os.path.isdir(PROC_ROOT):
        return extra_bases, live_proc_bases
    try:
        entries = os.listdir(PROC_ROOT)
    except OSError:
        return extra_bases, live_proc_bases

    for entry in entries:
        if not entry.isdigit() or not pid_alive(int(entry)):
            continue
        try:
            with open(os.path.join(PROC_ROOT, entry, "cmdline"), "rb") as f:
                raw = f.read()
        except OSError:
            continue
        if not raw:
            continue
        args = [a.decode("utf-8", errors="replace") for a in raw.rstrip(b"\x00").split(b"\x00")]
        if not args or not args[0]:
            continue
        prog = os.path.basename(args[0])
        is_t3 = prog == "t3" or (
            prog in ("node", "bun", "deno") and len(args) > 1 and os.path.basename(args[1]) == "t3"
        )
        if not is_t3 or "serve" not in args:
            continue

        base_dir = None
        i = 0
        while i < len(args):
            if args[i] == "--base-dir":
                base_dir = args[i + 1] if i + 1 < len(args) else ""
                break
            if args[i].startswith("--base-dir="):
                base_dir = args[i].split("=", 1)[1]
                break
            i += 1
        if base_dir is not None:
            if base_dir:
                extra_bases.append(base_dir)
                if os.path.isdir(base_dir):
                    live_proc_bases.add(os.path.realpath(base_dir))
        elif os.path.isdir("/root/.t3"):
            live_proc_bases.add(os.path.realpath("/root/.t3"))
    return extra_bases, live_proc_bases


def is_server_alive(base, live_proc_bases):
    runtime_path = os.path.join(base, "userdata", "server-runtime.json")
    try:
        with open(runtime_path, "r", encoding="utf-8") as f:
            info = json.load(f)
        if isinstance(info, dict) and pid_alive(info.get("pid")):
            return True
    except (OSError, ValueError):
        pass

    if base == "/root/.t3":
        try:
            with open("/run/sbx/t3-serve.pid", "r", encoding="utf-8") as f:
                raw = f.read().strip()
            if raw.isdigit() and pid_alive(int(raw)):
                return True
        except OSError:
            pass

    return os.path.isdir(base) and os.path.realpath(base) in live_proc_bases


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


def parse_ts(val):
    if isinstance(val, (int, float)) and val > 0:
        return int(val // 1000) if val > 10_000_000_000 else int(val)
    if not isinstance(val, str) or not val:
        return 0
    s = re.sub(r"\.\d+", "", val.strip())
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except ValueError:
        return 0


def parse_json_obj(raw):
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def is_holding_bg_task(task):
    if not isinstance(task, dict):
        return False
    if task.get("needsUserAction"):
        return False
    return task.get("awaited") is True or task.get("kind") in ("subagent", "background_task", None)


def table_cols(conn, table):
    return {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}


extra_bases, live_proc_bases = discover_proc_t3_bases()
bases = []
seen_bases = set()
for candidate in ["/root/.t3", *sorted(glob.glob("/home/*/.t3")), *extra_bases]:
    if not os.path.isdir(candidate):
        continue
    real = os.path.realpath(candidate)
    if real in seen_bases:
        continue
    seen_bases.add(real)
    bases.append(candidate)

dbs = [(b, os.path.join(b, "userdata", "statev2.sqlite")) for b in bases]
dbs = [(b, p) for (b, p) in dbs if os.path.isfile(p)]
if not dbs:
    sys.exit(2)

latest = 0
for base, db_path in dbs:
    alive = is_server_alive(base, live_proc_bases)
    conn = open_ro(db_path)
    if conn is None:
        if has_nonempty_wal(db_path):
            if alive:
                print("busy")
                sys.exit(0)
            try:
                mt = int(os.path.getmtime(f"{db_path}-wal"))
                if mt > latest:
                    latest = mt
            except OSError:
                pass
        continue

    saw_db_error = False
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        has_threads = "orchestration_v2_projection_threads" in tables
        has_runs = "orchestration_v2_projection_runs" in tables
        has_subagents = "orchestration_v2_projection_subagents" in tables
        has_pt = "orchestration_v2_projection_provider_threads" in tables
        has_turn_items = "orchestration_v2_projection_turn_items" in tables
        has_provider_turns = "orchestration_v2_projection_provider_turns" in tables
        has_workflows = "workflow_runs" in tables
        has_scheduled = "scheduled_tasks" in tables
        has_legacy_sessions = "projection_thread_sessions" in tables

        if alive:
            if has_runs:
                try:
                    if has_threads:
                        rows = conn.execute(
                            """
                            SELECT r.status, r.payload_json
                            FROM orchestration_v2_projection_runs r
                            LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = r.thread_id
                            WHERE (t.thread_id IS NULL OR (t.deleted_at IS NULL AND t.archived_at IS NULL))
                              AND r.status IN ('preparing', 'starting', 'running', 'waiting', 'queued')
                            """
                        )
                    else:
                        rows = conn.execute(
                            """
                            SELECT status, payload_json
                            FROM orchestration_v2_projection_runs
                            WHERE status IN ('preparing', 'starting', 'running', 'waiting', 'queued')
                            """
                        )
                    for status, payload_json in rows:
                        if status != "queued" or not parse_json_obj(payload_json).get("queueHeld"):
                            print("busy")
                            sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

            if has_subagents:
                try:
                    if has_threads:
                        row = conn.execute(
                            """
                            SELECT 1
                            FROM orchestration_v2_projection_subagents s
                            LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = s.thread_id
                            WHERE (t.thread_id IS NULL OR (t.deleted_at IS NULL AND t.archived_at IS NULL))
                              AND s.status IN ('pending', 'running', 'waiting')
                            LIMIT 1
                            """
                        ).fetchone()
                    else:
                        row = conn.execute(
                            "SELECT 1 FROM orchestration_v2_projection_subagents WHERE status IN ('pending', 'running', 'waiting') LIMIT 1"
                        ).fetchone()
                    if row:
                        print("busy")
                        sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

            if has_pt:
                try:
                    if has_threads:
                        rows = conn.execute(
                            """
                            SELECT pt.payload_json
                            FROM orchestration_v2_projection_provider_threads pt
                            LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = pt.thread_id
                            WHERE (t.thread_id IS NULL OR (t.deleted_at IS NULL AND t.archived_at IS NULL))
                              AND pt.payload_json IS NOT NULL
                            """
                        )
                    else:
                        rows = conn.execute(
                            "SELECT payload_json FROM orchestration_v2_projection_provider_threads WHERE payload_json IS NOT NULL"
                        )
                    for (payload_json,) in rows:
                        tasks = parse_json_obj(payload_json).get("pendingBackgroundTasks")
                        if isinstance(tasks, list) and any(is_holding_bg_task(task) for task in tasks):
                            print("busy")
                            sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

            if has_turn_items:
                try:
                    ti_cols = table_cols(conn, "orchestration_v2_projection_turn_items")
                    if "type" in ti_cols and "status" in ti_cols:
                        payload_sel = "ti.payload_json" if "payload_json" in ti_cols else "'{}'"
                        joins = []
                        conds = [
                            "ti.type IN ('subagent', 'dynamic_tool', 'command_execution')",
                            "ti.status IN ('pending', 'running', 'waiting')",
                        ]
                        if has_threads and "thread_id" in ti_cols:
                            joins.append("LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = ti.thread_id")
                            conds.append("(t.thread_id IS NULL OR (t.deleted_at IS NULL AND t.archived_at IS NULL))")
                        if has_runs and "run_id" in ti_cols:
                            joins.append("LEFT JOIN orchestration_v2_projection_runs r ON r.run_id = ti.run_id")
                            conds.append("(r.run_id IS NULL OR r.status != 'rolled_back')")
                        sql = f"SELECT ti.type, {payload_sel} FROM orchestration_v2_projection_turn_items ti {' '.join(joins)} WHERE {' AND '.join(conds)}"
                        for ti_type, payload_json in conn.execute(sql):
                            if ti_type == "subagent":
                                print("busy")
                                sys.exit(0)
                            if ti_type == "dynamic_tool":
                                inp = parse_json_obj(payload_json).get("input")
                                if not (isinstance(inp, dict) and (inp.get("persistent") is True or inp.get("IsDaemon") is True)):
                                    print("busy")
                                    sys.exit(0)
                            elif ti_type == "command_execution":
                                payload = parse_json_obj(payload_json)
                                if payload.get("completionWake") == "always" or payload.get("awaited") is True:
                                    print("busy")
                                    sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

            if has_threads:
                try:
                    for (payload_json,) in conn.execute(
                        """
                        SELECT payload_json
                        FROM orchestration_v2_projection_threads
                        WHERE deleted_at IS NULL
                          AND archived_at IS NULL
                          AND payload_json IS NOT NULL
                        """
                    ):
                        prs = parse_json_obj(payload_json).get("pullRequests")
                        if isinstance(prs, list):
                            for pr in prs:
                                if not isinstance(pr, dict):
                                    continue
                                if pr.get("source") == "stack-dismissed":
                                    continue
                                if isinstance(pr.get("watch"), dict):
                                    snap = pr.get("snapshot")
                                    state = snap.get("state") if isinstance(snap, dict) else None
                                    if state not in ("merged", "closed"):
                                        print("busy")
                                        sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

            if has_workflows:
                try:
                    row = conn.execute(
                        """
                        SELECT 1
                        FROM workflow_runs
                        WHERE ended_at IS NULL
                          AND COALESCE(held, 0) = 0
                          AND status IN ('running', 'waiting')
                        LIMIT 1
                        """
                    ).fetchone()
                    if row:
                        print("busy")
                        sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

            if has_scheduled:
                try:
                    if "last_run_status" in table_cols(conn, "scheduled_tasks"):
                        row = conn.execute(
                            "SELECT 1 FROM scheduled_tasks WHERE last_run_status = 'running' LIMIT 1"
                        ).fetchone()
                        if row:
                            print("busy")
                            sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

            if has_legacy_sessions:
                try:
                    pts_cols = table_cols(conn, "projection_thread_sessions")
                    if "status" in pts_cols:
                        if (
                            "projection_threads" in tables
                            and "thread_id" in pts_cols
                            and "deleted_at" in table_cols(conn, "projection_threads")
                        ):
                            row = conn.execute(
                                """
                                SELECT 1
                                FROM projection_thread_sessions s
                                LEFT JOIN projection_threads pt ON pt.thread_id = s.thread_id
                                WHERE (pt.thread_id IS NULL OR pt.deleted_at IS NULL)
                                  AND s.status IN ('starting', 'running')
                                LIMIT 1
                                """
                            ).fetchone()
                        else:
                            row = conn.execute(
                                "SELECT 1 FROM projection_thread_sessions WHERE status IN ('starting', 'running') LIMIT 1"
                            ).fetchone()
                        if row:
                            print("busy")
                            sys.exit(0)
                except sqlite3.Error:
                    saw_db_error = True

        if has_threads:
            try:
                for (ts,) in conn.execute(
                    "SELECT updated_at FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL"
                ):
                    sec = parse_ts(ts)
                    if sec > latest:
                        latest = sec
            except sqlite3.Error:
                saw_db_error = True

        if has_runs:
            try:
                for req_at, comp_at in conn.execute(
                    "SELECT requested_at, completed_at FROM orchestration_v2_projection_runs"
                ):
                    for val in (req_at, comp_at):
                        sec = parse_ts(val)
                        if sec > latest:
                            latest = sec
            except sqlite3.Error:
                saw_db_error = True

        if has_turn_items:
            try:
                if "updated_at" in table_cols(conn, "orchestration_v2_projection_turn_items"):
                    row = conn.execute(
                        "SELECT MAX(updated_at) FROM orchestration_v2_projection_turn_items"
                    ).fetchone()
                    if row:
                        sec = parse_ts(row[0])
                        if sec > latest:
                            latest = sec
            except sqlite3.Error:
                saw_db_error = True

        if has_provider_turns:
            try:
                pt_cols = table_cols(conn, "orchestration_v2_projection_provider_turns")
                sel = [c for c in ("started_at", "completed_at") if c in pt_cols]
                if sel:
                    for row in conn.execute(
                        f"SELECT {', '.join(sel)} FROM orchestration_v2_projection_provider_turns"
                    ):
                        for val in row:
                            sec = parse_ts(val)
                            if sec > latest:
                                latest = sec
            except sqlite3.Error:
                saw_db_error = True

        if has_workflows:
            try:
                for (ts,) in conn.execute("SELECT updated_at FROM workflow_runs"):
                    sec = parse_ts(ts)
                    if sec > latest:
                        latest = sec
            except sqlite3.Error:
                saw_db_error = True
    except sqlite3.Error:
        saw_db_error = True
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass

    if saw_db_error and has_nonempty_wal(db_path):
        if alive:
            print("busy")
            sys.exit(0)
        try:
            mt = int(os.path.getmtime(f"{db_path}-wal"))
            if mt > latest:
                latest = mt
        except OSError:
            pass

if latest > 0:
    print(latest)
PY
then
  exit 0
fi

printf '%s\n' "$SBX_WORKDIR" ${SBX_REPO_DIRS:-} | awk '!seen[$0]++' | while read -r dir; do
  threads=$(t3 thread list --json --project "$dir" --base-dir /root/.t3 2>/dev/null) && jq -c . <<<"$threads" 2>/dev/null
done | jq -rs '
  # T3 lists pending background tasks as an array, empty when there are none.
  def pending: .pendingBackgroundTasks | if type == "array" then length > 0 else (. != null and . != false) end;
  def watching_pr: .pullRequests | if type == "array" then any(.[]; .watching == true) else false end;
  (add // []) as $threads
  | if any($threads[]; (.status | . == "running" or . == "preparing" or . == "starting" or . == "queued" or . == "waiting" or . == "blockedOnThreadWait") or pending or watching_pr) then "busy"
    else [$threads[] | .updatedAt // empty | sub("\\.[0-9]+"; "") | fromdateiso8601] | max // empty
    end'
