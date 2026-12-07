# T3 is in use while a live `t3 serve` has an active unblocked run, awaited/agent background
# work, or active legacy session; otherwise it was last used when work or user interaction last
# occurred. Queries SQLite read-only across `/root/.t3` (shared) or `/home/*/.t3` (per-person).
python3 - <<'PY'
import datetime, glob, json, os, shlex, sqlite3, subprocess

raw_dbs = os.environ.get("SBX_T3_ACTIVITY_DBS", "").strip()
raw_bases = os.environ.get("SBX_T3_BASE_DIRS", "").strip()
if raw_dbs:
    db_paths = [p for p in raw_dbs.split(os.pathsep) if p and os.path.isfile(p)]
elif raw_bases:
    if os.pathsep in raw_bases:
        base_list = [b for b in raw_bases.split(os.pathsep) if b]
    elif os.path.exists(raw_bases):
        base_list = [raw_bases]
    else:
        base_list = raw_bases.split()
    db_paths = [p for p in (os.path.join(b, "userdata", "statev2.sqlite") for b in base_list) if os.path.isfile(p)]
elif os.environ.get("SBX_T3_PER_PERSON") == "1":
    db_paths = [p for p in sorted(glob.glob("/home/*/.t3/userdata/statev2.sqlite")) if os.path.isfile(p)]
else:
    db_paths = [p for p in ["/root/.t3/userdata/statev2.sqlite"] if os.path.isfile(p)]

if not db_paths:
    raise SystemExit(0)

check_proc_env = os.environ.get("SBX_T3_ACTIVITY_CHECK_PROC", "").strip()
if check_proc_env == "1":
    check_proc = True
elif check_proc_env == "0":
    check_proc = False
else:
    check_proc = not (bool(raw_dbs) or bool(raw_bases))


def parse_iso(val):
    if not val or not isinstance(val, str):
        return None
    s = val.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except Exception:
        return None


def cmdline_matches_t3_serve(argv, t3_home, require_base_dir=False):
    if not argv or "serve" not in argv:
        return False
    has_base_dir = False
    base_dir = None
    for i, arg in enumerate(argv):
        if arg == "--base-dir":
            has_base_dir = True
            base_dir = argv[i + 1] if i + 1 < len(argv) else ""
        elif arg.startswith("--base-dir="):
            has_base_dir = True
            base_dir = arg.split("=", 1)[1]
    if has_base_dir:
        if not base_dir:
            return False
        return os.path.realpath(base_dir) == os.path.realpath(t3_home)
    return not require_base_dir


def read_pid_argv(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    proc_cmdline = f"/proc/{pid}/cmdline"
    if os.path.exists(proc_cmdline):
        try:
            with open(proc_cmdline, "rb") as f:
                raw = f.read()
            if not raw:
                return None
            return [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
        except OSError:
            return None
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    try:
        res = subprocess.run(
            ["ps", "-ww", "-o", "args=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2,
        )
    except Exception:
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    line = res.stdout.strip()
    try:
        return shlex.split(line)
    except ValueError:
        return line.split()


def t3_serve_alive(db_path):
    userdata_dir = os.path.dirname(os.path.abspath(db_path))
    t3_home = os.path.dirname(userdata_dir)
    runtime_path = os.path.join(userdata_dir, "server-runtime.json")
    if os.path.isfile(runtime_path):
        try:
            with open(runtime_path, "r", encoding="utf-8") as f:
                rt = json.load(f)
            if isinstance(rt, dict):
                argv = read_pid_argv(rt.get("pid"))
                if cmdline_matches_t3_serve(argv, t3_home, require_base_dir=False):
                    return True
        except Exception:
            pass
    if os.path.isdir("/proc"):
        try:
            entries = os.listdir("/proc")
        except OSError:
            entries = []
        for entry in entries:
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/cmdline", "rb") as f:
                    raw = f.read()
            except OSError:
                continue
            if not raw:
                continue
            argv = [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
            if cmdline_matches_t3_serve(argv, t3_home, require_base_dir=True):
                return True
    return False


def table_cols(cur, table):
    try:
        return {r[1] for r in cur.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


latest = 0
for db_path in db_paths:
    server_alive = t3_serve_alive(db_path) if check_proc else True
    con = None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        cur = con.cursor()
        tables = {
            r[0]
            for r in cur.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
        v2_threads_cols = (
            table_cols(cur, "orchestration_v2_projection_threads")
            if "orchestration_v2_projection_threads" in tables
            else set()
        )
        v2_threads_filter_ready = "thread_id" in v2_threads_cols and "deleted_at" in v2_threads_cols

        if server_alive:
            if "orchestration_v2_projection_runs" in tables:
                run_cols = table_cols(cur, "orchestration_v2_projection_runs")
                if "status" in run_cols:
                    conds = ["r.status IN ('preparing', 'starting', 'running')"]
                    if "thread_id" in run_cols:
                        if v2_threads_filter_ready:
                            conds.append(
                                "NOT EXISTS (SELECT 1 FROM orchestration_v2_projection_threads t WHERE t.thread_id = r.thread_id AND t.deleted_at IS NOT NULL)"
                            )
                        if "orchestration_v2_projection_runtime_requests" in tables:
                            rr_cols = table_cols(cur, "orchestration_v2_projection_runtime_requests")
                            if "thread_id" in rr_cols and "status" in rr_cols:
                                conds.append(
                                    "NOT EXISTS (SELECT 1 FROM orchestration_v2_projection_runtime_requests rr WHERE rr.thread_id = r.thread_id AND rr.status = 'pending')"
                                )
                    try:
                        row = cur.execute(
                            f"SELECT 1 FROM orchestration_v2_projection_runs r WHERE {' AND '.join(conds)} LIMIT 1"
                        ).fetchone()
                        if row is not None:
                            print("busy")
                            raise SystemExit(0)
                    except sqlite3.Error:
                        pass

            if "orchestration_v2_projection_provider_threads" in tables:
                pt_cols = table_cols(cur, "orchestration_v2_projection_provider_threads")
                if "payload_json" in pt_cols:
                    conds = ["pt.payload_json IS NOT NULL"]
                    if "thread_id" in pt_cols and v2_threads_filter_ready:
                        conds.append(
                            "NOT EXISTS (SELECT 1 FROM orchestration_v2_projection_threads t WHERE t.thread_id = pt.thread_id AND t.deleted_at IS NOT NULL)"
                        )
                    try:
                        for (payload_json,) in cur.execute(
                            f"SELECT pt.payload_json FROM orchestration_v2_projection_provider_threads pt WHERE {' AND '.join(conds)}"
                        ):
                            try:
                                payload = json.loads(payload_json)
                            except Exception:
                                continue
                            if not isinstance(payload, dict):
                                continue
                            pending = payload.get("pendingBackgroundTasks")
                            if not isinstance(pending, list):
                                continue
                            for task in pending:
                                if not isinstance(task, dict):
                                    continue
                                task_id = str(task.get("taskId") or "")
                                if task_id.startswith("pull-request-watch:"):
                                    continue
                                if task.get("awaited") is True or task.get("kind") in (
                                    "subagent",
                                    "background_task",
                                ):
                                    print("busy")
                                    raise SystemExit(0)
                    except sqlite3.Error:
                        pass

            if "projection_thread_sessions" in tables:
                s_cols = table_cols(cur, "projection_thread_sessions")
                if "status" in s_cols:
                    conds = ["s.status IN ('starting', 'running')"]
                    if "thread_id" in s_cols and "projection_threads" in tables:
                        legacy_t_cols = table_cols(cur, "projection_threads")
                        if "thread_id" in legacy_t_cols and "deleted_at" in legacy_t_cols:
                            conds.append(
                                "NOT EXISTS (SELECT 1 FROM projection_threads pt WHERE pt.thread_id = s.thread_id AND pt.deleted_at IS NOT NULL)"
                            )
                    try:
                        row = cur.execute(
                            f"SELECT 1 FROM projection_thread_sessions s WHERE {' AND '.join(conds)} LIMIT 1"
                        ).fetchone()
                        if row is not None:
                            print("busy")
                            raise SystemExit(0)
                    except sqlite3.Error:
                        pass

        v2_timestamp_specs = (
            ("orchestration_v2_projection_runs", ("completed_at", "requested_at")),
            ("orchestration_v2_projection_provider_turns", ("completed_at", "started_at")),
            ("orchestration_v2_projection_turn_items", ("updated_at",)),
            ("orchestration_v2_projection_runtime_requests", ("created_at", "resolved_at")),
        )
        for tbl, wanted_cols in v2_timestamp_specs:
            if tbl not in tables:
                continue
            cols = table_cols(cur, tbl)
            present = [c for c in wanted_cols if c in cols]
            if not present:
                continue
            select_expr = ", ".join(f"MAX(x.{c})" for c in present)
            where_clause = ""
            if "thread_id" in cols and v2_threads_filter_ready:
                where_clause = (
                    " WHERE NOT EXISTS (SELECT 1 FROM orchestration_v2_projection_threads t "
                    "WHERE t.thread_id = x.thread_id AND t.deleted_at IS NOT NULL)"
                )
            try:
                row = cur.execute(f"SELECT {select_expr} FROM {tbl} x{where_clause}").fetchone()
                if row:
                    for item in row:
                        ts = parse_iso(item)
                        if ts is not None and ts > latest:
                            latest = ts
            except sqlite3.Error:
                pass

        if "projection_threads" in tables:
            legacy_cols = table_cols(cur, "projection_threads")
            if "latest_user_message_at" in legacy_cols:
                where_clause = " WHERE deleted_at IS NULL" if "deleted_at" in legacy_cols else ""
                try:
                    row = cur.execute(
                        f"SELECT MAX(latest_user_message_at) FROM projection_threads{where_clause}"
                    ).fetchone()
                    if row:
                        ts = parse_iso(row[0])
                        if ts is not None and ts > latest:
                            latest = ts
                except sqlite3.Error:
                    pass
    except sqlite3.Error:
        pass
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass

if latest > 0:
    print(latest)
PY
