"""What the t3 plugin's beforeSleep asks the sandbox, so that only threads that changed are read.

marks: prints {"<thread id>": "<sha256>"}, a hash of everything in T3's database that
`t3 thread show` prints a thread from. It goes by what is stored, not by times: a rolled back
database, an edited message or a wrong clock changes `updatedAt` too little or not at all.
A thread that has none is always read: one that runs or streams, and a fork, which prints
messages of the thread it came from. A database this doesn't know fails, and all are read.

show ID: what `t3 thread show ID` prints, then its sha256, so that output that lost something on
its way is not taken for a whole transcript."""
import hashlib, json, os, re, shutil, signal, sqlite3, subprocess, sys

HOME = "/root/.t3"
ENDED = {"completed", "failed", "cancelled", "interrupted", "rolled_back"}
# Work the agent did: `show` prints none of it, and it is most of the database.
WORK = "('command_execution', 'reasoning', 'dynamic_tool', 'file_change', 'web_search')"
ROWS = [
    # Goes up with everything that happens to a thread: one that changed and changed back is seen too.
    "SELECT max(sequence) FROM orchestration_events WHERE aggregate_kind = 'thread' AND stream_id = ?",
    "SELECT * FROM orchestration_v2_projection_threads WHERE thread_id = ?",
    "SELECT * FROM orchestration_v2_projection_runs WHERE thread_id = ? ORDER BY rowid",
    "SELECT * FROM orchestration_v2_projection_run_attempts WHERE thread_id = ? ORDER BY rowid",
    "SELECT * FROM orchestration_v2_projection_runtime_requests WHERE thread_id = ? ORDER BY rowid",
    "SELECT * FROM orchestration_v2_projection_messages WHERE thread_id = ? ORDER BY rowid",
    "SELECT turn_item_id, run_id, node_id, parent_item_id, ordinal, type, status, updated_at,"
    f" CASE WHEN type IN {WORK} THEN NULL ELSE payload_json END"
    " FROM orchestration_v2_projection_turn_items WHERE thread_id = ? ORDER BY rowid",
]


def program():
    """Which T3 this is: another version may print the same thread differently."""
    path = os.path.realpath(shutil.which("t3"))
    with open(path, "rb") as f:
        head = f.read(65536)
    try:
        with open(f"{HOME}/runtime/service-state.json") as f:
            active = re.findall(r'"activeVersion"\s*:\s*"([^"]*)"', f.read())
    except FileNotFoundError:
        active = []
    return repr((path, os.stat(path).st_size, os.stat(path).st_mtime_ns, hashlib.sha256(head).hexdigest(), active))


def marks():
    signal.alarm(10)  # reading every thread is slow, waiting here for longer than that is worse
    db = sqlite3.connect(f"file:{HOME}/userdata/statev2.sqlite?mode=ro", uri=True, timeout=2)
    db.execute("BEGIN")  # one moment of the database, whatever T3 writes meanwhile
    t3 = program() + repr(db.execute("SELECT max(migration_id) FROM effect_sql_migrations").fetchall())
    found = {}
    for thread, payload in db.execute("SELECT thread_id, payload_json FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL").fetchall():
        about = json.loads(payload)
        if about["lineage"]["parentThreadId"] is not None or about.get("forkedFrom") is not None:
            continue
        if db.execute("SELECT 1 FROM orchestration_v2_projection_messages WHERE thread_id = ? AND streaming <> 0", (thread,)).fetchone():
            continue
        if any(status not in ENDED for (status,) in db.execute("SELECT status FROM orchestration_v2_projection_runs WHERE thread_id = ?", (thread,))):
            continue
        seen = hashlib.sha256(t3.encode())
        for query in ROWS:
            seen.update(query.encode())
            for row in db.execute(query, (thread,)):
                seen.update(repr(row).encode())
        found[thread] = seen.hexdigest()
    print(json.dumps(found))


def show(thread):
    done = subprocess.run(["t3", "thread", "show", thread, "--base-dir", HOME], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    sys.stdout.buffer.write(done.stdout)
    if done.returncode == 0:
        sys.stdout.buffer.write(b"\nsbx-sha256 " + hashlib.sha256(done.stdout).hexdigest().encode())
    sys.stdout.buffer.flush()
    sys.exit(done.returncode if done.returncode >= 0 else 128 - done.returncode)


if sys.argv[1] == "marks":
    marks()
else:
    show(sys.argv[2])
