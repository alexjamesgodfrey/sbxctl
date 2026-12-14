#!/usr/bin/env python3
"""Read-only snapshot of top-level T3 threads and their status right before sleep."""
import json
import os
import sqlite3
import sys

DB = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else "/root/.t3/userdata/statev2.sqlite"
LIMIT = 64
ACTIVE_STATUSES = ("preparing", "queued", "starting", "running", "waiting")
ACTIVE_SUBAGENT_STATUSES = ("pending", "running", "waiting")


def load_json(raw):
    if not raw or not isinstance(raw, str):
        return None
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else None
    except Exception:
        return None


def is_top_level(payload):
    if not isinstance(payload, dict):
        return True
    lineage = payload.get("lineage")
    if not isinstance(lineage, dict):
        return True
    if lineage.get("sideChat") is True:
        return False
    if lineage.get("relationshipToParent") == "subagent":
        return False
    return True


def task_needs_user_action(tasks):
    if not isinstance(tasks, list):
        return False
    return any(isinstance(t, dict) and t.get("needsUserAction") is True for t in tasks)


def task_holds_completion(tasks):
    if not isinstance(tasks, list):
        return False
    for t in tasks:
        if not isinstance(t, dict):
            continue
        if t.get("awaited") is True or t.get("kind") in ("subagent", "background_task"):
            return True
    return False


def main():
    if not os.path.exists(DB):
        print("[]")
        return 0
    try:
        conn = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=2.0)
    except sqlite3.Error:
        print("[]")
        return 0

    results = []
    try:
        conn.row_factory = sqlite3.Row
        try:
            thread_rows = conn.execute(
                """
                SELECT thread_id, created_at, updated_at, payload_json
                FROM orchestration_v2_projection_threads
                WHERE archived_at IS NULL AND deleted_at IS NULL
                ORDER BY COALESCE(updated_at, created_at, '') DESC
                """
            ).fetchall()
        except sqlite3.Error:
            print("[]")
            return 0

        for row in thread_rows:
            if len(results) >= LIMIT:
                break
            tid = row["thread_id"]
            if not tid:
                continue
            payload = load_json(row["payload_json"])
            if not is_top_level(payload):
                continue
            updated_at = (row["updated_at"] or row["created_at"] or "").strip()
            if not updated_at:
                continue

            status = None
            completed_at = None

            # 1. Pending user input / approval runtime requests on the thread.
            try:
                reqs = conn.execute(
                    """
                    SELECT kind
                    FROM orchestration_v2_projection_runtime_requests
                    WHERE thread_id = ? AND status = 'pending' AND kind != 'auth_refresh'
                    """,
                    (tid,),
                ).fetchall()
                kinds = [r["kind"] for r in reqs if r["kind"]]
                if "user_input" in kinds:
                    status = "input"
                elif kinds:
                    status = "approval"
            except sqlite3.Error:
                pass

            # 2. Provider threads background tasks (user-action waits or completion holds).
            bg_holds = False
            try:
                pts = conn.execute(
                    "SELECT payload_json FROM orchestration_v2_projection_provider_threads WHERE thread_id = ?",
                    (tid,),
                ).fetchall()
                for pt in pts:
                    pt_payload = load_json(pt["payload_json"])
                    tasks = pt_payload.get("pendingBackgroundTasks") if pt_payload else None
                    if task_needs_user_action(tasks):
                        status = "input"
                    if task_holds_completion(tasks):
                        bg_holds = True
            except sqlite3.Error:
                pass

            # 3. Active runs or subagents or completion-holding background work -> paused on sleep.
            if status is None:
                active_run = False
                try:
                    placeholders = ",".join("?" for _ in ACTIVE_STATUSES)
                    hit = conn.execute(
                        f"SELECT 1 FROM orchestration_v2_projection_runs WHERE thread_id = ? AND status IN ({placeholders}) LIMIT 1",
                        (tid, *ACTIVE_STATUSES),
                    ).fetchone()
                    active_run = hit is not None
                except sqlite3.Error:
                    pass

                active_subagent = False
                if not active_run and not bg_holds:
                    try:
                        placeholders = ",".join("?" for _ in ACTIVE_SUBAGENT_STATUSES)
                        hit = conn.execute(
                            f"SELECT 1 FROM orchestration_v2_projection_subagents WHERE thread_id = ? AND status IN ({placeholders}) LIMIT 1",
                            (tid, *ACTIVE_SUBAGENT_STATUSES),
                        ).fetchone()
                        active_subagent = hit is not None
                    except sqlite3.Error:
                        pass

                if active_run or bg_holds or active_subagent:
                    status = "paused"

            # 4. Otherwise inspect the latest run's terminal state.
            if status is None:
                try:
                    latest = conn.execute(
                        """
                        SELECT run_id, status, completed_at
                        FROM orchestration_v2_projection_runs
                        WHERE thread_id = ?
                        ORDER BY ordinal DESC
                        LIMIT 1
                        """,
                        (tid,),
                    ).fetchone()
                except sqlite3.Error:
                    latest = None

                if latest is None:
                    status = "ready"
                else:
                    run_status = latest["status"]
                    run_completed = (latest["completed_at"] or "").strip() or None
                    if run_status == "completed":
                        status = "completed"
                        completed_at = run_completed or updated_at
                    elif run_status == "failed":
                        is_usage_limit = False
                        try:
                            ul = conn.execute(
                                """
                                SELECT 1
                                FROM orchestration_v2_projection_turn_items
                                WHERE thread_id = ?
                                  AND run_id = ?
                                  AND type = 'error'
                                  AND status = 'failed'
                                  AND CASE WHEN json_valid(payload_json) THEN
                                    json_extract(payload_json, '$.failure.class') = 'usage_limit'
                                    ELSE 0 END
                                LIMIT 1
                                """,
                                (tid, latest["run_id"]),
                            ).fetchone()
                            is_usage_limit = ul is not None
                        except sqlite3.Error:
                            pass
                        status = "limited" if is_usage_limit else "failed"
                        completed_at = run_completed or updated_at
                    else:
                        status = "ready"
                        completed_at = run_completed

            entry = {
                "threadId": tid,
                "status": status,
                "updatedAt": updated_at,
            }
            if completed_at is not None:
                entry["completedAt"] = completed_at
            results.append(entry)
    finally:
        conn.close()

    print(json.dumps(results, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
