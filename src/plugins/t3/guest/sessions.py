#!/usr/bin/env python3
"""T3's threads, for the profile's knowledge store (see SessionSource in core/knowledge.ts).

stdin: {"<id>": "<updatedAt>"} for the threads already stored. stdout: one JSON object per
thread that is new or changed, with what `t3 thread show` prints for it."""
import glob, json, os, subprocess, sys

known = json.load(sys.stdin) if not sys.stdin.isatty() else {}


def resolve_t3_bin():
    ver = os.environ.get("SBX_T3_VERSION", "").strip()
    if ver:
        cand = f"/opt/t3/runtime/versions/{ver}/t3"
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "t3"


def resolve_bases():
    override = os.environ.get("SBX_T3_BASE_DIRS", "").strip()
    if override:
        parts = []
        for chunk in override.split(":"):
            parts.extend(chunk.split())
        return [p for p in parts if p]
    if os.environ.get("SBX_T3_PER_PERSON") == "1":
        return [
            b for b in sorted(glob.glob("/home/*/.t3"))
            if os.path.isfile(os.path.join(b, "userdata", "statev2.sqlite"))
            or os.path.isfile(os.path.join(b, "userdata", "server-runtime.json"))
        ]
    return ["/root/.t3"]


T3_BIN = resolve_t3_bin()


def t3(base, *args):
    kwargs = {"capture_output": True, "text": True, "timeout": 60}
    if os.geteuid() == 0:
        try:
            st = os.stat(base)
            if st.st_uid != 0:
                kwargs["user"] = st.st_uid
                kwargs["group"] = st.st_gid
                kwargs["env"] = {**os.environ, "HOME": os.path.dirname(base)}
        except OSError:
            pass
    done = subprocess.run([T3_BIN, *args, "--base-dir", base], **kwargs)
    return done.stdout if done.returncode == 0 else None


projects = list(dict.fromkeys([os.environ.get("SBX_WORKDIR", "")] + sorted(p.rstrip("/") for p in glob.glob("/work/*/"))))
seen = set()
for base in resolve_bases():
    for project in projects:
        if not project:
            continue
        try:
            threads = json.loads(t3(base, "thread", "list", "--json", "--project", project) or "[]")
        except ValueError:
            continue
        for thread in threads:
            tid = thread.get("threadId")
            updated = thread.get("updatedAt") or thread.get("createdAt") or ""
            if not tid or tid in seen or known.get(tid) == updated:
                continue
            seen.add(tid)
            shown = t3(base, "thread", "show", tid, "--messages", "1000")
            if not shown or not shown.strip():
                continue
            print(json.dumps({"id": tid, "title": thread.get("title") or tid, "updatedAt": updated, "createdAt": thread.get("createdAt") or "", "cwd": project, "transcript": shown}))
