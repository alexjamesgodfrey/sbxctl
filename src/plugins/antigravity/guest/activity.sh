# Antigravity is in use while a live `agy` process has an active (non-parked) swarm member or
# writes to a conversation or brain artifact, whoever started it and in whichever account.
if python3 - <<'PY' 2>/dev/null
import glob, json, os, sys

PROC_ROOT = os.environ.get("SBX_ACTIVITY_PROC_ROOT") or "/proc"
MAX_MEMBERS_BYTES = 1024 * 1024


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


def has_live_agy():
    if not os.path.isdir(PROC_ROOT):
        return False
    try:
        entries = os.listdir(PROC_ROOT)
    except OSError:
        return False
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
        if args and os.path.basename(args[0]) == "agy":
            return True
    return False


def is_active_member(member):
    if not isinstance(member, dict):
        return False
    if member.get("killed"):
        return False
    desired = member.get("desired_state")
    if desired in ("stopped", "killed", "paused", "parked"):
        return False
    if member.get("wake_mode") in ("mentions", "anything"):
        return False
    phase = member.get("phase")
    if phase in ("waiting", "idle", "stopped", "killed", "done", "completed", "failed", "error"):
        return False
    return phase in ("working", "starting", "running") or desired == "running"


if not has_live_agy():
    sys.exit(1)

booted = 0.0
try:
    with open("/run/sbx/booted", "r", encoding="utf-8") as f:
        booted = float(f.read().strip())
except (OSError, ValueError):
    booted = 0.0

patterns = [
    "/root/.t3/userdata/providers/antigravity/*/antigravity-acp/brain/*/.system_generated/swarm/members.json",
    "/home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/brain/*/.system_generated/swarm/members.json",
    "/root/.gemini/antigravity-cli/brain/*/.system_generated/swarm/members.json",
    "/home/*/.gemini/antigravity-cli/brain/*/.system_generated/swarm/members.json",
]

for pattern in patterns:
    for path in glob.glob(pattern):
        try:
            st = os.stat(path)
        except OSError:
            continue
        if st.st_size > MAX_MEMBERS_BYTES or st.st_mtime < booted:
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        members = data.get("members") if isinstance(data, dict) else None
        if isinstance(members, dict) and any(is_active_member(m) for m in members.values()):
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
