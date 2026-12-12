# Codex is in use while a headless `codex exec` run is alive or it writes to a session's rollout
# file, whoever started it (T3, a terminal, a script) and in whichever account.
if python3 - <<'PY' 2>/dev/null
import os, sys

PROC_ROOT = os.environ.get("SBX_ACTIVITY_PROC_ROOT") or "/proc"
VALUE_FLAGS = {
    "-c", "--config", "-m", "--model", "-p", "--profile", "-s", "--sandbox",
    "-a", "--ask-for-approval", "-C", "--cd", "-i", "--image",
    "--add-dir", "--enable", "--disable",
}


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


if os.path.isdir(PROC_ROOT):
    try:
        entries = os.listdir(PROC_ROOT)
    except OSError:
        entries = []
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
        if prog == "codex":
            subargs = args[1:]
        elif prog in ("node", "bun", "deno") and len(args) > 1 and os.path.basename(args[1]) == "codex":
            subargs = args[2:]
        else:
            continue

        pre_dash = subargs[: subargs.index("--")] if "--" in subargs else subargs
        if any(a in ("-h", "--help", "-V", "-v", "--version") for a in pre_dash):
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
        if cmd == "exec":
            print("busy")
            sys.exit(0)

sys.exit(1)
PY
then
  exit 0
fi

find /root/.codex/sessions /home/*/.codex/sessions -name '*.jsonl' -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1
