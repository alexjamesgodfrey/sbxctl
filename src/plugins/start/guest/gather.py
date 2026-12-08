# What the start command left, as one JSON document on stdout: the end of its log and the text
# files under its output directory. Run in the sandbox by plugins/start when a run has ended.
#
#   { "log": "...", "files": [{ "path": "result.json", "size": 12, "text": "..." },
#                             { "path": "big.bin", "size": 9000000, "skipped": "too large" }] }
#
# Bounded, because it is carried out of the sandbox in one answer and kept as text: the last
# LOG_BYTES of the log, FILES files at most, FILE_BYTES each and TOTAL_BYTES in all. What is left
# out is listed with why.
import json
import os
import sys

# Elsewhere only in tests.
LOG = os.environ.get("SBX_START_LOG", "/var/log/sbx-start.log")
OUT = os.environ.get("SBX_START_OUT", "/var/lib/sbx/start/out")
LOG_BYTES = 256 * 1024
FILES = 200
FILE_BYTES = 1024 * 1024
TOTAL_BYTES = 8 * 1024 * 1024


def tail(path, limit):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - limit))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


files = []
total = 0
for root, dirs, names in os.walk(OUT):
    dirs.sort()
    for name in sorted(names):
        full = os.path.join(root, name)
        path = os.path.relpath(full, OUT)
        if os.path.islink(full) or not os.path.isfile(full):
            files.append({"path": path, "size": 0, "skipped": "not a regular file"})
            continue
        size = os.path.getsize(full)
        if len([f for f in files if "text" in f]) >= FILES:
            files.append({"path": path, "size": size, "skipped": "more than %d files" % FILES})
            continue
        if size > FILE_BYTES:
            files.append({"path": path, "size": size, "skipped": "larger than %d bytes" % FILE_BYTES})
            continue
        if total + size > TOTAL_BYTES:
            files.append({"path": path, "size": size, "skipped": "more than %d bytes in all" % TOTAL_BYTES})
            continue
        try:
            with open(full, "rb") as f:
                text = f.read().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            files.append({"path": path, "size": size, "skipped": "not text"})
            continue
        total += size
        files.append({"path": path, "size": size, "text": text})

json.dump({"log": tail(LOG, LOG_BYTES), "files": files}, sys.stdout)
