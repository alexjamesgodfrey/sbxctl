# Flush Modal Volume v2 writes to persistent storage before snapshotting on sleep.
dir="${T3CODE_SHARED_SESSIONS_DIR:-/mnt/t3-sessions}"
sync "$dir" 2>/dev/null || true
