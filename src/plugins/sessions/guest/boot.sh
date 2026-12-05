# Ensure the shared T3 sessions volume mount exists and is writable by SSH user sessions (group sbx).
dir="${T3CODE_SHARED_SESSIONS_DIR:-/mnt/t3-sessions}"
mkdir -p "$dir" 2>/dev/null || true
if getent group sbx >/dev/null 2>&1; then
  chgrp sbx "$dir" 2>/dev/null || true
  chmod 2775 "$dir" 2>/dev/null || chmod 1777 "$dir" 2>/dev/null || true
else
  chmod 1777 "$dir" 2>/dev/null || true
fi
