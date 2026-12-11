#!/usr/bin/env bash
# Before the sleep snapshot: hand what was written to the cache volume over to it. The volume is
# not in the snapshot, and a provider may only keep what was synced.
[ "${SBX_STOP_NO_SYNC:-0}" = "1" ] && exit 0
[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }
[ -n "${SBX_CACHE_DIR:-}" ] && [ -d "$SBX_CACHE_DIR" ] || exit 0
sync -f "$SBX_CACHE_DIR" 2>/dev/null || sync
