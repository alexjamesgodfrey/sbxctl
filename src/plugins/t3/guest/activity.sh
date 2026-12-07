# T3 is in use while a thread is running or has background tasks pending; otherwise it was last
# used when a thread last changed. Prints nothing when the server can't be asked.
T3_BIN=t3
[ -n "${SBX_T3_VERSION:-}" ] && [ -x "/opt/t3/runtime/versions/${SBX_T3_VERSION}/t3" ] && T3_BIN="/opt/t3/runtime/versions/${SBX_T3_VERSION}/t3"
bases=()
if [ -n "${SBX_T3_BASE_DIRS:-}" ]; then
  while IFS= read -r b; do [ -n "$b" ] && bases+=("$b"); done < <(printf '%s\n' "$SBX_T3_BASE_DIRS" | tr ': ' '\n\n')
elif [ "${SBX_T3_PER_PERSON:-0}" = "1" ]; then
  for b in /home/*/.t3; do
    [ -d "$b" ] || continue
    if [ -f "$b/userdata/server-runtime.json" ] || [ -f "$b/userdata/statev2.sqlite" ]; then
      bases+=("$b")
    fi
  done
else
  bases=(/root/.t3)
fi
[ "${#bases[@]}" -gt 0 ] || exit 0
is_root=0
[ "$(id -u 2>/dev/null || echo 1)" = "0" ] && is_root=1
{
  for base in "${bases[@]}"; do
    owner=""
    [ "$is_root" -eq 1 ] && [ -d "$base" ] && owner=$(stat -c '%U' "$base" 2>/dev/null || true)
    while IFS= read -r dir; do
      [ -n "$dir" ] || continue
      if [ "$is_root" -eq 1 ] && [ -n "$owner" ] && [ "$owner" != "root" ] && [ "$owner" != "UNKNOWN" ]; then
        threads=$(sudo -u "$owner" "$T3_BIN" thread list --json --project "$dir" --base-dir "$base" 2>/dev/null) && jq -c . <<<"$threads" 2>/dev/null
      else
        threads=$("$T3_BIN" thread list --json --project "$dir" --base-dir "$base" 2>/dev/null) && jq -c . <<<"$threads" 2>/dev/null
      fi
    done < <(printf '%s\n' "${SBX_WORKDIR:-}" ${SBX_REPO_DIRS:-} | awk 'NF && !seen[$0]++')
  done
} | jq -rs '
  # T3 lists pending background tasks as an array, empty when there are none.
  def pending: .pendingBackgroundTasks | if type == "array" then length > 0 else (. != null and . != false) end;
  (add // []) as $threads
  | if any($threads[]; .status == "running" or pending) then "busy"
    else [$threads[] | .updatedAt // empty | sub("\\.[0-9]+"; "") | fromdateiso8601] | max // empty
    end'
