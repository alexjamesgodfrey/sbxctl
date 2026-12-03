# T3 is in use while a thread is running or has background tasks pending; otherwise it was last
# used when a thread last changed. Prints nothing when the server can't be asked.
printf '%s\n' "$SBX_WORKDIR" ${SBX_REPO_DIRS:-} | awk '!seen[$0]++' | while read -r dir; do
  threads=$(t3 thread list --json --project "$dir" --base-dir /root/.t3 2>/dev/null) && jq -c . <<<"$threads" 2>/dev/null
done | jq -rs '
  # T3 lists pending background tasks as an array, empty when there are none.
  def pending: .pendingBackgroundTasks | if type == "array" then length > 0 else (. != null and . != false) end;
  (add // []) as $threads
  | if any($threads[]; .status == "running" or pending) then "busy"
    else [$threads[] | .updatedAt // empty | sub("\\.[0-9]+"; "") | fromdateiso8601] | max // empty
    end'
