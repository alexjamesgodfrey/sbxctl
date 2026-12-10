# Expose non-secret board address and agent profile name to per-person SSH shells. Sourced with $person and $home.
if [ -d /run/sbx/ssh/people ]; then
  env_file="/run/sbx/ssh/people/$person.env"
  tmp_file="$env_file.board.new"
  grep -vE '^(BOARD_URL|BOARD_PROFILE|SBX_BOARD_TOKEN_FILE)=' "$env_file" 2>/dev/null > "$tmp_file" || : > "$tmp_file"
  [ -n "${SBX_BOARD_URL:-}" ] && printf 'BOARD_URL=%s\n' "$SBX_BOARD_URL" >> "$tmp_file"
  [ -n "${SBX_BOARD_PROFILE:-}" ] && printf 'BOARD_PROFILE=%s\n' "$SBX_BOARD_PROFILE" >> "$tmp_file"
  [ -n "${SBX_BOARD_TOKEN_FILE:-}" ] && printf 'SBX_BOARD_TOKEN_FILE=%s\n' "$SBX_BOARD_TOKEN_FILE" >> "$tmp_file"
  mv "$tmp_file" "$env_file"
fi
