#!/usr/bin/env bash
# First boot only: a Rex workspace layout and two T3 threads, so a new workspace opens ready to use.
#
#   Rex session "<workspace>":   ┌ codex  (hello world) ┬                 ┐
#                        ├ claude (hello world) ┤  nvim  (repo)   │
#                        └──────────────────────┴─────────────────┘
#   T3: one Claude thread and one Codex thread, each sent the welcome prompt.
#
# Runs in the background after T3 is ready; failures are logged, never fatal.
set -uo pipefail
exec >>/var/log/sbx-welcome.log 2>&1
echo "[welcome] $(date -u +%FT%TZ) start"
WD="$SBX_WORKDIR"
PROMPT="${SBX_WELCOME_PROMPT:-hello world}"

if [ "${SBX_REX:-0}" = 1 ] && [ -S /run/rex/server.sock ]; then
  export REX_SERVER=unix:///run/rex/server.sock
  SESSION="$SBX_NAME"
  has() { case " ${SBX_AGENTS:-claude codex} " in *" $1 "*) return 0;; *) return 1;; esac; }
  # Left column: the enabled agents, stacked (codex above claude). Right: nvim, full height.
  left=()
  has codex && left+=(codex)
  has claude && left+=(claude)
  cmd_for() { case $1 in codex) echo "codex -m $SBX_CODEX_MODEL $(printf %q "$PROMPT")";;
                         claude) echo "claude --model $SBX_CLAUDE_MODEL $(printf %q "$PROMPT")";;
                         *) echo "nvim .";; esac; }
  if rex session ls 2>/dev/null | awk 'NR>1{print $1}' | grep -qx "$SESSION"; then
    echo "[welcome] rex session $SESSION exists"
  else
    first=${left[0]:-nvim}
    out=$(rex new "$SESSION" --window main --cwd "$WD" --keep-open --json -- bash -lc "$(cmd_for "$first")") || out=""
    anchor=$(jq -r '.initial_windows[0].block_ids[0] // empty' <<<"$out")
    if [ -n "$anchor" ]; then
      rex block rename "$anchor" "$first" >/dev/null 2>&1 || true
      if [ "$first" != nvim ]; then
        rex split -s "$SESSION" -b "$anchor" --split right --cwd "$WD" --label nvim --keep-open --focus=false -- nvim . >/dev/null
      fi
      for agent in "${left[@]:1}"; do
        rex split -s "$SESSION" -b "$anchor" --split below --cwd "$WD" --label "$agent" --keep-open --focus=false -- \
          bash -lc "$(cmd_for "$agent")" >/dev/null
      done
      echo "[welcome] rex layout ready (${left[*]:-no agents} + nvim)"
    else
      echo "[welcome] rex new failed: $out"
    fi
  fi
fi

if [ "${SBX_WELCOME_THREADS:-1}" = 1 ]; then
  case " ${SBX_AGENTS:-claude codex} " in *" claude "*)
    t3 thread start "$WD" "$PROMPT" --provider claudeAgent --model "$SBX_CLAUDE_MODEL" \
      --title "Hello from Claude" --base-dir /root/.t3 && echo "[welcome] claude thread started";; esac
  case " ${SBX_AGENTS:-claude codex} " in *" codex "*)
    t3 thread start "$WD" "$PROMPT" --provider codex --model "$SBX_CODEX_MODEL" \
      --title "Hello from Codex" --base-dir /root/.t3 && echo "[welcome] codex thread started";; esac
fi
touch /var/lib/sbx/welcomed
echo "[welcome] done"
