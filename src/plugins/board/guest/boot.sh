# Board setup: store the per-boot bearer token (or egress placeholder) outside the environment and install `vb`.
mkdir -p /run/sbx/board
chmod 755 /run/sbx/board
if [ -n "${BOARD_TOKEN:-}" ]; then
  (
    umask 077
    printf '%s\n' "$BOARD_TOKEN" > /run/sbx/board/token
    chmod 600 /run/sbx/board/token
  )
  unset BOARD_TOKEN
fi
if [ -f /run/sbx/board/vb-wrap.sh ]; then
  install -m 755 /run/sbx/board/vb-wrap.sh /usr/local/bin/vb
fi
