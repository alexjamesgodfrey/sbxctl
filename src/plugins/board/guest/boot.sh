# Install the `vb` wrapper on PATH (`guest` plugin writes `/run/sbx/token`).
if [ -f /run/sbx/board/vb-wrap.sh ]; then
  install -m 755 /run/sbx/board/vb-wrap.sh /usr/local/bin/vb
fi
