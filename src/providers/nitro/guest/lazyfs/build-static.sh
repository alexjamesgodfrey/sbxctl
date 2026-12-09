#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-${DIR}/sbx-lazyfs}"

if command -v musl-gcc >/dev/null 2>&1; then
  # Look for static musl libzstd.a + headers
  for inc in /usr/include /usr/local/include; do
    if [ -f "${inc}/zstd.h" ]; then
      for libdir in /usr/lib /usr/local/lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
        if [ -f "${libdir}/libzstd.a" ]; then
          musl-gcc -static -Os -Wall -Wextra -DSBX_ZSTD_STATIC -I"${inc}" -I"${DIR}" -s -o "$OUT" "${DIR}/sbx-lazyfs.c" "${libdir}/libzstd.a" -lpthread
          sz=$(wc -c < "$OUT")
          echo "sbx-lazyfs (musl static) built: ${sz} bytes"
          [ "$sz" -le 460800 ] || { echo "ERROR: binary exceeds 450 KiB (${sz})" >&2; exit 1; }
          exit 0
        fi
      done
    fi
  done
fi

echo "musl-gcc/libzstd.a unavailable; building minimal gcc binary with dlopen(libzstd.so.1)" >&2
gcc -O2 -Wall -Wextra -pthread -I"${DIR}" -s -o "$OUT" "${DIR}/sbx-lazyfs.c" -ldl -pthread
sz=$(wc -c < "$OUT")
echo "sbx-lazyfs built: ${sz} bytes"
[ "$sz" -le 460800 ] || { echo "ERROR: binary exceeds 450 KiB (${sz})" >&2; exit 1; }
