#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-${DIR}/sbx-lazyfs}"

if command -v musl-gcc >/dev/null 2>&1; then
  arch="$(uname -m)"
  # Search strictly musl-specific include/lib directories to avoid mixing glibc headers or libs.
  for inc in "/usr/include/${arch}-linux-musl" "/usr/local/musl/include" "/usr/musl/include"; do
    if [ -f "${inc}/zstd.h" ]; then
      for libdir in "/usr/lib/${arch}-linux-musl" "/usr/local/musl/lib" "/usr/musl/lib"; do
        if [ -f "${libdir}/libzstd.a" ]; then
          if musl-gcc -static -Os -Wall -Wextra -DSBX_ZSTD_STATIC -I"${inc}" -I"${DIR}" -s -o "$OUT" "${DIR}/sbx-lazyfs.c" "${libdir}/libzstd.a" -lpthread; then
            sz=$(wc -c < "$OUT")
            echo "sbx-lazyfs (musl static) built: ${sz} bytes"
            [ "$sz" -le 460800 ] || { echo "ERROR: binary exceeds 450 KiB (${sz})" >&2; exit 1; }
            exit 0
          fi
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
