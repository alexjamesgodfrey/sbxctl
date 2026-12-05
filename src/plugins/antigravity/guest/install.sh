#!/usr/bin/env bash
set -euo pipefail

arch=$(uname -m)
case "$arch" in
  x86_64|amd64) target=linux_amd64 ;;
  aarch64|arm64) target=linux_arm64 ;;
  *) echo "unsupported architecture for antigravity CLI: $arch" >&2; exit 1 ;;
esac

manifest_url="https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/${target}.json"
url_prefix="https://storage.googleapis.com/antigravity-public/antigravity-cli/"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL "$manifest_url" -o "$tmp/manifest.json"
url=$(jq -r '.url // empty' "$tmp/manifest.json")
sha512=$(jq -r '.sha512 // empty' "$tmp/manifest.json" | tr 'A-F' 'a-f')

case "$url" in
  "${url_prefix}"*) ;;
  *) echo "unexpected antigravity download URL: $url" >&2; exit 1 ;;
esac

if ! [[ "$sha512" =~ ^[0-9a-f]{128}$ ]]; then
  echo "invalid antigravity sha512 in manifest" >&2
  exit 1
fi

curl -fsSL "$url" -o "$tmp/cli.tar.gz"
printf '%s  %s\n' "$sha512" "$tmp/cli.tar.gz" | sha512sum -c -
tar -xzf "$tmp/cli.tar.gz" -C "$tmp"
install -d -m 0755 /usr/local/bin
install -m 0755 "$tmp/antigravity" /usr/local/bin/antigravity
ln -sf /usr/local/bin/antigravity /usr/local/bin/agy
