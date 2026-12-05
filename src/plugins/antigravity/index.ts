/**
 * Antigravity CLI (`agy`) as an agent. Installs Google's standalone Linux Antigravity CLI into the
 * image/sandbox and enables the `antigravity` provider in each user's T3 Code server settings.
 */
import type { SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import enableT3 from "./guest/enable-t3.sh" with { type: "text" }
import install from "./guest/install.sh" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }

export interface AntigravityOptions {
  /** Model for the agent registry entry. */
  readonly model?: string
}

const IMAGE_INSTALL_COMMAND =
  "RUN bash -euo pipefail -c '" +
  'arch=$(uname -m); case "$arch" in x86_64|amd64) target=linux_amd64 ;; aarch64|arm64) target=linux_arm64 ;; *) echo "unsupported architecture: $arch" >&2; exit 1 ;; esac; ' +
  'tmp=$(mktemp -d); trap "rm -rf \\"$tmp\\"" EXIT; ' +
  'curl -fsSL "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/${target}.json" -o "$tmp/m.json"; ' +
  'url=$(jq -r ".url // empty" "$tmp/m.json"); sha=$(jq -r ".sha512 // empty" "$tmp/m.json" | tr "A-F" "a-f"); ' +
  'case "$url" in https://storage.googleapis.com/antigravity-public/antigravity-cli/*) ;; *) echo "unexpected url: $url" >&2; exit 1 ;; esac; ' +
  '[[ "$sha" =~ ^[0-9a-f]{128}$ ]] || { echo "invalid sha512" >&2; exit 1; }; ' +
  'curl -fsSL "$url" -o "$tmp/cli.tar.gz"; printf "%s  %s\\n" "$sha" "$tmp/cli.tar.gz" | sha512sum -c -; ' +
  'tar -xzf "$tmp/cli.tar.gz" -C "$tmp"; ' +
  'install -d -m 0755 /usr/local/bin; install -m 0755 "$tmp/antigravity" /usr/local/bin/antigravity; ' +
  "ln -sf /usr/local/bin/antigravity /usr/local/bin/agy'"

export const antigravity = (options: AntigravityOptions = {}): SandboxPlugin => ({
  id: "antigravity",
  kind: "agent",
  register: (ctx) => {
    ctx.registry.agents.push({
      id: "antigravity",
      name: "Antigravity",
      command: "agy",
      t3Provider: "antigravity",
      ...(options.model ? { model: options.model } : {}),
    })
  },
  image: () => [{ id: "antigravity", order: 45, commands: [IMAGE_INSTALL_COMMAND] }],
  guest: () => ({
    files: [
      { path: "/run/sbx/antigravity/install.sh", content: install, mode: "755" },
      { path: "/run/sbx/antigravity/enable-t3.sh", content: enableT3, mode: "755" },
      { path: "/run/sbx/person.d/antigravity.sh", content: person },
    ],
    steps: [
      { kind: "boot", order: 27, name: "antigravity", script: boot },
      { kind: "off", name: "antigravity", script: off },
    ],
  }),
})
