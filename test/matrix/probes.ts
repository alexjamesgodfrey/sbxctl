/**
 * A look inside a live sandbox for each plugin, by plugin id: a command that must exit 0. The live
 * tier (live.ts) and a run inside a sandbox (children.ts) both use it. No imports, so either can.
 */

export interface Probe {
  readonly label: string
  readonly command: string
}

export const PROBES: Readonly<Record<string, Probe>> = {
  claude: { label: "claude --version", command: "claude --version" },
  codex: { label: "codex --version", command: "codex --version" },
  lazyvim: { label: "nvim starts headless", command: "nvim --headless +qa" },
  sleep: { label: "the idle watchdog runs", command: "pgrep -f /run/sbx/sleep/watchdog.sh" },
  opencode: { label: "opencode --version", command: "opencode --version" },
  antigravity: { label: "agy --version", command: "agy --version" },
}

/** A plugin's look, or, with none of its own: if it has a boot step, the boot's log says it ran. */
export const probeOf = (plugin: string): Probe =>
  PROBES[plugin] ?? {
    label: "its boot steps ran",
    command: `if ls /run/sbx/boot.d | grep -q -- '-${plugin}.sh$'; then grep -q '^\\[sbx\\] step ${plugin}:' /var/log/sbx-boot.log; fi`,
  }

/** How each provider is named and marked, for a run that has no provider definitions at hand. */
export const PROVIDER_NAMES: Readonly<Record<string, { readonly name: string; readonly mark: string }>> = {
  docker: { name: "local Docker", mark: "docker" },
  modal: { name: "Modal", mark: "modal" },
  nitro: { name: "AWS Nitro", mark: "nitro" },
  exe: { name: "exe.dev", mark: "exe" },
}
