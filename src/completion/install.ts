/**
 * `sbx completion setup` and `sbx completion remove`: install or remove shell tab completion
 * cleanly with zero shell-startup subprocess overhead (writes a small completion script and
 * wires a single zero-fork `source` / autoload entry for zsh, bash, fish, PowerShell, Nushell
 * or Elvish).
 *
 * Everything is parameterized by home/env/stateDir/platform so tests run against temp directories.
 */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { basename, dirname, join } from "node:path"
import { completionStateDir } from "./sources.ts"
import { completionScript, normalizeShell, SUPPORTED_SHELLS, type ShellName } from "./shells.ts"

const RC_MARKER = "# sbxctl completion"
const SCRIPT_MARKER = "# sbxctl-completion:"

export interface CompletionWhere {
  readonly home: string
  readonly env: Readonly<Record<string, string | undefined>>
  readonly stateDir: string
  readonly platform: NodeJS.Platform
}

export interface CompletionStep {
  readonly path: string
  readonly kind: "script" | "rc"
  readonly change: "created" | "updated" | "unchanged" | "removed" | "absent"
}

export interface CompletionChangeResult {
  readonly shell: ShellName
  readonly action: "setup" | "remove"
  readonly dryRun: boolean
  readonly steps: ReadonlyArray<CompletionStep>
  readonly reload?: string
}

export const defaultWhere = (): CompletionWhere => ({
  home: process.env.HOME || homedir(),
  env: process.env,
  stateDir: completionStateDir(),
  platform: process.platform,
})

/** Detect the user's shell from `$SHELL` or shell-specific environment variables. */
export const detectShell = (env: Readonly<Record<string, string | undefined>> = process.env): ShellName | undefined => {
  const fromShell = env.SHELL ? normalizeShell(basename(env.SHELL)) : undefined
  if (fromShell) return fromShell
  if (env.NU_VERSION) return "nushell"
  if (env.FISH_VERSION) return "fish"
  if (env.ZSH_VERSION) return "zsh"
  if (env.BASH_VERSION) return "bash"
  if (env.PSModulePath) return "powershell"
  return undefined
}

const xdgConfig = (at: CompletionWhere) => at.env.XDG_CONFIG_HOME || join(at.home, ".config")

const displayPath = (path: string, home: string): string => (path.startsWith(`${home}/`) ? `~/${path.slice(home.length + 1)}` : path)

const shellDisplayPath = (path: string, home: string): string => (path.startsWith(`${home}/`) ? `$HOME/${path.slice(home.length + 1)}` : path)

interface ShellPlan {
  readonly files: ReadonlyArray<{ readonly path: string; readonly content: string }>
  readonly rc?: { readonly path: string; readonly line: string }
  readonly reload: string
}

const planFor = (shell: ShellName, at: CompletionWhere): ShellPlan => {
  const script = completionScript(shell)
  const completionsDir = join(at.stateDir, "completions")
  const xdg = xdgConfig(at)

  switch (shell) {
    case "zsh": {
      const file = join(completionsDir, "sbx.zsh")
      const rc = join(at.env.ZDOTDIR || at.home, ".zshrc")
      const shown = shellDisplayPath(file, at.home)
      return {
        files: [{ path: file, content: script }],
        rc: { path: rc, line: `[ -f "${shown}" ] && source "${shown}"` },
        reload: `source ${displayPath(rc, at.home)}`,
      }
    }
    case "bash": {
      const file = join(completionsDir, "sbx.bash")
      const rc = at.platform === "darwin" ? join(at.home, ".bash_profile") : join(at.home, ".bashrc")
      const shown = shellDisplayPath(file, at.home)
      return {
        files: [{ path: file, content: script }],
        rc: { path: rc, line: `[ -f "${shown}" ] && source "${shown}"` },
        reload: `source ${displayPath(rc, at.home)}`,
      }
    }
    case "fish": {
      const dir = join(xdg, "fish", "completions")
      return {
        files: [
          { path: join(dir, "sbx.fish"), content: script },
          { path: join(dir, "sbxctl.fish"), content: script },
        ],
        reload: `source ${displayPath(join(dir, "sbx.fish"), at.home)}`,
      }
    }
    case "powershell": {
      const file = join(completionsDir, "sbx.ps1")
      const rc = join(xdg, "powershell", "Microsoft.PowerShell_profile.ps1")
      const escaped = file.replaceAll("'", "''")
      return {
        files: [{ path: file, content: script }],
        rc: { path: rc, line: `if (Test-Path '${escaped}') { . '${escaped}' }` },
        reload: `. '${escaped}'`,
      }
    }
    case "nushell": {
      const file = join(xdg, "nushell", "sbx-completion.nu")
      const rc = join(xdg, "nushell", "config.nu")
      return {
        files: [{ path: file, content: script }],
        rc: { path: rc, line: `source "${file}"` },
        reload: `source "${displayPath(file, at.home)}"`,
      }
    }
    case "elvish": {
      const file = join(xdg, "elvish", "lib", "sbx-completion.elv")
      const rc = join(xdg, "elvish", "rc.elv")
      return {
        files: [{ path: file, content: script }],
        rc: { path: rc, line: "use sbx-completion" },
        reload: "use sbx-completion",
      }
    }
  }
}

/** Insert or update the `# sbxctl completion` block inside an rc file cleanly without duplicates. */
export const withCompletionBlock = (before: string, line: string): string => {
  const lines = before.length ? before.split("\n") : []
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]!.trim() === RC_MARKER) {
      if (i + 1 < lines.length) lines[i + 1] = line
      else lines.push(line)
      return lines.join("\n")
    }
  }
  const trimmed = before.replace(/\n*$/, "")
  return trimmed.length ? `${trimmed}\n\n${RC_MARKER}\n${line}\n` : `${RC_MARKER}\n${line}\n`
}

/** Remove any `# sbxctl completion` + following line from an rc file cleanly. */
export const withoutCompletionBlock = (before: string): string => {
  const lines = before.split("\n")
  const out: string[] = []
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]!.trim() === RC_MARKER) {
      if (out.length && out.at(-1)!.trim() === "") out.pop()
      i++
      continue
    }
    out.push(lines[i]!)
  }
  return out.join("\n")
}

export const setupCompletion = (
  shell: ShellName,
  options: { readonly dryRun?: boolean; readonly where?: CompletionWhere } = {},
): CompletionChangeResult => {
  const at = options.where ?? defaultWhere()
  const dryRun = options.dryRun ?? false
  const plan = planFor(shell, at)
  const steps: CompletionStep[] = []

  for (const file of plan.files) {
    const existed = existsSync(file.path)
    const before = existed ? readFileSync(file.path, "utf8") : undefined
    const change: CompletionStep["change"] = !existed ? "created" : before === file.content ? "unchanged" : "updated"
    if (!dryRun && change !== "unchanged") {
      mkdirSync(dirname(file.path), { recursive: true })
      writeFileSync(file.path, file.content, { mode: 0o644 })
    }
    steps.push({ path: file.path, kind: "script", change })
  }

  if (plan.rc) {
    const existed = existsSync(plan.rc.path)
    const before = existed ? readFileSync(plan.rc.path, "utf8") : ""
    const after = withCompletionBlock(before, plan.rc.line)
    const change: CompletionStep["change"] = !existed ? "created" : after === before ? "unchanged" : "updated"
    if (!dryRun && change !== "unchanged") {
      mkdirSync(dirname(plan.rc.path), { recursive: true })
      writeFileSync(plan.rc.path, after)
    }
    steps.push({ path: plan.rc.path, kind: "rc", change })
  }

  return { shell, action: "setup", dryRun, steps, reload: plan.reload }
}

export const removeCompletion = (
  shell: ShellName,
  options: { readonly dryRun?: boolean; readonly where?: CompletionWhere } = {},
): CompletionChangeResult => {
  const at = options.where ?? defaultWhere()
  const dryRun = options.dryRun ?? false
  const plan = planFor(shell, at)
  const steps: CompletionStep[] = []

  for (const file of plan.files) {
    if (!existsSync(file.path)) {
      steps.push({ path: file.path, kind: "script", change: "absent" })
      continue
    }
    const content = readFileSync(file.path, "utf8")
    if (!content.includes(SCRIPT_MARKER)) {
      steps.push({ path: file.path, kind: "script", change: "unchanged" })
      continue
    }
    if (!dryRun) rmSync(file.path, { force: true })
    steps.push({ path: file.path, kind: "script", change: "removed" })
  }

  if (plan.rc) {
    if (!existsSync(plan.rc.path)) {
      steps.push({ path: plan.rc.path, kind: "rc", change: "absent" })
    } else {
      const before = readFileSync(plan.rc.path, "utf8")
      const after = withoutCompletionBlock(before)
      const change: CompletionStep["change"] = after === before ? "absent" : "updated"
      if (!dryRun && change === "updated") writeFileSync(plan.rc.path, after)
      steps.push({ path: plan.rc.path, kind: "rc", change })
    }
  }

  return { shell, action: "remove", dryRun, steps }
}

export const formatInstallResult = (result: CompletionChangeResult): string => {
  const lines: string[] = []
  const verb = (change: CompletionStep["change"]) =>
    result.dryRun
      ? change === "created"
        ? "would create"
        : change === "updated"
          ? "would update"
          : change === "removed"
            ? "would remove"
            : change
      : change
  for (const step of result.steps) {
    lines.push(`  ${verb(step.change).padEnd(13)} ${step.path}`)
  }
  if (result.action === "setup" && result.reload) {
    const changed = result.steps.some((s) => s.change === "created" || s.change === "updated")
    if (changed) lines.push(`\n${result.dryRun ? "after running without --dry-run, open" : "open"} a new terminal, or run: ${result.reload}`)
  }
  return `${lines.join("\n")}\n`
}

export const supportedShellsList = () => SUPPORTED_SHELLS.join(", ")
