/**
 * First-boot welcome: lays out a new sandbox on its first boot using a built-in starter script,
 * a trusted repo's `.sbxctl/welcome.sh`, a local `<profile dir>/welcome.sh`, or a personal/team
 * custom script (`welcome.script`).
 *
 * Other plugins (Rex, T3, or external plugins) stay decoupled from workspace layout by dropping
 * optional shell helpers into `/run/sbx/welcome.d/*.sh`, which `/run/sbx/welcome-lib.sh` sources
 * before executing the active welcome script.
 */
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import type { Finding, GuestFile, ProfileContext, SandboxPlugin } from "../../core/plugin.ts"
import { served } from "../../core/served.ts"
import postWelcome from "./guest/post-welcome.sh" with { type: "text" }
import runWelcome from "./guest/run-welcome.sh" with { type: "text" }
import welcomeLib from "./guest/welcome-lib.sh" with { type: "text" }
import { starterByName, validateWelcomeStarter, type WelcomeStarter } from "./starters.ts"

export interface ResolvedWelcome {
  readonly source: "script" | "file" | "starter"
  readonly starter: string
  readonly file?: string
  /** True when this host-configured script/starter takes precedence over a trusted repo's .sbxctl/welcome.sh. */
  readonly overridesRepo: boolean
  readonly script: string
  readonly starterScript: string
}

/** Resolve which welcome script applies to a profile (excluding runtime `.sbxctl/welcome.sh` in the sandbox). */
export const resolveWelcome = (
  settings: { readonly starter?: string; readonly script?: string },
  profileDir: string,
  extraStarters?: ReadonlyArray<WelcomeStarter>,
): ResolvedWelcome => {
  const starterName = validateWelcomeStarter(settings.starter ?? "default", extraStarters)
  const starter = starterByName(starterName, extraStarters)!
  const custom = settings.script ?? ""
  if (custom.trim() !== "") {
    return { source: "script", starter: starterName, overridesRepo: true, script: custom, starterScript: starter.script }
  }
  if (!served()) {
    const localFile = join(profileDir, "welcome.sh")
    if (existsSync(localFile)) {
      const text = readFileSync(localFile, "utf8")
      if (text.trim() !== "") {
        return { source: "file", starter: starterName, file: localFile, overridesRepo: true, script: text, starterScript: starter.script }
      }
    }
  }
  return {
    source: "starter",
    starter: starterName,
    overridesRepo: starterName !== "default",
    script: starter.script,
    starterScript: starter.script,
  }
}

/** The welcome runner, helper library, and resolved script files for a sandbox. */
export const welcomeFiles = (ctx: ProfileContext): { readonly files: GuestFile[]; readonly resolved: ResolvedWelcome } => {
  const resolved = resolveWelcome(ctx.settings.welcome ?? {}, ctx.profile.dir, ctx.registry.welcomeStarters)
  const files: GuestFile[] = [
    { path: "/run/sbx/welcome-lib.sh", content: welcomeLib, mode: "644" },
    { path: "/run/sbx/run-welcome.sh", content: runWelcome, mode: "700" },
    { path: "/run/sbx/welcome/starter.sh", content: resolved.starterScript, mode: "700" },
  ]
  if (resolved.overridesRepo) {
    files.push({ path: "/run/sbx/welcome/custom.sh", content: resolved.script, mode: "700" })
  }
  return { files, resolved }
}

export const welcome = (): SandboxPlugin => ({
  id: "welcome",
  kind: "core",
  doctor: (ctx): Finding[] => {
    if (!ctx.settings.welcome?.enabled) {
      return [{ level: "info", label: "welcome: disabled (welcome.enabled = false)" }]
    }
    const resolved = resolveWelcome(ctx.settings.welcome, ctx.profile.dir, ctx.registry.welcomeStarters)
    const detail =
      resolved.source === "script"
        ? "custom script (welcome.script)"
        : resolved.source === "file"
          ? `local script (${resolved.file})`
          : `starter "${resolved.starter}"${resolved.starter === "default" ? " (or a trusted repo's .sbxctl/welcome.sh)" : ""}`
    return [{ level: "info", label: `welcome: ${detail} (\`sbx welcome starters\` lists built-in layouts)` }]
  },
  guest: (ctx) => {
    const { files, resolved } = welcomeFiles(ctx)
    const sourceLabel =
      resolved.source === "script"
        ? "custom script (welcome.script)"
        : resolved.source === "file"
          ? "profile welcome.sh"
          : `starter (${resolved.starter})`
    return {
      env: {
        SBX_WELCOME_STARTER: resolved.starter,
        SBX_WELCOME_SOURCE: sourceLabel,
      },
      files,
      steps: [{ kind: "post", order: 20, name: "welcome", script: postWelcome }],
    }
  },
})

export { allStarters, MAX_WELCOME_SCRIPT_BYTES, STARTER_NAMES, STARTERS, starterByName, validateWelcomeScript, validateWelcomeStarter, type WelcomeStarter } from "./starters.ts"
