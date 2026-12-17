/**
 * The marks of providers and plugins (src/control/marks.ts) with what they are drawn from, for the
 * viewer (view.ts) and the report (report.ts): an SVG's text or a PNG as a data URL, by asset path.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs"
import { join, resolve } from "node:path"
import { marks } from "../../src/control/marks.ts"
import type { AssetBundle, MarkInfo } from "./view/bundle.ts"

const ROOT = resolve(import.meta.dir, "../..")
export const WORKSPACE = join(ROOT, "src/control/workspace")

export const assetBundle = (): AssetBundle => {
  const icons = JSON.parse(readFileSync(join(WORKSPACE, "icons.json"), "utf8")) as Record<string, string>
  const files: Record<string, string> = { ...icons }
  for (const name of readdirSync(join(WORKSPACE, "marks"))) {
    files[`marks/${name}`] = `data:image/png;base64,${readFileSync(join(WORKSPACE, "marks", name)).toString("base64")}`
  }
  const lucide = (name: string) => {
    const path = join(ROOT, "node_modules/lucide-static/icons", `${name}.svg`)
    if (existsSync(path)) files[`icons/${name}.svg`] = readFileSync(path, "utf8")
  }
  lucide("link-2")
  const all: Record<string, MarkInfo> = {}
  for (const [key, m] of Object.entries(marks)) all[key] = { name: m.name, asset: m.asset, ...(m.mono ? { mono: true } : {}), ...(m.lightBackground ? { lightBackground: true } : {}) }
  // Plugins whose id has no mark of its own.
  all["t3-link"] = { name: "T3 link", asset: "icons/link-2.svg", mono: true }
  all["egress-allow"] = { name: "Egress allowlist", asset: "icons/lock-keyhole.svg", mono: true }
  all["codex-app"] ??= all.codex_app!
  all["tailscale-ssh"] ??= { ...all.tailscale!, name: "Tailscale SSH" }
  return { marks: all, files }
}

/** A plugin's mark: by its id, its id with underscores, egress rules' own, else the sandbox's. */
export const markKeyOf = (bundle: AssetBundle, pluginId: string): string => {
  if (bundle.marks[pluginId]) return pluginId
  const underscored = pluginId.replaceAll("-", "_")
  if (bundle.marks[underscored]) return underscored
  if (pluginId.startsWith("egress-")) return "egress"
  return "sandbox"
}
