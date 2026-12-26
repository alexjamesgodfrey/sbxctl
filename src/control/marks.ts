import type { PluginUiAction, PluginUiLink, PluginUiMetadata, PluginUiTag, SandboxPlugin } from "../core/plugin.ts"

// Public metadata shared by the workspace and clients. Keys are sbx plugin IDs,
// provider names and profile section names. Never include profile values here.
type Mark = { name: string; asset: string; agent?: true; mono?: true; lightBackground?: true; fields?: readonly string[] }
const logo = (name: string, id: string, mono = false): Mark =>
  ({ name, asset: `logos/${id}.svg`, ...(mono ? { mono: true } : {}) })
const symbol = (name: string, id: string): Mark => ({ name, asset: `icons/${id}.svg`, mono: true })
const agent = (name: string, id: string, mono = false): Mark => ({ ...logo(name, id, mono), agent: true })

export const marks: Record<string, Mark> = {
  codex: agent("Codex", "openai-icon", true),
  claude: agent("Claude", "claude-icon"),
  opencode: agent("OpenCode", "opencode-icon", true),
  antigravity: agent("Antigravity", "antigravity"),
  codex_app: agent("Codex app", "codex", true),
  t3: { name: "T3 Code", asset: "marks/t3.png" },
  rex: { name: "Rex", asset: "marks/rex.png" },
  modal: { name: "Modal", asset: "marks/modal.png" },
  exe: { name: "exe.dev", asset: "marks/exe.png" },
  nitro: logo("Nitro", "aws-eks"),
  github: logo("GitHub", "github-icon", true),
  git: logo("Git", "git-icon"),
  docker: logo("Docker", "docker-icon"),
  tailscale: logo("Tailscale", "tailscale", true),
  extra_tailnet: logo("Extra tailnet", "tailscale", true),
  aws: { ...logo("AWS", "aws"), lightBackground: true },
  s3: logo("S3", "aws-s3"),
  board: logo("Board", "vercel-icon", true),
  mcp: logo("MCP", "model-context-protocol-icon", true),
  lazyvim: logo("LazyVim", "neovim"),
  sandbox: symbol("Sandbox", "box"),
  tags: symbol("Tags", "tag"),
  "": symbol("General", "settings-2"),
  sleep: symbol("Sleep", "moon"),
  schedule: symbol("Schedule", "calendar-clock"),
  start: symbol("Start", "play"),
  image: symbol("Image", "layers"),
  cache: symbol("Cache", "hard-drive"),
  preview: symbol("Preview", "panels-top-left"),
  repo: symbol("Repository", "git-branch"),
  secrets: symbol("Secrets", "key-round"),
  state: symbol("State", "database"),
  cron: symbol("Cron", "clock"),
  control: symbol("Control", "server"),
  editor: symbol("Editor", "code-xml"),
  ssh: symbol("SSH", "square-terminal"),
  welcome: symbol("Welcome", "message-square"),
  coauthors: symbol("Coauthors", "users"),
  models: symbol("Models", "brain"),
  browse: symbol("Browse", "globe"),
  auth: symbol("Auth", "fingerprint"),
  gateway: symbol("Gateway", "network"),
  edge: symbol("Edge", "shield"),
  egress: symbol("Egress", "arrow-up-right"),
  knowledge: symbol("Knowledge", "book-open"),
  sessions: symbol("Sessions", "messages-square"),
  telemetry: symbol("Telemetry", "activity"),
  webhooks: symbol("Webhooks", "webhook"),
  base: symbol("Base", "box"),
  guest: symbol("Guest", "server"),
}

// Only these scalar settings belong in a hover preview. Keep credentials, commands and URLs out.
const fields: Record<string, string[]> = {
  codex: ["codex.model", "codex.auth"],
  claude: ["claude.model", "claude.auth"],
  opencode: ["opencode.model", "opencode.version"],
  t3: ["sandbox.t3_version", "t3.auto_pair", "t3.auto_confirm", "t3.strip_client"],
  rex: ["rex.channel", "rex.port"],
  aws: ["aws.region", "aws.bedrock"],
  lazyvim: ["editor.nvim_version", "editor.lazygit_version"],
  browse: ["browse.version", "browse.lend"],
  github: ["github.per_person"],
  ssh: ["ssh.relay_port", "ssh.reuse_connections"],
  sleep: ["sleep.idle_minutes", "sleep.check_seconds"],
  sessions: ["sessions.push_seconds", "sessions.in_sandbox"],
  start: ["start.timeout_minutes"],
  egress: ["egress.allow"],
}
for (const [key, keys] of Object.entries(fields)) marks[key]!.fields = keys

const VALID_TONES = new Set(["neutral", "info", "success", "warning", "danger"])
const VALID_ACTION_TONES = new Set(["default", "danger"])
const VALID_ACTION_SCOPES = new Set(["sandbox", "tree"])
const UNSAFE_SVG_RE = /<\s*(?:script|foreignObject|iframe|object|embed)\b|\bon[a-z]+\s*=|(?:javascript|vbscript):|data:text\/html/i

export const sanitizeMarkSvg = (raw: unknown): string | undefined => {
  if (typeof raw !== "string") return undefined
  const svg = raw.trim()
  if (!svg || svg.length > 16384 || !/^<svg\b[\s\S]*<\/svg>$/i.test(svg)) return undefined
  if (UNSAFE_SVG_RE.test(svg)) return undefined
  return svg
}

export const sanitizeHttpsLinkTemplate = (raw: unknown): string | undefined => {
  if (typeof raw !== "string") return undefined
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 2048 || /[\r\n\0]/.test(trimmed)) return undefined
  try {
    const parsed = new URL(trimmed.replace(/\{[A-Za-z0-9_.-]+\}/g, "placeholder"))
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) return undefined
    return trimmed
  } catch {
    return undefined
  }
}

export const sanitizePluginUi = (plugin: SandboxPlugin): PluginUiMetadata | undefined => {
  const ui = plugin.ui
  if (!ui || typeof ui !== "object") return undefined
  const displayName = typeof ui.displayName === "string" && ui.displayName.trim() ? ui.displayName.trim().slice(0, 64) : plugin.id
  const markSvg = sanitizeMarkSvg(ui.markSvg)
  const markIcon = typeof ui.markIcon === "string" && /^[a-z0-9-]{1,64}$/.test(ui.markIcon) ? ui.markIcon : undefined
  const tags: PluginUiTag[] = []
  for (const tag of ui.tags ?? []) {
    if (!tag || typeof tag.key !== "string" || !tag.key.trim() || typeof tag.label !== "string" || !tag.label.trim()) continue
    const tone = tag.tone && VALID_TONES.has(tag.tone) ? tag.tone : undefined
    tags.push({ key: tag.key.trim(), label: tag.label.trim(), ...(tone ? { tone } : {}) })
  }
  const links: PluginUiLink[] = []
  for (const link of ui.links ?? []) {
    if (!link || typeof link.label !== "string" || !link.label.trim() || typeof link.tag !== "string" || !link.tag.trim()) continue
    const urlTemplate = sanitizeHttpsLinkTemplate(link.urlTemplate)
    if (!urlTemplate) continue
    links.push({ label: link.label.trim(), tag: link.tag.trim(), urlTemplate })
  }
  const remoteCommands = new Set((plugin.commands ?? []).filter((c) => c.remote === true).map((c) => c.name))
  const actions: PluginUiAction[] = []
  for (const action of ui.actions ?? []) {
    if (!action || typeof action.command !== "string" || !remoteCommands.has(action.command)) continue
    if (typeof action.label !== "string" || !action.label.trim()) continue
    const scope = action.scope && VALID_ACTION_SCOPES.has(action.scope) ? action.scope : undefined
    const tone = action.tone && VALID_ACTION_TONES.has(action.tone) ? action.tone : undefined
    actions.push({
      command: action.command,
      label: action.label.trim(),
      ...(action.confirm === true ? { confirm: true } : {}),
      ...(scope ? { scope } : {}),
      ...(tone ? { tone } : {}),
    })
  }
  const parentTag = typeof ui.parentTag === "string" && ui.parentTag.trim() ? ui.parentTag.trim() : undefined
  return {
    displayName,
    ...(markSvg ? { markSvg } : {}),
    ...(markIcon ? { markIcon } : {}),
    ...(tags.length ? { tags } : {}),
    ...(links.length ? { links } : {}),
    ...(parentTag ? { parentTag } : {}),
    ...(actions.length ? { actions } : {}),
  }
}

export const collectPluginUiCatalog = (plugins: Iterable<SandboxPlugin>): Record<string, PluginUiMetadata> => {
  const out: Record<string, PluginUiMetadata> = {}
  for (const plugin of plugins) {
    if (out[plugin.id]) continue
    const sanitized = sanitizePluginUi(plugin)
    if (sanitized) out[plugin.id] = sanitized
  }
  return out
}

marks["codex-app"] = marks.codex_app!
marks["exe.dev"] = marks.exe!
marks["egress-allow"] = marks.egress!
marks["image-base"] = marks.image!
marks["tailscale-ssh"] = logo("Tailscale SSH", "tailscale", true)
