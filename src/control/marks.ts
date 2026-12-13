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
  ssh: ["ssh.relay_port"],
  sleep: ["sleep.idle_minutes", "sleep.check_seconds"],
  sessions: ["sessions.push_seconds", "sessions.in_sandbox"],
  start: ["start.timeout_minutes"],
  egress: ["egress.allow"],
}
for (const [key, keys] of Object.entries(fields)) marks[key]!.fields = keys

marks["codex-app"] = marks.codex_app!
marks["exe.dev"] = marks.exe!
marks["egress-allow"] = marks.egress!
marks["image-base"] = marks.image!
marks["tailscale-ssh"] = logo("Tailscale SSH", "tailscale", true)
