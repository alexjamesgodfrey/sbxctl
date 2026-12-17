/**
 * Antigravity: Google's own client, which sbx installs and never signs in. What the plugin adds
 * to a sandbox, what T3 makes of it, and its MCP servers. The guest scripts run inside the
 * sandbox; here the MCP writer runs under this machine's bash and jq, in a temp directory.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { AgentInfo, GuestContribution, McpServer, ProfileContext, Registry, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { antigravity } from "../src/plugins/antigravity/index.ts"
import { t3 } from "../src/plugins/t3/index.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-antigravity-test-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
const hasJq = spawnSync("jq", ["--version"]).status === 0

const registry = (agents: AgentInfo[] = []): Registry => ({ agents, sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } })
const guest = (plugin: SandboxPlugin, reg: Registry = registry()) => plugin.guest!({ registry: reg, sandbox: { name: "api" } } as never) as GuestContribution
const step = (kind: string) => guest(antigravity()).steps!.find((s) => s.kind === kind)!.script
/** The agent as the plugin announces it. */
const announced = () => {
  const reg = registry()
  antigravity().register!({ registry: reg } as unknown as ProfileContext)
  return reg
}

describe("the plugin", () => {
  test("announces an agent a person signs in to, started at a terminal as agy", () => {
    expect(antigravity().kind).toBe("harness")
    expect(announced().agents).toEqual([{ id: "antigravity", name: "Antigravity", command: "agy --prompt-interactive", signIn: true }])
  })

  test("asks for no capability, no secret, and adds nothing at the egress: it has no credentials to give", () => {
    const plugin = antigravity()
    expect(plugin.requires).toBeUndefined()
    expect(plugin.sandbox).toBeUndefined()
    expect(plugin.commands).toBeUndefined()
    expect(plugin.doctor).toBeUndefined()
  })

  test("is installed by Google's own script, where T3 looks for it, with a home of its own", () => {
    const [layer] = antigravity().image!({} as never) as ReadonlyArray<{ id: string; commands: ReadonlyArray<string> }>
    expect(layer!.id).toBe("antigravity")
    expect(layer!.commands[0]).toContain("https://antigravity.google/cli/install.sh")
    expect(layer!.commands[0]).toContain("HOME=$h bash -s -- --dir /usr/local/bin")
    // A snapshot made before the plugin was on gets it on its next boot, the same way.
    const boot = step("boot")
    expect(boot).toContain("command -v agy")
    expect(boot).not.toContain("SBX_FIRST_BOOT")
    expect(boot).toContain("https://antigravity.google/cli/install.sh")
    expect(boot).toContain('HOME="$h" timeout 90 bash "$h/install.sh" --dir "$h/bin"')
    // First-boot refresh of an already-installed binary runs in the background after ready.
    const post = step("post")
    expect(post).toContain("SBX_FIRST_BOOT")
    expect(post).toContain("/run/sbx/stopping")
    expect(post).toContain("mv -f")
  })

  test("turned off, the CLI is parked, and turning it on again puts it back; nobody's sign-in is touched", () => {
    expect(step("off")).toContain("mv /usr/local/bin/agy /opt/sbx/disabled/agy")
    expect(step("boot")).toContain("mv /opt/sbx/disabled/agy /usr/local/bin/agy")
    for (const kind of ["boot", "off"]) expect(step(kind)).not.toMatch(/oauth|token|rm -rf \S*\.gemini/)
  })

  test("counts as in use while a conversation is written, in T3's profile or anyone's own", () => {
    const probe = step("activity")
    expect(probe).toContain("/root/.t3/userdata/providers/antigravity/*/antigravity-acp/conversations")
    expect(probe).toContain("/home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/conversations")
    expect(probe).toContain("/root/.t3/userdata/providers/antigravity/*/antigravity-acp/brain")
    expect(probe).toContain("/home/*/.t3/userdata/providers/antigravity/*/antigravity-acp/brain")
    expect(probe).toContain("/root/.gemini/antigravity-cli/conversations")
    expect(probe).toContain("/home/*/.gemini/antigravity-cli/conversations")
  })

  test("a new sandbox says where the person signs in, once, and a preview says nothing", () => {
    const said: string[] = []
    const ctx = (sandbox: Record<string, unknown>) =>
      ({ sandbox: { name: "api", kind: "dev", ...sandbox }, registry: { network: { hostname: (name: string) => `work-${name}` } }, say: (m: string) => said.push(m) }) as unknown as SandboxContext
    antigravity().ready!(ctx({ firstBoot: true }), {} as never, { pair: true, open: true })
    expect(said).toEqual([
      "Antigravity is installed but not signed in. If api is yours alone, sign in with your Google account: in T3 Code, in the provider settings of work-api; in a terminal there, `agy`. Otherwise leave it.",
    ])
    antigravity().ready!(ctx({ firstBoot: false }), {} as never, { pair: true, open: true })
    antigravity().ready!(ctx({ firstBoot: true, kind: "preview" }), {} as never, { pair: true, open: true })
    expect(said.length).toBe(1)
  })
})

describe("in T3", () => {
  const listed = (contribution: GuestContribution) => JSON.parse(contribution.files!.find((f) => f.path === "/run/sbx/t3/agents.json")!.content)

  test("its provider is enabled, and it gets no first-boot thread: nobody is signed in yet", () => {
    const agents: AgentInfo[] = [{ id: "claude", name: "Claude", command: "claude", model: "claude-x" }, ...announced().agents]
    const contribution = guest(t3(), registry(agents))
    expect(contribution.env!.SBX_T3_PROVIDERS).toBe("claudeAgent antigravity")
    expect(listed(contribution)).toEqual([{ name: "Claude", provider: "claudeAgent", model: "claude-x" }])
  })
})

describe.skipIf(!hasJq)("its MCP servers", () => {
  const writer = guest(antigravity()).files!.find((f) => f.path === "/run/sbx/antigravity/mcp.sh")!.content
  const BROWSE: McpServer = { name: "browse", command: "/usr/local/bin/browse", args: ["mcp"] }
  const DOCS: McpServer = { name: "docs", url: "https://mcp.example.com/mcp" }
  const TOOLS: McpServer = { name: "tools", command: "tools-mcp", env: { TOOLS_MODE: 'read "only"' } }
  const KEYED: McpServer = { name: "keyed", url: "https://keyed.example.com/mcp", headers: { "X-Team": "blue" } }
  let run = 0
  const home = () => {
    const dir = join(TMP, `home-${++run}`)
    mkdirSync(dir, { recursive: true })
    const write = (servers: ReadonlyArray<McpServer> | null) => {
      const want = join(dir, "mcp.json")
      if (servers === null) rmSync(want, { force: true })
      else writeFileSync(want, JSON.stringify(servers))
      const done = spawnSync("bash", ["-c", writer, "mcp.sh", dir], { env: { PATH: process.env.PATH ?? "", SBX_MCP_JSON: want }, encoding: "utf8" })
      if (done.status !== 0) throw new Error(`the writer failed: ${done.stderr}`)
    }
    const path = join(dir, ".gemini", "config", "mcp_config.json")
    return { dir, write, path, config: () => JSON.parse(readFileSync(path, "utf8")) as { mcpServers: Record<string, unknown> } }
  }

  test("the registered servers are in ~/.gemini/config/mcp_config.json, as agy itself writes them", () => {
    const at = home()
    // agy leaves this file empty until a server is added.
    mkdirSync(join(at.dir, ".gemini", "config"), { recursive: true })
    writeFileSync(at.path, "")
    at.write([BROWSE, DOCS, TOOLS, KEYED])
    expect(at.config()).toEqual({
      mcpServers: {
        browse: { command: "/usr/local/bin/browse", args: ["mcp"] },
        docs: { serverUrl: "https://mcp.example.com/mcp" },
        tools: { command: "tools-mcp", args: [], env: { TOOLS_MODE: 'read "only"' } },
        keyed: { serverUrl: "https://keyed.example.com/mcp", headers: { "X-Team": "blue" } },
      },
    })
  })

  test("a server that is no longer registered goes; one you added yourself stays", () => {
    const at = home()
    at.write([BROWSE, DOCS])
    const mine = { command: "my-own", args: [], disabled: false }
    writeFileSync(at.path, JSON.stringify({ mcpServers: { ...at.config().mcpServers, mine } }))
    at.write([DOCS])
    expect(at.config().mcpServers).toEqual({ docs: { serverUrl: "https://mcp.example.com/mcp" }, mine })
    at.write([])
    expect(at.config().mcpServers).toEqual({ mine })
  })

  test("with nothing registered an account is left as it is", () => {
    const empty = home()
    empty.write([])
    expect(existsSync(join(empty.dir, ".gemini"))).toBe(false)
    const none = home()
    none.write(null)
    expect(existsSync(join(none.dir, ".gemini"))).toBe(false)
  })

  test("the sandbox's own configuration and each person's are written by the same step", () => {
    const made = guest(antigravity())
    expect(made.steps!.find((s) => s.kind === "boot")!.script).toContain("/run/sbx/antigravity/mcp.sh /root")
    expect(made.files!.find((f) => f.path === "/run/sbx/person.d/antigravity.sh")!.content).toContain('/run/sbx/antigravity/mcp.sh "$home" "$person"')
  })
})
