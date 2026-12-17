/**
 * MCP servers: the registry every plugin can add to, the `mcp` plugin that adds a profile's own,
 * and what Claude Code and Codex make of it. The agents' steps run inside the sandbox; here they
 * run under this machine's bash and jq, on files in a temp directory.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parse } from "smol-toml"
import type { GuestContribution, McpServer, ProfileContext, Registry, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import { claude } from "../src/plugins/claude/index.ts"
import { codex } from "../src/plugins/codex/index.ts"
import { mcp } from "../src/plugins/mcp/index.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-mcp-test-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
const hasJq = spawnSync("jq", ["--version"]).status === 0

const registry = (): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } })
const profile = (reg: Registry = registry(), secrets: ReadonlyArray<string> = []) =>
  ({ registry: reg, provider: { description: "Fake team", hasSecret: async (name: string) => secrets.includes(name) } }) as unknown as ProfileContext
const guest = (plugin: SandboxPlugin) => plugin.guest!({ registry: registry(), sandbox: { name: "api", owner: "" }, state: { get: () => ({}), set: () => {} }, planning: false } as never) as GuestContribution
/** The script a plugin puts at `path` inside the sandbox. */
const script = (plugin: SandboxPlugin, path: string) => guest(plugin).files!.find((f) => f.path === path)!.content

const BROWSE: McpServer = { name: "browse", command: "/usr/local/bin/browse", args: ["mcp"] }
const DOCS: McpServer = { name: "docs", url: "https://mcp.example.com/mcp" }
const TOOLS: McpServer = { name: "tools", command: "tools-mcp", args: ["--stdio"], env: { TOOLS_MODE: "read \"only\"" } }
const KEYED: McpServer = { name: "keyed", url: "https://keyed.example.com/mcp", headers: { "X-Team": "blue" } }

let run = 0
/** A home directory of its own, and a way to run one agent's writer in it with `servers` registered. */
const home = () => {
  const dir = join(TMP, `home-${++run}`)
  mkdirSync(dir, { recursive: true })
  const write = (text: string, target: string, servers: ReadonlyArray<McpServer> | null) => {
    const want = join(dir, "mcp.json")
    if (servers === null) rmSync(want, { force: true })
    else writeFileSync(want, JSON.stringify(servers))
    const done = spawnSync("bash", ["-c", text, "mcp.sh", target], { env: { PATH: process.env.PATH ?? "", SBX_MCP_JSON: want }, encoding: "utf8" })
    if (done.status !== 0) throw new Error(`the writer failed: ${done.stderr}`)
  }
  return { dir, write }
}

describe("the mcp plugin", () => {
  test("registers a profile's servers for the agents", () => {
    const reg = registry()
    const plugin = mcp({ tools: { command: "tools-mcp", args: ["--stdio"], env: { TOOLS_MODE: "ro" } }, docs: { url: "https://mcp.example.com/mcp" }, keyed: { url: "https://keyed.example.com/mcp", headers: { "X-Team": "blue" } } })
    expect(plugin).toMatchObject({ id: "mcp", kind: "tool" })
    expect(plugin.requires).toBeUndefined()
    plugin.register!(profile(reg))
    expect(reg.mcpServers).toEqual([
      { name: "tools", command: "tools-mcp", args: ["--stdio"], env: { TOOLS_MODE: "ro" } },
      { name: "docs", url: "https://mcp.example.com/mcp" },
      { name: "keyed", url: "https://keyed.example.com/mcp", headers: { "X-Team": "blue" } },
    ])
    expect(plugin.sandbox!({} as never)).toEqual({})
  })

  test("headers from a secret are added outside the sandbox, and the agents get the address only", async () => {
    const reg = registry()
    const plugin = mcp({ linear: { url: "https://mcp.linear.example/mcp", headers: { Authorization: "Bearer $LINEAR_TOKEN" }, secret: "sbx-linear" } })
    expect(plugin.requires).toEqual(["egress.headerInjection", "secrets"])
    plugin.register!(profile(reg))
    expect(reg.mcpServers).toEqual([{ name: "linear", url: "https://mcp.linear.example/mcp" }])
    expect(JSON.stringify(reg.mcpServers)).not.toContain("LINEAR_TOKEN")
    expect((plugin.sandbox!({} as never) as Partial<SandboxSpec>).egress).toEqual([{ domain: "mcp.linear.example", headers: { Authorization: "Bearer $LINEAR_TOKEN" }, secret: "sbx-linear" }])
    expect(await plugin.doctor!(profile())).toEqual([{ level: "fix", label: "MCP server headers for mcp.linear.example", fix: "create the Fake team secret sbx-linear" }])
    expect(await plugin.doctor!(profile(registry(), ["sbx-linear"]))).toEqual([{ level: "ok", label: "MCP server headers for mcp.linear.example" }])
  })

  test("refuses what it can't make sense of, and a secret's key without its secret", () => {
    const refusal = (servers: Parameters<typeof mcp>[0]) => {
      try {
        mcp(servers)
      } catch (cause) {
        return (cause as Error).message
      }
      return "accepted"
    }
    expect(refusal({ Tools: { command: "x" } })).toContain("a server's name is lowercase letters")
    expect(refusal({ a: {} })).toBe("mcp: server a needs one of command (a program the agent starts) and url (an HTTP server)")
    expect(refusal({ a: { command: "x", url: "https://x.example" } })).toContain("needs one of command")
    expect(refusal({ a: { command: "x", args: "--stdio" as never } })).toBe("mcp: server a args is a list of strings")
    expect(refusal({ a: { command: "x", secret: "s" } })).toContain("which are for a server with a url")
    expect(refusal({ a: { url: "ftp://x.example" } })).toBe("mcp: server a url is http(s), not ftp:")
    expect(refusal({ a: { url: "https://x.example", headers: { Authorization: "Bearer $TOKEN" } } })).toBe('mcp: server a header Authorization names a secret\'s key; say which secret: secret = "<a provider secret>"')
    expect(refusal({ a: { url: "http://x.example", headers: { Authorization: "Bearer $TOKEN" }, secret: "s" } })).toContain("can only be added to https requests")
    expect(refusal({ a: { url: "https://x.example", secret: "s" } })).toContain("no headers to put it in")
    expect(
      refusal({ a: { url: "https://x.example/a", headers: { A: "$A" }, secret: "s" }, b: { url: "https://x.example/b", headers: { B: "$B" }, secret: "s" } }),
    ).toContain("is the second with secret headers for x.example")
    expect(refusal({ a: { command: "x", cwd: "/work" } as never })).toContain("has cwd; its settings are")
  })
})

describe.skipIf(!hasJq)("Claude Code", () => {
  const writer = script(claude(), "/run/sbx/claude/mcp.sh")
  const config = (dir: string) => JSON.parse(readFileSync(join(dir, ".claude.json"), "utf8")) as { mcpServers?: Record<string, unknown>; [key: string]: unknown }

  test("the registered servers are in ~/.claude.json, next to what was there", () => {
    const { dir, write } = home()
    writeFileSync(join(dir, ".claude.json"), JSON.stringify({ hasCompletedOnboarding: true, projects: { "/work/app": { hasTrustDialogAccepted: true } } }))
    write(writer, dir, [BROWSE, DOCS, TOOLS, KEYED])
    expect(config(dir)).toEqual({
      hasCompletedOnboarding: true,
      projects: { "/work/app": { hasTrustDialogAccepted: true } },
      mcpServers: {
        browse: { type: "stdio", command: "/usr/local/bin/browse", args: ["mcp"] },
        docs: { type: "http", url: "https://mcp.example.com/mcp" },
        tools: { type: "stdio", command: "tools-mcp", args: ["--stdio"], env: { TOOLS_MODE: 'read "only"' } },
        keyed: { type: "http", url: "https://keyed.example.com/mcp", headers: { "X-Team": "blue" } },
      },
    })
  })

  test("a server that is no longer registered goes; one you added yourself stays", () => {
    const { dir, write } = home()
    write(writer, dir, [BROWSE, DOCS])
    const mine = { type: "stdio", command: "my-own", args: [] }
    writeFileSync(join(dir, ".claude.json"), JSON.stringify({ ...config(dir), mcpServers: { ...config(dir).mcpServers, mine } }))
    write(writer, dir, [DOCS])
    expect(config(dir).mcpServers).toEqual({ docs: { type: "http", url: "https://mcp.example.com/mcp" }, mine })
    // With nothing registered and nothing of yours, the key goes too.
    writeFileSync(join(dir, ".claude.json"), JSON.stringify({ mcpServers: { docs: { type: "http", url: "https://mcp.example.com/mcp" } } }))
    write(writer, dir, [])
    expect(config(dir)).toEqual({})
  })

  test("a home without a config gets one; without the registry's file nothing is touched", () => {
    const fresh = home()
    fresh.write(writer, fresh.dir, [BROWSE])
    expect(config(fresh.dir).mcpServers).toEqual({ browse: { type: "stdio", command: "/usr/local/bin/browse", args: ["mcp"] } })
    const untouched = home()
    untouched.write(writer, untouched.dir, null)
    expect(existsSync(join(untouched.dir, ".claude.json"))).toBe(false)
  })

  test("the sandbox's own configuration and each person's are written by the same step", () => {
    const steps = guest(claude())
    expect(steps.steps!.find((s) => s.kind === "boot")!.script).toContain("/run/sbx/claude/mcp.sh /root")
    expect(steps.files!.find((f) => f.path === "/run/sbx/person.d/claude.sh")!.content).toContain('/run/sbx/claude/mcp.sh "$home" "$person"')
  })
})

describe.skipIf(!hasJq)("Codex", () => {
  const writer = script(codex(), "/run/sbx/codex/mcp.sh")
  const PROVIDER = 'model_provider = "sbx"\n[model_providers.sbx]\nname = "model proxy"\nbase_url = "https://models.example/v1"\n'

  test("the registered servers are a block of their own at the end of config.toml", () => {
    const { dir, write } = home()
    const path = join(dir, "config.toml")
    writeFileSync(path, PROVIDER)
    write(writer, path, [BROWSE, DOCS, TOOLS, KEYED])
    const text = readFileSync(path, "utf8")
    expect(text.startsWith(PROVIDER)).toBe(true)
    expect(parse(text)).toEqual({
      model_provider: "sbx",
      model_providers: { sbx: { name: "model proxy", base_url: "https://models.example/v1" } },
      mcp_servers: {
        browse: { command: "/usr/local/bin/browse", args: ["mcp"] },
        docs: { url: "https://mcp.example.com/mcp" },
        tools: { command: "tools-mcp", args: ["--stdio"], env: { TOOLS_MODE: 'read "only"' } },
        keyed: { url: "https://keyed.example.com/mcp", http_headers: { "X-Team": "blue" } },
      },
    })
  })

  test("the block is replaced, not added to, and what is around it stays", () => {
    const { dir, write } = home()
    const path = join(dir, "config.toml")
    writeFileSync(path, PROVIDER)
    write(writer, path, [BROWSE, DOCS])
    // What the boot step adds after it, and a server of your own.
    writeFileSync(path, `${readFileSync(path, "utf8")}\n[projects."/work/app"]\ntrust_level = "trusted"\n\n[mcp_servers.mine]\ncommand = "my-own"\n`)
    write(writer, path, [DOCS])
    write(writer, path, [DOCS])
    const text = readFileSync(path, "utf8")
    expect(text.match(/sbx mcp servers/g)).toHaveLength(2)
    expect(parse(text)).toEqual({
      model_provider: "sbx",
      model_providers: { sbx: { name: "model proxy", base_url: "https://models.example/v1" } },
      projects: { "/work/app": { trust_level: "trusted" } },
      mcp_servers: { mine: { command: "my-own" }, docs: { url: "https://mcp.example.com/mcp" } },
    })
    write(writer, path, [])
    expect(readFileSync(path, "utf8")).not.toContain("sbx mcp servers")
    expect(parse(readFileSync(path, "utf8")).mcp_servers).toEqual({ mine: { command: "my-own" } })
  })

  test("without a model provider of the sandbox's, the config is made for the servers alone", () => {
    const { dir, write } = home()
    const path = join(dir, ".codex", "config.toml")
    write(writer, path, [BROWSE])
    expect(parse(readFileSync(path, "utf8"))).toEqual({ mcp_servers: { browse: { command: "/usr/local/bin/browse", args: ["mcp"] } } })
    // And nothing registered leaves nothing behind.
    const none = home()
    none.write(writer, join(none.dir, "config.toml"), [])
    expect(readFileSync(join(none.dir, "config.toml"), "utf8")).toBe("")
  })

  test("the sandbox's own configuration and each person's are written by the same step", () => {
    const steps = guest(codex())
    expect(steps.steps!.find((s) => s.kind === "boot")!.script).toContain("/run/sbx/codex/mcp.sh /root/.codex/config.toml")
    expect(steps.files!.find((f) => f.path === "/run/sbx/person.d/codex.sh")!.content).toContain('/run/sbx/codex/mcp.sh "$home/.codex/config.toml" "$person"')
  })
})
