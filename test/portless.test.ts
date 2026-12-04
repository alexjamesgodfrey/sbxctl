/**
 * portless: what the plugin puts in a sandbox, what it asks of the network, and what it does on
 * a person's machine. portless itself is a stand-in that records what it is asked, except where a
 * test is about the one that comes with sbxctl.
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Finding, GuestContribution, Instance, NetworkInfo, ProfileContext, Registry, SandboxContext } from "../src/core/plugin.ts"
import { forwardName, nameUrl, portless, portlessCommand, PORTLESS_VERSION } from "../src/plugins/portless/index.ts"

type Port = { name: string; port: number; local?: number }

/** A network that brings client ports to this machine, as ssh does: each at `locals[name]`. */
const network = (locals: Record<string, number>): NetworkInfo => ({
  kind: "ssh",
  hostname: (sandbox) => `sbx-${sandbox}`,
  url: async () => "",
  clientUrl: async (_sandbox, name) => (locals[name] ? `http://127.0.0.1:${locals[name]}` : undefined),
})

const registry = (net?: NetworkInfo): Registry => ({ agents: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }], edge: { domains: [], hosts: [], secrets: [] }, ...(net ? { network: net } : {}) })

const context = (o: { name?: string; kind?: "dev" | "preview"; ports?: Port[]; preview?: Port[]; reg?: Registry; said?: string[] } = {}): SandboxContext =>
  ({
    profile: { name: "team", base: "team", dir: "" },
    settings: { ports: o.ports ?? [{ name: "auth", port: 3010 }], preview: o.preview ? { ports: o.preview } : {} },
    registry: o.reg ?? registry(network({ "portless-3010": 37740 })),
    say: (m: string) => void o.said?.push(m),
    sandbox: { name: o.name ?? "api", kind: o.kind ?? "dev" },
    planning: false,
  }) as unknown as SandboxContext

const instance = {} as Instance

/** The plugin with a portless that records what it is asked. */
const made = (o: { port?: number; proxy?: boolean; installed?: boolean; serving?: boolean; trusts?: boolean } = {}) => {
  const ran: string[] = []
  let serving = o.serving ?? false
  const state = mkdtempSync(join(tmpdir(), "sbxctl-portless-"))
  const plugin = portless(
    { ...(o.port ? { port: o.port } : {}), ...(o.proxy === false ? { proxy: false } : {}) },
    {
      run: (args) => {
        if (o.installed === false) return null
        ran.push(args.join(" "))
        if (args[0] === "proxy") {
          serving = true
          // As portless does when it starts: a certificate authority, trusted where it can be.
          if (o.trusts !== false) writeFileSync(join(state, "ca.trusted"), "")
        }
        return 0
      },
      state,
      listening: async () => serving,
    },
  )
  return { plugin, ran, state }
}

/** Register it in a context's registry and return what the network would call. */
const registered = (plugin: ReturnType<typeof portless>, ctx: SandboxContext) => {
  plugin.register!(ctx as ProfileContext)
  return ctx.registry.portNames!
}

describe("the portless plugin", () => {
  test("is a feature of its own: nothing of portless is in a profile without it", () => {
    const { plugin } = made()
    expect(plugin).toMatchObject({ id: "portless", kind: "feature" })
    expect(plugin.requires).toBeUndefined()
    expect(() => portless({ port: 0 })).toThrow("port is a port number")
    expect(() => portless({ port: 70000 })).toThrow("port is a port number")
  })

  test("a published port's address is its name: the same for everyone and from inside", async () => {
    expect(nameUrl("auth", "pr-12", 1355)).toBe("https://auth.pr-12.localhost:1355")
    expect(nameUrl("Web-App", "pr-12", 443)).toBe("https://web-app.pr-12.localhost")
    const { plugin } = made()
    const ctx = context({ name: "pr-12", ports: [{ name: "auth", port: 3010 }, { name: "web-app", port: 8080, local: 3000 }] })
    const names = registered(plugin, ctx)
    expect(names.url("pr-12", { name: "auth", port: 3010 })).toBe("https://auth.pr-12.localhost:1355")
    const guest = (await plugin.guest!(ctx)) as GuestContribution
    expect(guest.env).toEqual({
      SBX_PORTLESS_PORT: "1355",
      SBX_PORTLESS_VERSION: PORTLESS_VERSION,
      // Each name leads to the port the app listens on.
      SBX_PORTLESS_NAMES: "auth:3010 web-app:3000",
      SBX_URL_AUTH: "https://auth.pr-12.localhost:1355",
      SBX_URL_WEB_APP: "https://web-app.pr-12.localhost:1355",
    })
    // In the sandbox: a step that runs portless, and one that takes it away when the plugin is gone.
    expect(guest.steps!.map((s) => `${s.kind}:${s.name}`)).toEqual(["boot:portless", "off:portless"])
    expect(guest.steps![0]!.script).toContain("portless proxy start")
    expect(guest.steps![1]!.script).toContain("rm -rf /run/sbx/hosts.portless /var/lib/sbx/portless")
    // After the profile's own layer (90): turning the plugin on rebuilds nothing else.
    expect(plugin.image!(ctx)).toEqual([{ id: "portless", order: 96, commands: [`RUN npm install -g portless@${PORTLESS_VERSION}`] }])
  })

  test("it asks the network for a forward of its own for each port, which stays put", () => {
    const { plugin } = made()
    const ctx = context({ ports: [{ name: "auth", port: 3010 }, { name: "web", port: 8080, local: 3000 }], preview: [{ name: "web", port: 8080, local: 3000 }, { name: "docs", port: 4000 }] })
    registered(plugin, ctx)
    // A sandbox of either kind finds its ports, each asked for once; none is waited for.
    expect(ctx.registry.clientPorts).toEqual([
      { name: "t3", port: 3773 },
      { name: "portless-3010", port: 3010, late: true },
      { name: "portless-3000", port: 3000, late: true },
      { name: "portless-4000", port: 4000, late: true },
    ])
    expect(forwardName({ name: "web", port: 8080, local: 3000 })).toBe("portless-3000")
  })

  test("only over a network that brings ports to each person's own machine", () => {
    const { plugin } = made()
    const tailnet = { kind: "tailscale", hostname: (s: string) => s, url: async () => "" }
    expect(() => plugin.preflight!(context({ reg: registry(tailnet) }) as ProfileContext)).toThrow("portless names ports that a network brings to each person's own machine: [ssh] enabled = true, not tailscale")
    expect(() => plugin.preflight!(context() as ProfileContext)).not.toThrow()
  })
})

describe("on a person's machine", () => {
  test("a sandbox brought up here has its names pointed at their forwards, and portless started when it isn't serving", async () => {
    const { plugin, ran } = made()
    const ctx = context()
    const names = registered(plugin, ctx)
    await names.serve(ctx)
    expect(ran).toEqual(["alias auth.api 37740", "proxy start -p 1355"])
    // Serving already: only the name is pointed again.
    ran.length = 0
    await names.serve(ctx)
    expect(ran).toEqual(["alias auth.api 37740"])
    ran.length = 0
    await plugin.removed!(ctx)
    expect(ran).toEqual(["alias --remove auth.api"])
  })

  test("a preview's names are those of the ports it publishes", async () => {
    const { plugin, ran } = made({ serving: true })
    const ctx = context({ kind: "preview", preview: [{ name: "web", port: 8080, local: 3000 }], reg: registry(network({ "portless-3010": 37740, "portless-3000": 37741 })) })
    const names = registered(plugin, ctx)
    await names.serve(ctx)
    expect(ran).toEqual(["alias web.api 37741"])
  })

  test("portless comes with sbxctl, at the version that goes into sandboxes: nobody installs it", () => {
    const manifest = JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8")) as { dependencies: Record<string, string> }
    expect(manifest.dependencies.portless).toBe(PORTLESS_VERSION)
    const [runtime, cli] = portlessCommand()!
    expect(runtime).toBe(process.execPath)
    expect(cli).toBe(join(import.meta.dir, "..", "node_modules", "portless", "dist", "cli.js"))
    expect(Bun.spawnSync([runtime!, cli!, "--version"]).stdout.toString().trim()).toBe(PORTLESS_VERSION)
  })

  test("a machine whose portless sbx starts is told that it now trusts portless's certificate authority, once", async () => {
    const said: string[] = []
    const { plugin, state } = made()
    const ctx = context({ said })
    const names = registered(plugin, ctx)
    await names.serve(ctx)
    await names.serve(ctx)
    expect(said).toEqual([`portless serves the names on port 1355 from now on; so that browsers accept them, its certificate authority (${join(state, "ca.pem")}) is now one this machine trusts`])
    // One that was serving and trusted already hears nothing.
    const quiet: string[] = []
    const before = made({ serving: true })
    writeFileSync(join(before.state, "ca.trusted"), "")
    const again = context({ name: "two", said: quiet })
    await registered(before.plugin, again).serve(again)
    expect(quiet).toEqual([])
  })

  test("where portless could not have the machine trust it, sbx says the command that does", async () => {
    const said: string[] = []
    const { plugin } = made({ trusts: false })
    const ctx = context({ said })
    const names = registered(plugin, ctx)
    await names.serve(ctx)
    await names.serve(ctx)
    expect(said).toEqual([`browsers here don't trust the names' certificates yet: \`${portlessCommand()!.join(" ")} trust\` once`])
  })

  test("a port under 1024 is the person's to start: portless asks for a password there", async () => {
    const said: string[] = []
    const { plugin, ran } = made({ port: 443 })
    const ctx = context({ said })
    await registered(plugin, ctx).serve(ctx)
    expect(ran).toEqual(["alias auth.api 37740"])
    expect(said).toEqual([`portless is not serving port 443 on this machine: start it with \`sudo ${portlessCommand()!.join(" ")} proxy start -p 443\``])
  })

  test("an sbx without its dependencies says how to get portless, once", async () => {
    const said: string[] = []
    const { plugin } = made({ installed: false })
    const ctx = context({ said })
    const names = registered(plugin, ctx)
    await names.serve(ctx)
    await names.serve(ctx)
    expect(said).toEqual(["https://auth.api.localhost:1355 needs portless, which comes with sbxctl: `bun install` where sbxctl is, then `sbx up api` again"])
  })

  test("proxy = false leaves this machine alone: nothing of portless runs here, and the sandbox keeps its names", async () => {
    const { plugin, ran } = made({ proxy: false })
    const ctx = context()
    const names = registered(plugin, ctx)
    await names.serve(ctx)
    await plugin.removed!(ctx)
    expect(ran).toEqual([])
    // The address is still the app's, and the forward is still there for a proxy of your own.
    expect(names.url("api", { name: "auth", port: 3010 })).toBe("https://auth.api.localhost:1355")
    expect(ctx.registry.clientPorts).toContainEqual({ name: "portless-3010", port: 3010, late: true })
    expect(await plugin.info!(ctx, instance)).toEqual(["auth without portless here (proxy = false): http://127.0.0.1:37740"])
    expect(((await plugin.guest!(ctx)) as GuestContribution).env!.SBX_URL_AUTH).toBe("https://auth.api.localhost:1355")
    expect(await plugin.doctor!(ctx as ProfileContext)).toEqual([{ level: "info", label: "portless: this machine is left alone (proxy = false); the names on port 1355 are yours to serve" }])
    // With it on, the network's line already says the name.
    expect(await made().plugin.info!(context(), instance)).toEqual([])
  })

  test("the doctor says whether the names are served and trusted here", async () => {
    const doctor = (o: Parameters<typeof made>[0], trusted = false) => {
      const m = made(o)
      if (trusted) writeFileSync(join(m.state, "ca.trusted"), "")
      return m.plugin.doctor!(context() as ProfileContext) as Promise<Finding[]>
    }
    expect(await doctor({})).toEqual([{ level: "info", label: "portless isn't serving port 1355 on this machine yet; `sbx up` starts it" }])
    expect(await doctor({ port: 443 })).toEqual([{ level: "fix", label: "portless on port 443", fix: `sudo ${portlessCommand()!.join(" ")} proxy start -p 443` }])
    expect(await doctor({ serving: true })).toEqual([{ level: "fix", label: "browsers here trust portless's certificates", fix: `${portlessCommand()!.join(" ")} trust` }])
    expect(await doctor({ serving: true }, true)).toEqual([{ level: "ok", label: "portless serves the names on port 1355" }])
  })
})
