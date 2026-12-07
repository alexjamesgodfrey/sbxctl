/**
 * The T3 Connect plugin (src/plugins/t3-connect): which Connect service a sandbox's T3 is told,
 * and the two things its command does. ssh and the sandbox are stand-ins; nothing is signed in.
 */
import { describe, expect, test } from "bun:test"
import type { CommandContext, Instance, NetworkInfo, Registry } from "../src/core/plugin.ts"
import { t3Connect } from "../src/plugins/t3-connect/index.ts"

const registry = (more: Partial<Registry> = {}): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [{ name: "t3", port: 3773 }], edge: { domains: [], hosts: [], secrets: [] }, ...more })
const network = { kind: "ssh", hostname: (name: string) => `sbx-${name}`, url: async () => "", ssh: { host: (name: string) => `sbx-${name}`, user: "ada" } } as NetworkInfo

/** A command's context: what it said, what it asked to open, and what was run in the sandbox. */
const context = (options: { reg?: Registry; asleep?: boolean; answer?: { code: number; stdout: string; stderr: string } } = {}) => {
  const said: string[] = []
  const opened: Array<{ name: string; options: unknown }> = []
  const ran: string[] = []
  const instance = { id: "i-1", exec: async (command: string) => (ran.push(command), options.answer ?? { code: 0, stdout: '{"linked":true}\n', stderr: "" }) } as unknown as Instance
  const ctx = {
    registry: options.reg ?? registry({ network }),
    say: (line: string) => void said.push(line),
    open: async (name: string, given?: unknown) => (opened.push({ name, options: given }), options.asleep ? null : { ctx: {}, instance }),
  } as unknown as CommandContext
  return { ctx, said, opened, ran }
}
const command = (plugin: ReturnType<typeof t3Connect>) => plugin.commands![0]!

describe("the T3 Connect plugin", () => {
  test("tells the sandbox's T3 server which Connect service is its own, and only what the profile says", () => {
    expect(t3Connect().sandbox!({} as never)).toEqual({})
    expect(t3Connect({ relayUrl: "https://relay.example.com/", hostedAppUrl: "https://app.example.com", clerkPublishableKey: "pk_live_abc$", clerkCliOauthClientId: "client1", clerkJwtTemplate: "t3-relay" }).sandbox!({} as never)).toEqual({
      env: { T3CODE_RELAY_URL: "https://relay.example.com", T3CODE_HOSTED_APP_URL: "https://app.example.com", T3CODE_CLERK_PUBLISHABLE_KEY: "pk_live_abc$", T3CODE_CLERK_CLI_OAUTH_CLIENT_ID: "client1", T3CODE_CLERK_JWT_TEMPLATE: "t3-relay" },
    })
    expect(() => t3Connect({ relayUrl: "http://relay.example.com" })).toThrow("t3-connect: relay_url is an https address")
    // What ends up on a command line in the sandbox is one plain word.
    expect(() => t3Connect({ clerkPublishableKey: "pk'; rm -rf /" })).toThrow("clerk_publishable_key is one word")
  })

  test("needs a T3 server to connect", () => {
    const plugin = t3Connect()
    expect(() => plugin.register!({ registry: registry({ clientPorts: [] }) } as never)).toThrow("t3-connect: needs the T3 server in sandboxes: [t3] enabled = true")
    expect(() => plugin.register!({ registry: registry() } as never)).not.toThrow()
    expect(plugin.kind).toBe("client")
  })

  test("--status asks the sandbox's T3, and changes nothing", async () => {
    const { ctx, said, opened, ran } = context()
    expect(await command(t3Connect()).run(ctx, { values: { status: true }, positionals: ["api"] })).toBe(0)
    expect(ran).toEqual(["t3 connect status --json --base-dir /root/.t3"])
    // It is not woken for it, and nobody is let in.
    expect(opened).toEqual([{ name: "api", options: undefined }])
    expect(said).toEqual(['api: {"linked":true}'])
    const asleep = context({ asleep: true })
    expect(command(t3Connect()).run(asleep.ctx, { values: { status: true }, positionals: ["api"] })).rejects.toThrow("api is asleep; `sbx up api` first")
    const old = context({ answer: { code: 2, stdout: "", stderr: "error: unknown command connect\n" } })
    expect(command(t3Connect()).run(old.ctx, { values: { status: true }, positionals: ["api"] })).rejects.toThrow("T3 in api could not say (error: unknown command connect); is its T3 one that has Connect?")
  })

  test("the sign-in is the person's own, over ssh, with the fork's service named to T3", async () => {
    const sshArgs: string[][] = []
    const plugin = t3Connect({ relayUrl: "https://relay.example.com", clerkCliOauthClientId: "client1" }, { ssh: (args) => (sshArgs.push([...args]), 0) })
    const { ctx, said, opened, ran } = context()
    expect(await command(plugin).run(ctx, { values: {}, positionals: ["api"] })).toBe(0)
    // Woken if need be, and the person let in first: it is their account that runs it.
    expect(opened).toEqual([{ name: "api", options: { wake: true, admit: true } }])
    const service = "env T3CODE_RELAY_URL='https://relay.example.com' T3CODE_CLERK_CLI_OAUTH_CLIENT_ID='client1' t3 connect"
    expect(sshArgs).toEqual([["-t", "sbx-api", `sudo -H ${service} --headless --base-dir /root/.t3 && sudo -H ${service} link --base-dir /root/.t3`]])
    // Nothing of it runs where the person can't see it.
    expect(ran).toEqual([])
    expect(said.at(-1)).toBe("api is linked. Its T3 server takes that up when it next starts: `sbx sleep api`, then `sbx up api`")
    const failing = t3Connect({}, { ssh: () => 255 })
    expect(command(failing).run(context().ctx, { values: {}, positionals: ["api"] })).rejects.toThrow("the sign-in did not finish (exit 255)")
    expect(command(plugin).run(context({ reg: registry() }).ctx, { values: {}, positionals: ["api"] })).rejects.toThrow("the sign-in is done over ssh")
    expect(command(plugin).run(context().ctx, { values: { json: true }, positionals: ["api"] })).rejects.toThrow("--json goes with --status")
    expect(command(plugin).run(context().ctx, { values: {}, positionals: [] })).rejects.toThrow("usage: sbx t3-connect NAME")
  })
})
