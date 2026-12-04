/**
 * browse (https://opencode.ai/browse): the sandbox's agents use a person's real browser.
 *
 * The browser stays where it is, on that person's own machine, with its extension paired to a
 * browse relay on loopback. Nothing of it is in the sandbox or public:
 *
 *   in the sandbox    `browse` and its MCP server (registered for every agent), which reach a
 *                     relay over the socket that a person's connection puts there
 *   on your machine   while you are connected to a sandbox you lend your browser to, a small
 *                     proxy in front of your relay (proxy.ts), which the socket leads to
 *
 * Each person's socket leads to their own machine, so in a sandbox several people work in, each
 * one's agents drive their own browser. The sandbox itself (its agents run as root) uses the
 * browser of whoever made it.
 *
 * Lending is each person's choice and nothing is installed for it unasked: `sbx browse setup`
 * once per machine, and by default your browser is lent only to sandboxes you made
 * (`[browse] lend`, `sbx browse attach|detach NAME`). Which browser: the one paired with your
 * machine's relay, or with a context of its own (`sbx browse context add NAME`), for a browser
 * profile kept for agents.
 */
import { spawnSync } from "node:child_process"
import { publishedPorts, type Finding, type Instance, type PluginCommand, type SandboxContext, type SandboxPlugin } from "../../core/plugin.ts"
import { account } from "../../core/shared.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import wrapper from "./guest/browse.py" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }
import {
  addContext, browseCommand, browsers, contexts, ensureRelay, lendChoice, lends, paired, relayOf, relayToken, removeContext, runBrowse, running, setLendChoice,
  CONTEXT_RE, type LendRule, type Relay,
} from "./local.ts"
import { startProxy } from "./proxy.ts"

export interface BrowseOptions {
  /** The version of browse sandboxes get. Default: the latest when the image is built. */
  readonly version?: string
  /**
   * Which sandboxes this machine lends its browser to: the ones you made ("own", the default),
   * every one you connect to ("all") or none ("off"). `sbx browse attach|detach NAME` says
   * otherwise for one sandbox.
   */
  readonly lend?: LendRule
  /** The context this machine lends (`sbx browse context add`). Default: the machine's own relay. */
  readonly context?: string
}

/** Stand-ins for what the plugin does on this machine (tests). */
export interface BrowseOverrides {
  readonly command?: () => string | undefined
  readonly ensureRelay?: (relay: Relay) => Promise<boolean>
}

const INSTALLER = "https://opencode.ai/browse/install"

export const browse = (options: BrowseOptions = {}, overrides: BrowseOverrides = {}): SandboxPlugin => {
  const rule = options.lend ?? "own"
  if (!["own", "all", "off"].includes(rule)) throw new Error(`browse: lend is "own", "all" or "off", not ${JSON.stringify(rule)}`)
  const context = options.context ?? ""
  if (context && !CONTEXT_RE.test(context)) throw new Error(`browse: context is a name of lowercase letters, digits and dashes, not ${JSON.stringify(context)}`)
  if (options.version !== undefined && !/^[0-9A-Za-z.+-]*$/.test(options.version)) throw new Error(`browse: version is a version number, not ${JSON.stringify(options.version)}`)
  const version = options.version ?? ""
  const command = overrides.command ?? browseCommand
  const ensure = overrides.ensureRelay ?? ensureRelay

  const mine = (ctx: SandboxContext) => !ctx.sandbox.owner || account(ctx.sandbox.owner) === account()
  /** This machine's relay for the profile, or undefined when its context was never made. */
  const relay = (): Relay | undefined => {
    try {
      return relayOf(context)
    } catch {
      return undefined
    }
  }
  /** Is there a browser to lend at all: browse here, and a relay that has run. */
  const setUp = () => {
    const found = relay()
    return !!command() && !!found && relayToken(found) !== undefined
  }
  const wanted = (ctx: SandboxContext) => lends(rule, ctx.profile.name, ctx.sandbox.name, mine(ctx))
  const where = () => (context ? `context ${context}` : "this machine's relay")
  /**
   * What to do about a relay that runs with no browser connected (lent, an agent would find
   * nothing to drive): its browser isn't open, or it never had one. undefined when it has one,
   * or can't be asked.
   */
  const missing = (found: Relay) => {
    const known = paired(found)
    return known.length ? `open the one you paired, ${known.join(" or ")}, or pair another: sbx browse pair` : "pair one: sbx browse pair"
  }
  const noBrowser = async (): Promise<string | undefined> => {
    const found = relay()
    return found && (await running(found)) && (await browsers(found))?.length === 0 ? missing(found) : undefined
  }

  const note = async (ctx: SandboxContext, instance: Instance) => {
    const ports = publishedPorts(ctx.settings, ctx.sandbox.kind)
    const urls: string[] = []
    for (const port of ports) {
      const url = await ctx.registry.network?.portUrl?.(ctx.sandbox.name, instance, port).catch(() => undefined)
      if (url?.startsWith("http")) urls.push(`${port.name} (port ${port.port} here) at ${url}`)
    }
    return [
      `You are working inside the sandbox "${ctx.sandbox.name}", and this browser is not in it: it is ${account()}'s browser, on their own computer.`,
      `- A URL with localhost or 127.0.0.1 is that computer's, not this sandbox's. Of this sandbox, that browser reaches only its published ports: ${urls.length ? urls.join("; ") : "none are published"}.`,
      "- A file path given to a tool (`upload`, the `path` of `screenshot`) is a path on that computer, inside browse's own directories there, not in this sandbox. To upload a file of this sandbox, give `upload` its bytes: `{ name, data }` with the data as base64. A screenshot taken without `path` comes back to you here.",
      `- If a tool says that no browser is connected or paired, that is for ${account()} to fix on their own computer: open the browser they paired with browse, or pair one with \`sbx browse pair\`. \`browse install\` and \`browse pair\` do nothing in this sandbox: tell them, and wait.`,
      `- Label your tabs so that ${account()} can tell whose they are. The \`tabs\` tool (action \`new\`) and \`navigate\` label a tab they open sbx-${ctx.sandbox.name} unless you give a group of your own: open one that way and pass its id as \`tab\` to \`execute\`. A tab that \`page.goto()\` opens has no label; inside \`execute\`, \`browse.navigate({ url, group: "sbx-${ctx.sandbox.name}" })\` gives it one.`,
    ].join("\n")
  }

  const pairing = async (ctx: { say: (message: string) => void }, found: Relay) => {
    // Pairing waits for a person at the browser.
    if (!process.stdin.isTTY) {
      ctx.say(`no browser is connected to ${where()}: run \`sbx browse pair\` in a terminal`)
      return 0
    }
    ctx.say(
      `no browser is connected to ${where()}. In the browser (and browser profile) that agents should use, add the browse extension, open its settings and enter the code below` +
        (found.context ? ` with localhost:${found.port} as the relay address` : "") +
        ".",
    )
    await runBrowse(found, ["extension"])
    return runBrowse(found, ["pair"])
  }

  const commands: PluginCommand[] = [
    {
      name: "browse setup",
      summary: "once per machine: browse and a paired browser here, so that your sandboxes' agents can use it",
      run: async (ctx) => {
        if (!command()) {
          ctx.say(`installing browse on this machine (${INSTALLER})`)
          const made = spawnSync("bash", ["-c", `set -o pipefail; curl -fsSL ${INSTALLER} | bash -s -- --no-setup`], { stdio: "inherit" })
          if (made.status !== 0 || !command()) throw new Error(`browse did not install; see ${INSTALLER.replace("/install", "")}`)
        }
        const found = context ? await addContext(context) : relayOf("")
        if (!(await ensure(found))) throw new Error(`browse's relay did not start (${command()} status)`)
        const connected = await browsers(found)
        if (!connected?.length) {
          const code = await pairing(ctx, found)
          if (code !== 0) return code
        }
        const now = await browsers(found)
        ctx.say(`browser: ${now?.length ? now.map((b) => b.name).join(", ") : "none connected yet"} (${where()})`)
        ctx.say(
          rule === "off"
            ? 'this machine lends its browser to no sandbox: [browse] lend = "off"'
            : `lent to ${rule === "all" ? "every sandbox you connect to" : "the sandboxes you made"}, from the next \`sbx up NAME\`; \`sbx browse attach|detach NAME\` for one sandbox`,
        )
        return 0
      },
    },
    {
      name: "browse status",
      summary: "this machine's browse: its relay, the browsers paired with it, and which sandboxes it is lent to",
      run: async (ctx) => {
        const found = relay()
        const installed = command()
        const lines = [`browse: ${installed ?? "not installed on this machine (sbx browse setup)"}`]
        if (context) lines.push(`context: ${context}${found ? "" : " (not made yet: sbx browse setup)"}`)
        if (installed && found) {
          const up = await running(found)
          lines.push(`relay: ${up ? "running" : "not running (it starts when a sandbox uses it)"} at 127.0.0.1:${found.port}`)
          const connected = up ? await browsers(found) : undefined
          lines.push(`browsers: ${connected === undefined ? (up ? "could not ask the relay" : "-") : connected.length ? connected.map((b) => `${b.name}${b.default ? " (default)" : ""}`).join(", ") : `none connected (${missing(found)})`}`)
        }
        lines.push(`lent to: ${rule === "off" ? 'no sandbox ([browse] lend = "off")' : rule === "all" ? "every sandbox you connect to" : "the sandboxes you made"}`)
        const now = ctx.registry.network?.lending?.()
        if (now) lines.push(`lent right now to: ${now.length ? now.join(", ") : "no sandbox"}`)
        const named = Object.keys(contexts())
        if (named.length) lines.push(`contexts: ${named.join(", ")}`)
        console.log(lines.join("\n"))
      },
    },
    {
      name: "browse pair",
      summary: "pair another browser (or browser profile) with this machine's browse",
      run: async (ctx) => {
        const found = relay()
        if (!found || !command()) throw new Error("browse isn't set up on this machine (sbx browse setup)")
        if (!(await ensure(found))) throw new Error("browse's relay did not start")
        ctx.say(found.context ? `in the browse extension's settings, enter the code below with localhost:${found.port} as the relay address` : "in the browse extension's settings, enter the code below")
        return runBrowse(found, ["pair"])
      },
    },
    {
      name: "browse attach",
      summary: "lend this machine's browser to a sandbox, e.g. one that someone else made",
      positionals: "NAME",
      run: async (ctx, { positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx browse attach NAME")
        if (rule === "off") throw new Error('this machine lends its browser to no sandbox: [browse] lend = "off"')
        const opened = await ctx.open(name)
        setLendChoice(ctx.profile.name, name, true)
        if (!setUp()) ctx.say("browse isn't set up on this machine yet: sbx browse setup")
        if (!opened) return ctx.say(`${name} is asleep: your browser is lent to it from the next \`sbx up ${name}\``)
        if (!ctx.registry.network?.relend) return ctx.say(`your browser is lent to ${name} from the next \`sbx up ${name}\``)
        ctx.registry.network.relend(name)
        ctx.say(`your browser is lent to ${name}`)
        const todo = setUp() ? await noBrowser() : undefined
        if (todo) ctx.say(`no browser is connected to ${where()} right now (${todo})`)
      },
    },
    {
      name: "browse detach",
      summary: "stop lending this machine's browser to a sandbox",
      positionals: "NAME",
      run: async (ctx, { positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx browse detach NAME")
        await ctx.open(name)
        setLendChoice(ctx.profile.name, name, false)
        ctx.registry.network?.relend?.(name)
        ctx.say(`your browser is no longer lent to ${name}`)
      },
    },
    {
      name: "browse context add",
      summary: "a relay of its own on this machine, for a browser profile kept for agents",
      positionals: "NAME",
      run: async (ctx, { positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx browse context add NAME")
        if (!command()) throw new Error("browse isn't installed on this machine (sbx browse setup)")
        const made = await addContext(name)
        if (!(await ensure(made))) throw new Error("the context's relay did not start")
        ctx.say(`context ${name}: a relay at localhost:${made.port}. To lend it: sbx profile set ${ctx.profile.name} browse.context ${name}`)
        if ((await browsers(made))?.length) return 0
        if (!process.stdin.isTTY) return ctx.say(`no browser is paired with it yet: once this profile names it, \`sbx browse pair\` in a terminal`)
        ctx.say(`in the browser profile it is for, open the browse extension's settings and enter the code below with localhost:${made.port} as the relay address`)
        return runBrowse(made, ["pair"])
      },
    },
    {
      name: "browse context ls",
      summary: "this machine's browse contexts and the browsers paired with each",
      run: async () => {
        const all = Object.keys(contexts())
        if (!all.length) return console.log("no contexts (sbx browse context add NAME)")
        for (const name of all) {
          const found = relayOf(name)
          const connected = (await running(found)) ? await browsers(found) : undefined
          console.log(`${name}${name === context ? " (lent by this profile)" : ""}: localhost:${found.port}, ${connected === undefined ? "relay not running" : connected.length ? connected.map((b) => b.name).join(", ") : "no browser connected"}`)
        }
      },
    },
    {
      name: "browse context rm",
      summary: "remove a browse context, its relay and its pairings",
      positionals: "NAME",
      run: async (ctx, { positionals }) => {
        const name = positionals[0]
        if (!name) throw new Error("usage: sbx browse context rm NAME")
        await removeContext(name)
        ctx.say(`removed context ${name}${name === context ? `; this profile still names it: sbx profile unset ${ctx.profile.name} browse.context` : ""}`)
      },
    },
  ]

  return {
    id: "browse",
    kind: "feature",
    register: (ctx) => {
      ctx.registry.mcpServers.push({ name: "browse", command: "/usr/local/bin/browse", args: ["mcp"] })
      ctx.registry.lends.push({
        name: "browse",
        offered: (sctx) => wanted(sctx) && setUp(),
        open: async (sctx, instance, log) => {
          const found = relay()
          if (!found || !command()) return null
          if (!(await ensure(found))) log(`the relay isn't running at 127.0.0.1:${found.port} and didn't start; it is tried again when the sandbox asks`)
          const connected = await browsers(found)
          log(`${where()} at 127.0.0.1:${found.port}; browsers: ${connected?.length ? connected.map((b) => b.name).join(", ") : "none connected"}`)
          const noBrowser = (theirs: string) => {
            const known = paired(found)
            const todo = known.length ? `open the browser they paired with it (${known.join(" or ")}), or to pair one there with \`sbx browse pair\`` : "pair a browser with it there (`sbx browse pair`)"
            return `No browser is connected to browse on ${account()}'s computer, which lends this sandbox its browser. Nothing in this sandbox can change that: ask ${account()} to ${todo}, and wait. (browse there says: ${theirs})`
          }
          return startProxy({ relay: found, sandbox: sctx.sandbox.name, note: await note(sctx, instance), noBrowser, log, ensure })
        },
      })
    },
    commands,
    preflight: (ctx) => {
      if (ctx.registry.network && !ctx.registry.network.relend) {
        throw new Error(`browse needs a network that carries what machines lend: [ssh] enabled = true, not ${ctx.registry.network.kind}`)
      }
    },
    // After the profile's own layer, so that adding browse rebuilds nothing else.
    image: () => [
      {
        id: "browse",
        order: 95,
        commands: [`RUN curl -fsSL ${INSTALLER} | OPENCODE_BROWSER_HOME=/opt/browse bash -s -- --no-setup${version ? ` --version ${version}` : ""} && chmod -R a+rX /opt/browse && /opt/browse/bin/browse version`],
      },
    ],
    guest: (ctx) => ({
      env: { SBX_BROWSE_VERSION: version, SBX_BROWSE_OWNER: ctx.sandbox.owner ? account(ctx.sandbox.owner) : "" },
      files: [{ path: "/run/sbx/browse/browse.py", content: wrapper, mode: "755" }],
      steps: [
        { kind: "boot", order: 28, name: "browse", script: boot },
        { kind: "off", name: "browse", script: off },
      ],
    }),
    info: async (ctx) => {
      if (rule === "off") return []
      const { name } = ctx.sandbox
      if (!wanted(ctx)) return [`browse: your browser isn't lent to ${name}, ${lendChoice(ctx.profile.name, name) === false ? "as you said" : `which is ${ctx.sandbox.owner}'s`} (sbx browse attach ${name})`]
      if (!setUp()) return [`browse: agents in ${name} can use your browser once this machine has it set up (sbx browse setup)`]
      const todo = await noBrowser()
      if (todo) return [`browse: ${where()} is lent to ${name}, but no browser is connected to it right now (${todo})`]
      return [`browse: your browser is lent to ${name} (${where()})`]
    },
    removed: (ctx) => setLendChoice(ctx.profile.name, ctx.sandbox.name, undefined),
    doctor: async (): Promise<Finding[]> => {
      if (!command()) return [{ level: "info", label: "browse isn't set up on this machine; needed only to lend sandboxes your browser (sbx browse setup)" }]
      const found = relay()
      if (!found) return [{ level: "fix", label: `browse context ${context}`, fix: `sbx browse setup (or: sbx browse context add ${context})` }]
      const connected = (await running(found)) ? await browsers(found) : undefined
      if (connected === undefined) return [{ level: "info", label: `browse (${where()}): the relay isn't running; it starts when a sandbox uses it` }]
      // Not something to fix before the profile can be used: a browser is lent only while it is open.
      if (!connected.length) return [{ level: "info", label: `browse (${where()}): no browser connected right now, so sandboxes get none (${missing(found)})` }]
      return [{ level: "ok", label: `browse (${where()}): ${connected.map((b) => b.name).join(", ")}` }]
    },
  }
}
