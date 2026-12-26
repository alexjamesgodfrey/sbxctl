/**
 * `sbx config setup`: setting up sbx's configuration by answering questions, for a person at a
 * terminal (the install script starts it). It adds nothing of its own: each answer becomes an sbx
 * command (`config import`, `login`, `profile add`, `profile set`, `profile default`, `doctor`), run as a subprocess, so
 * an agent does the same by running those (see src/skill/guide.md). Without a terminal it fails
 * and says so.
 */
import { spawnSync } from "node:child_process"
import { existsSync, readFileSync, readSync } from "node:fs"
import { homedir } from "node:os"
import { join, resolve } from "node:path"
import { parse } from "smol-toml"
import { controlUrl, signedIn } from "./control/client.ts"
import { CONFIG_DIR } from "./core/host.ts"
import { awsProfiles, modalProfiles } from "./core/found.ts"
import { PROFILE_RE } from "./core/names.ts"
import { NEW_PROVIDERS } from "./core/new-profile.ts"
import { selfCommand } from "./core/self.ts"
import { layered, renamed } from "./core/toml.ts"

type Section = Record<string, any>
const isTable = (v: unknown): v is Section => typeof v === "object" && v !== null && !Array.isArray(v)

const home = () => process.env.HOME || homedir()
const out = (text = "") => process.stderr.write(`${text}\n`)
const bold = (text: string) => (process.stderr.isTTY ? `\x1b[1m${text}\x1b[0m` : text)
const dim = (text: string) => (process.stderr.isTTY ? `\x1b[2m${text}\x1b[0m` : text)

/**
 * This sbx, as a subprocess. `show`: its output goes to the terminal. `talk`: only what it says
 * (stderr) does, as it says it, and its stdout is kept (a sign-in prints where to sign in there).
 */
const sbx = (args: string[], options: { input?: string; show?: boolean; talk?: boolean } = {}) => {
  const [exe, ...prefix] = selfCommand()
  const r = spawnSync(exe!, [...prefix, ...args], {
    encoding: "utf8",
    ...(options.input !== undefined ? { input: options.input } : {}),
    stdio: options.show ? ["ignore", "inherit", "inherit"] : options.talk ? ["ignore", "pipe", "inherit"] : ["pipe", "pipe", "pipe"],
  })
  return { code: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" }
}

/** The last `sbx:` line of a failure, which says why. */
const why = (stderr: string) => stderr.trim().split("\n").filter(Boolean).at(-1)?.replace(/^\w+: /, "") ?? "it failed"

/** A path as typed or dropped into the terminal: quotes, `\ ` and `~` taken care of. */
const pathOf = (typed: string) => {
  let p = typed.trim()
  if ((p.startsWith("'") && p.endsWith("'")) || (p.startsWith('"') && p.endsWith('"'))) p = p.slice(1, -1)
  p = p.replace(/\\(.)/g, "$1")
  if (p === "~" || p.startsWith("~/")) p = join(home(), p.slice(1))
  return resolve(p)
}

/**
 * One line typed at the terminal, read with plain blocking reads: Bun's readline cannot watch
 * /dev/tty on macOS (kqueue refuses it), and that is stdin when the install script starts this.
 * Null at the end of input.
 */
const readLine = (): string | null => {
  const bytes: number[] = []
  const one = Buffer.alloc(1)
  for (;;) {
    let n: number
    try {
      n = readSync(0, one, 0, 1, null)
    } catch (cause) {
      if ((cause as { code?: string }).code === "EAGAIN") {
        Bun.sleepSync(20)
        continue
      }
      throw cause
    }
    if (n === 0) return bytes.length ? Buffer.from(bytes).toString("utf8") : null
    if (one[0] === 10) return Buffer.from(bytes).toString("utf8").replace(/\r$/, "")
    bytes.push(one[0]!)
  }
}

/** The person's config.toml as data, or empty. */
const mine = (): Section => {
  const file = join(CONFIG_DIR, "config.toml")
  if (!existsSync(file)) return {}
  try {
    return parse(readFileSync(file, "utf8")) as Section
  } catch {
    return {}
  }
}

/** The input ended (Ctrl-D) before the questions did. */
class Ended extends Error {}

export const runConfigSetup = async (prog: string, args: string[]): Promise<number> => {
  if (args.length) {
    process.stderr.write(`${prog}: config setup takes no arguments: it asks\n`)
    return 2
  }
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    process.stderr.write(
      `${prog}: config setup asks questions, so it is for a person at a terminal. Without one, the same is done with ` +
        `\`${prog} config import FILE\`, \`${prog} login URL\` (a person signs in), \`${prog} profile add NAME\`, \`${prog} config aws-profile NAME\`, \`${prog} profile set NAME SECTION.KEY VALUE\`, \`${prog} profile default NAME\` and \`${prog} doctor\`\n`,
    )
    return 1
  }
  // The AWS sign-in is the person's for every profile: asked once, however many profiles are added.
  let askedAws = false
  const ask = async (question: string, fallback = "") => {
    process.stderr.write(`${question}${fallback ? dim(` [${fallback}]`) : ""} `)
    const line = readLine()
    if (line === null) throw new Ended()
    return line.trim() || fallback
  }
  const yes = async (question: string, fallback: boolean) => {
    for (;;) {
      const a = (await ask(`${question} ${dim(fallback ? "(Y/n)" : "(y/N)")}`)).toLowerCase()
      if (!a) return fallback
      if (["y", "yes"].includes(a)) return true
      if (["n", "no"].includes(a)) return false
    }
  }
  /** One of `options` (by number, or as typed when `free`); the default is `fallback`. */
  const choose = async (question: string, options: string[], fallback: number, free = false): Promise<string> => {
    out(question)
    options.forEach((o, i) => out(`  ${i + 1}) ${o}`))
    for (;;) {
      const a = await ask(">", String(fallback + 1))
      const n = Number(a)
      if (Number.isInteger(n) && n >= 1 && n <= options.length) return options[n - 1]!
      if (free && a) return a
    }
  }

  try {
    out()
    out(bold("sbx: set up your configuration"))
    out(dim(`Every answer is an sbx command, shown as it runs. Your configuration is ${join(CONFIG_DIR, "config.toml")}.`))
    const start = mine()
    const startProfiles = isTable(start.profiles) ? Object.keys(start.profiles) : []
    if (startProfiles.length) out(`You have ${startProfiles.length === 1 ? "a profile" : "profiles"}: ${startProfiles.join(", ")}${start.default_profile ? `; the default is ${start.default_profile}` : ""}.`)

    const added: string[] = []
    for (;;) {
      out()
      const what = await choose(
        "What would you like to add?",
        [
          "A configuration a teammate gave you (a file)",
          "Your team's control plane (sign in at its address)",
          `A new profile of your own (${NEW_PROVIDERS.map((p) => p.label).join(", ")})`,
          "Nothing more",
        ],
        added.length ? 3 : 0,
      )
      if (what.startsWith("Nothing")) break
      // A control plane's profiles need nothing of the provider on this machine: no credentials to ask about.
      const remote = what.startsWith("Your team's")
      const names = what.startsWith("A configuration") ? await fromFile() : remote ? await controlPlane() : await ownProfile()
      for (const name of names) {
        if (!remote) await credentials(name)
        if (!added.includes(name)) added.push(name)
      }
      if (names.length) await makeDefault(names[0]!)
    }

    const now = mine()
    const target = typeof now.default_profile === "string" ? now.default_profile : added[0]
    if (target) {
      out()
      out(bold(`Checking ${target}: ${prog} doctor -p ${target}`))
      sbx(["doctor", "-p", target], { show: true })
    }
    out()
    out(bold("Next"))
    out(`  ${prog} ls                 every sandbox`)
    out(`  ${prog} up NAME            make one, or wake it${target ? ` (in ${target}; -p PROFILE for another)` : ""}`)
    out(`  ${prog} tui                all of it on one screen`)
    out(`  ${prog} config setup       this again, to add more`)
    return 0
  } catch (cause) {
    if (!(cause instanceof Ended)) throw cause
    out()
    out("Stopped. What was answered is done; `" + prog + " config setup` again carries on.")
    return 1
  }

  /** `config import` of a file the person names. The profiles it added. */
  async function fromFile(): Promise<string[]> {
    out()
    out(dim("Drag the file into this window, or type its path."))
    let file = ""
    for (;;) {
      file = pathOf(await ask("The file:"))
      if (existsSync(file)) break
      out(`There is no file ${file}.`)
    }
    let given: Section
    try {
      given = parse(readFileSync(file, "utf8")) as Section
    } catch (cause) {
      out(`That is not a configuration: ${String((cause as Error).message).split("\n")[0]}`)
      return []
    }
    const args = ["config", "import", file, "--json"]
    // A repo's own config that does not name its repo: which one it is.
    const profiles = isTable(given.profiles) ? Object.keys(given.profiles) : []
    const named = profiles.some((p) => isTable(given.profiles[p]?.sandbox) && given.profiles[p].sandbox.repo)
    if ("sbxctl" in given && !named) {
      out(`It is a repo's own sandbox config, and it does not say which repo.`)
      const repo = await ask("Which GitHub repo is it from? (owner/name, Enter for none)")
      if (repo) args.push("--repo", repo)
    }
    const yours = isTable(mine().profiles) ? Object.keys(mine().profiles) : []
    const there = profiles.filter((p) => yours.includes(p))
    if (there.length) {
      if (!(await yes(`You have ${there.join(" and ")} already. Put the one in this file in its place?`, false))) return []
      args.push("--replace")
    }
    out(dim(`$ ${prog} ${args.filter((a) => a !== "--json").join(" ")}`))
    const r = sbx(args)
    if (r.code !== 0) {
      out(`Not added: ${why(r.stderr)}`)
      return []
    }
    const result = JSON.parse(r.stdout) as { profiles: string[]; repo: string | null; notes: string[] }
    out(`Added ${result.profiles.join(", ")}.`)
    for (const note of result.notes) out(dim(`  ${note}`))
    return result.profiles
  }

  /** `login` to a control plane at the address the person gives. The profiles it handed over. */
  async function controlPlane(): Promise<string[]> {
    out()
    out(dim("The address your team gave you, such as https://sbx.example.com. You sign in to it in your browser."))
    let url = ""
    for (;;) {
      const typed = await ask("Its address:")
      if (!typed) return []
      try {
        url = controlUrl(/^[a-z][a-z0-9+.-]*:\/\//i.test(typed) ? typed : `https://${typed}`)
        break
      } catch (cause) {
        out(why(String((cause as Error).message)))
      }
    }
    const result = signIn([url])
    if (!result) return []
    if (!result.profiles.length) {
      out(`${url} handed over no profiles. A configuration that names it (\`[control] url\`) uses it: add that file.`)
      return []
    }
    out(`Its profiles are yours to use from this machine: ${result.profiles.join(", ")}. They need no credentials of yours.`)
    if (result.profiles.length === 1) return result.profiles
    const first = await choose("Which of them do you use most?", result.profiles, 0)
    return [first, ...result.profiles.filter((p) => p !== first)]
  }

  /** `login` with `args` (a URL, or -p PROFILE), its sign-in shown as it happens. What it printed, or null. */
  function signIn(args: string[]): { profiles: string[] } | null {
    out(dim(`$ ${prog} login ${args.join(" ")}`))
    const r = sbx(["login", ...args, "--json"], { talk: true })
    if (r.code !== 0) {
      out(`Not signed in. \`${prog} login ${args.join(" ")}\` tries again.`)
      return null
    }
    try {
      const done = JSON.parse(r.stdout) as { profiles?: string[] }
      return { profiles: Array.isArray(done.profiles) ? done.profiles : [] }
    } catch {
      return { profiles: [] }
    }
  }

  /** A profile of the person's own: `profile add`, with the answers to what its provider needs. */
  async function ownProfile(): Promise<string[]> {
    out()
    const labels = NEW_PROVIDERS.map((p) => `${p.label}: ${p.about}`)
    const provider = NEW_PROVIDERS[labels.indexOf(await choose("Where should its sandboxes run?", labels, 0))]!
    const taken = isTable(mine().profiles) ? Object.keys(mine().profiles) : []
    let name = ""
    for (;;) {
      name = await ask("Its name (lowercase letters, digits and dashes, starting with a letter):")
      if (taken.includes(name)) out(`You have ${name} already.`)
      else if (PROFILE_RE.test(name)) break
    }
    const args = ["profile", "add", name, "--provider", provider.id]
    for (const field of provider.fields) {
      const said = field.yours?.()
      if (said) {
        out(dim(`${field.label}: ${said}, the one you named for every profile.`))
        continue
      }
      const found = field.found()
      out(dim(field.hint))
      const value = found.length ? await choose(`${field.label}? (or type another)`, found, 0, true) : await ask(`${field.label}:`, field.fallback ?? "")
      if (value) args.push(`--${field.flag}`, value)
    }
    const repo = await ask("Its repo, for `sbx up NAME` without --repo (owner/name, Enter for none):")
    if (repo) args.push("--repo", repo)
    out(dim(`$ ${prog} ${args.join(" ")}`))
    const r = sbx([...args, "--json"])
    if (r.code !== 0) {
      out(`Not added: ${why(r.stderr)}`)
      return []
    }
    out(`Added ${name}.`)
    return [name]
  }

  /** Where the profile's provider credentials are, and the person's own sign-in to read them. */
  async function credentials(name: string) {
    const file = mine()
    const raw: Section = renamed(isTable(file.defaults) ? { ...file.defaults, ...file.profiles?.[name] } : (file.profiles?.[name] ?? {}))
    const sections = layered(file, name)
    const provider: string | undefined = raw.provider ?? ["modal", "exe", "nitro"].find((p) => isTable(raw[p]))
    const providerName = provider === "exe" ? "exe.dev" : provider === "nitro" ? "AWS Nitro" : "Modal"
    const secret: string = (provider && sections[provider]?.secret) || ""
    const secrets = sections.secrets ?? {}
    const stateAws = sections.state?.provider === "aws"
    out()
    // Through a control plane, the person signs in to it and needs nothing of the provider.
    const control: string = typeof sections.control?.url === "string" ? sections.control.url : ""
    if (control) {
      let kept: ReturnType<typeof signedIn> = null
      try {
        kept = signedIn(control)
      } catch {}
      if (kept && (!kept.expiresAt || kept.renews || kept.expiresAt * 1000 > Date.now())) {
        out(`${name} is used through the control plane at ${control}, and this machine is signed in to it${kept.email ? ` as ${kept.email}` : ""}.`)
        return
      }
      out(`${name} is used through the control plane at ${control}: you sign in to it, and need nothing of its provider.`)
      if (await yes("Sign in now?", true)) signIn([control])
      else out(dim(`\`${prog} login ${control}\` signs in when you want to.`))
      return
    }
    if (secret && secrets.provider === "1password") {
      out(`${name}'s ${providerName} token is kept in 1Password${secrets.vault ? ` (vault ${secrets.vault})` : ""}: sbx reads it with your own 1Password sign-in, and 1Password asks you to approve.`)
      const account = await ask("Which 1Password account? (Enter for your only or default one)", secrets.account || "")
      if (account && account !== secrets.account) set(name, "secrets.account", account)
      return
    }
    if (secret || stateAws) {
      const reads = [
        ...(secret ? [`${name}'s ${providerName} token (the secret ${secret} in AWS Secrets Manager, ${secrets.region})`] : []),
        ...(stateAws ? [`its list of sandboxes (the DynamoDB table ${sections.state?.table})`] : []),
      ]
      // The profile's own, if it names one; else the one the person says once for every profile.
      const yours: string = typeof file.aws_profile === "string" ? file.aws_profile : ""
      if (secrets.profile) {
        out(`sbx reads ${reads.join(" and ")} with your own AWS sign-in, which ${name} names itself: the AWS profile ${secrets.profile}.`)
        return
      }
      if (askedAws) {
        out(`sbx reads ${reads.join(" and ")} with your own AWS sign-in${yours ? `, the AWS profile ${yours}` : ""}.`)
        return
      }
      askedAws = true
      out(`sbx reads ${reads.join(" and ")} with your own AWS sign-in.`)
      const profiles = awsProfiles()
      const current = yours || process.env.AWS_PROFILE || (profiles.includes("default") ? "default" : profiles[0] ?? "")
      let chosen: string
      if (profiles.length) chosen = await choose("Which AWS profile do you sign in with, for every profile? (or type another)", profiles, Math.max(0, profiles.indexOf(current)), true)
      else {
        out(dim("There is no ~/.aws/config yet: `aws configure sso` makes a profile."))
        chosen = await ask("The AWS profile to use (Enter for your default sign-in):", "")
      }
      const wanted = chosen === "default" ? "" : chosen
      if (wanted !== yours) {
        const args = wanted ? ["config", "aws-profile", wanted] : ["config", "aws-profile", "--unset"]
        out(dim(`$ ${prog} ${args.join(" ")}`))
        const r = sbx(args)
        if (r.code !== 0) out(`Not set: ${why(r.stderr)}`)
      }
      out(dim(`Sign in to it when it asks, with \`aws sso login --profile ${chosen || "default"}\`.`))
      return
    }
    if (provider === "modal" && sections.modal?.profile) {
      const has = modalProfiles().includes(sections.modal.profile)
      out(`${name} uses the Modal profile ${sections.modal.profile} in ~/.modal.toml${has ? "." : `, which is not there yet: \`modal token new --profile ${sections.modal.profile}\` makes it.`}`)
    }
  }

  function set(name: string, key: string, value: string) {
    out(dim(`$ ${prog} profile set ${name} ${key} ${value}`))
    const r = sbx(["profile", "set", name, key, value])
    if (r.code !== 0) out(`Not set: ${why(r.stderr)}`)
  }

  async function makeDefault(name: string) {
    const current = mine().default_profile
    if (current === name) return
    if (current && !(await yes(`Make ${name} your default profile, the one sbx uses without -p? (now: ${current})`, false))) return
    out(dim(`$ ${prog} profile default ${name}`))
    const r = sbx(["profile", "default", name])
    if (r.code !== 0) out(`Not set: ${why(r.stderr)}`)
    else out(`${name} is your default profile.`)
  }
}
