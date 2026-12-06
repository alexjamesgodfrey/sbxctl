/**
 * `sbx config setup`: setting up sbx's configuration by answering questions, for a person at a
 * terminal (the install script starts it). It adds nothing of its own: each answer becomes an sbx
 * command (`config import`, `profile set`, `profile default`, `doctor`), run as a subprocess, so
 * an agent does the same by running those (see src/skill/guide.md). Without a terminal it fails
 * and says so.
 */
import { spawnSync } from "node:child_process"
import { existsSync, readdirSync, readFileSync, readSync } from "node:fs"
import { homedir } from "node:os"
import { join, resolve } from "node:path"
import { parse, stringify } from "smol-toml"
import { CONFIG_DIR } from "./core/host.ts"
import { selfCommand } from "./core/self.ts"
import { layered, renamed } from "./core/toml.ts"

type Section = Record<string, any>
const isTable = (v: unknown): v is Section => typeof v === "object" && v !== null && !Array.isArray(v)

const home = () => process.env.HOME || homedir()
const out = (text = "") => process.stderr.write(`${text}\n`)
const bold = (text: string) => (process.stderr.isTTY ? `\x1b[1m${text}\x1b[0m` : text)
const dim = (text: string) => (process.stderr.isTTY ? `\x1b[2m${text}\x1b[0m` : text)

/** This sbx, as a subprocess. `show`: its output goes to the terminal. */
const sbx = (args: string[], options: { input?: string; show?: boolean } = {}) => {
  const [exe, ...prefix] = selfCommand()
  const r = spawnSync(exe!, [...prefix, ...args], {
    encoding: "utf8",
    ...(options.input !== undefined ? { input: options.input } : {}),
    stdio: options.show ? ["ignore", "inherit", "inherit"] : ["pipe", "pipe", "pipe"],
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

/** The profiles of the `aws` CLI on this machine. */
const awsProfiles = (): string[] => {
  const names = new Set<string>()
  const read = (file: string, re: RegExp) => {
    if (!existsSync(file)) return
    for (const m of readFileSync(file, "utf8").matchAll(re)) names.add(m[1]!.trim())
  }
  read(process.env.AWS_CONFIG_FILE || join(home(), ".aws", "config"), /^\s*\[(?:profile\s+)?([^\]]+)\]/gm)
  read(process.env.AWS_SHARED_CREDENTIALS_FILE || join(home(), ".aws", "credentials"), /^\s*\[([^\]]+)\]/gm)
  names.delete("sso-session")
  return [...names].filter((n) => !n.startsWith("sso-session ")).sort((a, b) => (a === "default" ? -1 : b === "default" ? 1 : a.localeCompare(b)))
}

/** The profiles in ~/.modal.toml. */
const modalProfiles = (): string[] => {
  const file = join(home(), ".modal.toml")
  if (!existsSync(file)) return []
  try {
    return Object.keys(parse(readFileSync(file, "utf8")))
  } catch {
    return []
  }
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

/** The private ssh keys in ~/.ssh (those with a .pub beside them), as ~/.ssh/NAME. */
const sshKeys = (): string[] => {
  const dir = join(home(), ".ssh")
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter((f) => !f.endsWith(".pub") && existsSync(join(dir, `${f}.pub`)))
    .sort()
    .map((f) => `~/.ssh/${f}`)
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
        `\`${prog} config import FILE\`, \`${prog} profile set NAME SECTION.KEY VALUE\`, \`${prog} profile default NAME\` and \`${prog} doctor\`\n`,
    )
    return 1
  }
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
        ["A configuration a teammate gave you (a file)", "A new profile of your own (Modal, exe.dev or AWS Nitro on EKS)", "Nothing more"],
        added.length ? 2 : 0,
      )
      if (what.startsWith("Nothing")) break
      const names = what.startsWith("A configuration") ? await fromFile() : await ownProfile()
      for (const name of names) {
        await credentials(name)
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

  /** A profile of the person's own on Modal, exe.dev or AWS Nitro, reached over ssh. */
  async function ownProfile(): Promise<string[]> {
    out()
    const provider = await choose("Where should its sandboxes run?", ["Modal", "exe.dev", "AWS Nitro Sandboxes (on an EKS cluster)"], 0)
    let name = ""
    for (;;) {
      name = await ask("Its name (lowercase letters, digits and dashes):")
      if (/^[a-z0-9][a-z0-9-]{0,19}$/.test(name)) break
    }
    let section: Section
    let kind: string
    if (provider === "Modal") {
      kind = "modal"
      const modal = modalProfiles()
      if (!modal.length) out(dim("No ~/.modal.toml yet: `modal token new --profile NAME` makes one."))
      const profile = modal.length ? await choose("Which Modal profile (in ~/.modal.toml) is its account?", modal, 0, true) : await ask("Its Modal profile:", name)
      section = { profile, environment: await ask("Modal environment:", "main") }
    } else if (provider === "exe.dev") {
      kind = "exe"
      const keys = sshKeys()
      out(dim("sbx reaches exe.dev with an ssh key of your exe.dev account. A new one: `ssh-keygen -t ed25519 -N \"\" -f ~/.ssh/exe_dev_sbx`, then add ~/.ssh/exe_dev_sbx.pub to the account (exe.dev, Security)."))
      const fallback = Math.max(0, keys.indexOf("~/.ssh/exe_dev_sbx"))
      const key = keys.length ? await choose("Which key? (or type its path)", keys, fallback, true) : await ask("The private key file:", "~/.ssh/exe_dev_sbx")
      section = { ssh_key: key }
    } else {
      kind = "nitro"
      out(dim("AWS Nitro Sandboxes run on an EKS cluster that is set up once for them (infra/nitro in sbxctl's repo); doctor says whether it is there."))
      const region = await ask("Its AWS region:", "us-west-2")
      const profiles = awsProfiles()
      const fallback = process.env.AWS_PROFILE || (profiles.includes("default") ? "default" : profiles[0] ?? "")
      const awsProfile = profiles.length ? await choose("Which AWS profile reaches that account? (or type another)", profiles, Math.max(0, profiles.indexOf(fallback)), true) : await ask("The AWS profile (Enter for your default sign-in):", "")
      section = { region, ...(awsProfile && awsProfile !== "default" ? { aws_profile: awsProfile } : {}) }
    }
    const repo = await ask("Its repo, for `sbx up NAME` without --repo (owner/name, Enter for none):")
    const toml = stringify({ profiles: { [name]: { [kind]: section, ssh: { enabled: true }, ...(repo ? { sandbox: { repo } } : {}) } } })
    out(dim(`$ ${prog} config import - ${dim(`(a profile on ${provider}, over ssh)`)}`))
    const r = sbx(["config", "import", "-", "--json"], { input: toml })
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
      out(`sbx reads ${reads.join(" and ")} with your own AWS sign-in.`)
      const profiles = awsProfiles()
      const current = secrets.profile || process.env.AWS_PROFILE || (profiles.includes("default") ? "default" : profiles[0] ?? "")
      let chosen: string
      if (profiles.length) chosen = await choose("Which AWS profile do you sign in with? (or type another)", profiles, Math.max(0, profiles.indexOf(current)), true)
      else {
        out(dim("There is no ~/.aws/config yet: `aws configure sso` makes a profile."))
        chosen = await ask("The AWS profile to use (Enter for your default sign-in):", "")
      }
      if (chosen && chosen !== "default" && chosen !== secrets.profile) set(name, "secrets.profile", chosen)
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
