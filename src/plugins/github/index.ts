/**
 * GitHub, without a token in the sandbox. Two ways:
 *
 * - One token for the profile (the default): the provider replaces the Authorization header on
 *   HTTPS requests to GitHub's hosts with a token it holds as a secret. `git` and `gh` work with
 *   no credential helper; `GH_TOKEN` inside is a placeholder.
 *
 * - Each person as themselves (`perPerson`): everyone who works in a sandbox acts on GitHub with
 *   their own token, the one `gh auth token` gives on their machine. Inside, each person's
 *   account has a placeholder of its own (`sbx-gh-<account>`), and the edge sidecar (plugins/aws)
 *   swaps it for that person's token on the way out. What the sandbox itself runs (its agents,
 *   T3, Rex) acts as the person who made the sandbox. A person's token is kept as a provider
 *   secret so that it is there at every wake, and given to the running edge when they connect.
 *   Everyone who can use the provider account could read those secrets, as they could any other.
 *   With a control plane (core/served.ts) only it can: a person's machine hands their token to
 *   it (`bring`), and the control plane's sbx takes it from the secret, never from a machine.
 */
import { createHash } from "node:crypto"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { readStdinText } from "../../core/context.ts"
import { STATE_DIR, sq } from "../../core/host.ts"
import { self } from "../../core/self.ts"
import { served } from "../../core/served.ts"
import type { Finding, ProfileContext, SandboxPlugin } from "../../core/plugin.ts"
import { account } from "../../core/shared.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }

/** Stand-ins for what the plugin asks this machine and GitHub (tests). */
export interface GithubOverrides {
  readonly token?: () => string
  readonly login?: (token: string) => Promise<string>
}

export interface GithubOptions {
  /** The provider secret holding GITHUB_TOKEN and GITHUB_BASIC (`sbx secret github`). */
  readonly secret?: string
  /** Each person acts as themselves (needs the aws plugin's edge sidecar). */
  readonly perPerson?: boolean
}

/** GitHub's hosts, as the edge routes them: these domains and their subdomains. */
const DOMAINS = ["github.com", "githubusercontent.com"]
/** The ones programs that skip the name service (gh, a Go binary) need in /etc/hosts. */
const HOSTS = ["github.com", "api.github.com", "uploads.github.com", "codeload.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com"]

/** The provider secret holding one person's token. */
export const personSecret = (person: string) => `sbx-github-${person}`
const envName = (person: string) => person.toUpperCase().replace(/[^A-Z0-9]/g, "_")

/** This machine's GitHub token: gh's, else GH_TOKEN or GITHUB_TOKEN. Never printed. */
const localToken = (): string => {
  const gh = spawnSync("gh", ["auth", "token"], { encoding: "utf8", timeout: 20_000 })
  if (gh.status === 0 && gh.stdout.trim()) return gh.stdout.trim()
  return (process.env.GH_TOKEN || process.env.GITHUB_TOKEN || "").trim()
}

const loginOf = async (token: string) => {
  const user = await fetch("https://api.github.com/user", { headers: { Authorization: `Bearer ${token}`, "User-Agent": "sbxctl" }, signal: AbortSignal.timeout(15_000) })
  if (!user.ok) throw new Error(`GitHub refused this machine's token (HTTP ${user.status}); \`gh auth login\` again`)
  return ((await user.json()) as { login: string }).login
}

export const github = (options: GithubOptions = {}, overrides: GithubOverrides = {}): SandboxPlugin => {
  const secret = options.secret ?? "sbx-github"
  const tokenHere = overrides.token ?? localToken
  const login = overrides.login ?? loginOf
  if (!options.perPerson) {
    return {
      id: "github",
      kind: "credential",
      requires: ["egress.headerInjection", "secrets"],
      register: (ctx) => {
        ctx.registry.githubToken = async () => {
          if (!(await ctx.provider.hasSecret(secret).catch(() => false))) return null
          const readP = ctx.provider.readSecret(secret).then((kept) => kept.GITHUB_TOKEN ?? null, () => null)
          return Promise.race([readP, new Promise<null>((r) => setTimeout(() => r(null), 250))])
        }
      },
      doctor: async (ctx): Promise<Finding[]> =>
        (await ctx.provider.hasSecret(secret))
          ? [{ level: "ok", label: "GitHub token" }]
          : [{ level: "fix", label: "GitHub token", fix: `sbx secret github ${ctx.profile.flags}   (token on stdin, or --from-profile OTHER)` }],
      commands: [
        {
          name: "secret github",
          summary: "store your GitHub token (on stdin, or --from-profile P to copy another profile's)",
          options: { "from-profile": { type: "string", description: "copy the token another profile already has" } },
          run: async (ctx, { values }) => {
            let token: string
            const from = values["from-profile"]
            if (typeof from === "string") {
              const out = await self(["-p", from, "_export-secret", secret])
              if (out.code !== 0) throw new Error(`could not read the token from profile ${from}: ${out.stderr.trim().slice(-300)}`)
              token = (JSON.parse(out.stdout) as Record<string, string>).GITHUB_TOKEN ?? ""
            } else {
              token = (await readStdinText()).trim()
            }
            if (!token) throw new Error("no token given")
            const login = await loginOf(token)
            // git over HTTPS wants Basic user:token; the API and raw content take the token directly.
            await ctx.provider.putSecret(secret, { GITHUB_TOKEN: token, GITHUB_BASIC: Buffer.from(`${login}:${token}`).toString("base64"), GITHUB_LOGIN: login })
            ctx.say(`stored the token of ${login} as ${ctx.provider.description} secret ${secret}`)
          },
        },
      ],
      sandbox: () => ({
        env: { GH_TOKEN: "sbx-placeholder" },
        egress: [
          { domain: "github.com", secret, headers: { Authorization: "Basic $GITHUB_BASIC" } },
          { domain: "api.github.com", secret, headers: { Authorization: "Bearer $GITHUB_TOKEN" } },
          { domain: "uploads.github.com", secret, headers: { Authorization: "Bearer $GITHUB_TOKEN" } },
          { domain: "raw.githubusercontent.com", secret, headers: { Authorization: "Bearer $GITHUB_TOKEN" } },
        ],
      }),
    }
  }

  const me = account()
  /** This machine's token as it was last stored, by its hash: stored again only when it changed. */
  const storedPath = (ctx: ProfileContext, me: string) => join(STATE_DIR, "github", `${ctx.profile.base}-${ctx.provider.name}-${envName(me)}.json`)
  const mines = new Map<string, Promise<{ token: string; login: string } | null>>()
  const attachedByReg = new WeakMap<object, Set<string>>()
  const attachedOf = (reg: object): Set<string> => {
    let set = attachedByReg.get(reg)
    if (!set) {
      set = new Set<string>()
      attachedByReg.set(reg, set)
    }
    return set
  }
  /** As the control plane's sbx: the token of the person it acts for, as their machine left it. */
  const keptMine = async (ctx: ProfileContext): Promise<{ token: string; login: string } | null> => {
    const me = account()
    if (!(await ctx.provider.hasSecret(personSecret(me)))) return null
    const kept = await ctx.provider.readSecret(personSecret(me))
    const token = kept[`SBX_GH_TOKEN_${envName(me)}`]
    return token ? { token, login: kept[`SBX_GH_LOGIN_${envName(me)}`] ?? "x-access-token" } : null
  }
  /** This person's token, stored as their provider secret when that is new or changed. */
  const storeMine = (ctx: ProfileContext, needToken = false) => {
    // Nothing of the machine a control plane runs on is anyone's: their own machine stored it.
    if (served()) return Promise.resolve(null)
    const me = account()
    const path = storedPath(ctx, me)
    const readKnown = (): { hash?: string; login?: string; checkedAt?: number } | undefined => {
      if (!existsSync(path)) return undefined
      try {
        return JSON.parse(readFileSync(path, "utf8")) as { hash?: string; login?: string; checkedAt?: number }
      } catch {
        return undefined
      }
    }
    if (
      !needToken &&
      !overrides.token &&
      !process.env.GH_TOKEN &&
      !process.env.GITHUB_TOKEN &&
      process.env.SBX_GITHUB_REFRESH !== "1"
    ) {
      const known = readKnown()
      if (known?.hash && known.login && typeof known.checkedAt === "number" && Date.now() - known.checkedAt < 15 * 60_000) {
        return Promise.resolve({ token: "", login: known.login })
      }
    }
    const cacheKey = `${ctx.provider.name}\0${ctx.provider.app}\0${me}\0${needToken ? "1" : "0"}`
    let pending = mines.get(cacheKey)
    if (!pending) {
      pending = (async () => {
        const token = tokenHere()
        if (!token) {
          ctx.say("warning: no GitHub token on this machine (`gh auth login`), so you can't act on GitHub in sandboxes")
          return null
        }
        const hash = createHash("sha256").update(`${ctx.provider.name}\0${ctx.provider.app}\0${me}:${token}`).digest("hex")
        const known = readKnown()
        const who = known?.hash === hash && known.login ? known.login : await login(token)
        if (known?.hash !== hash || !(await ctx.provider.hasSecret(personSecret(me)))) {
          await ctx.provider.putSecret(personSecret(me), { [`SBX_GH_TOKEN_${envName(me)}`]: token, [`SBX_GH_LOGIN_${envName(me)}`]: who })
          mkdirSync(join(STATE_DIR, "github"), { recursive: true, mode: 0o700 })
          writeFileSync(path, JSON.stringify({ hash, login: who, checkedAt: Date.now() }), { mode: 0o600 })
          ctx.say(`your GitHub token (${who}) is stored for sandboxes as ${ctx.provider.description} secret ${personSecret(me)}`)
        } else {
          mkdirSync(join(STATE_DIR, "github"), { recursive: true, mode: 0o700 })
          writeFileSync(path, JSON.stringify({ hash, login: who, checkedAt: Date.now() }), { mode: 0o600 })
        }
        return { token, login: who }
      })().then(
        (res) => {
          if (!res) mines.delete(cacheKey)
          return res
        },
        (err) => {
          mines.delete(cacheKey)
          throw err
        },
      )
      mines.set(cacheKey, pending)
    }
    return pending
  }

  return {
    id: "github",
    kind: "credential",
    requires: ["sidecars", "secrets"],
    register: (ctx) => {
      ctx.registry.edge.domains.push(...DOMAINS)
      ctx.registry.edge.hosts.push(...HOSTS)
      // Each person's token is theirs to keep, and nobody else's.
      ;(ctx.registry.personSecrets ??= []).push(personSecret)
      ctx.registry.githubToken = async (sandbox) => {
        const owner = account(sandbox.owner || account())
        if (!served()) return (process.env.GH_TOKEN || process.env.GITHUB_TOKEN || "").trim() || null
        const sec = personSecret(owner)
        if (!(await ctx.provider.hasSecret(sec).catch(() => false))) return null
        const key = `SBX_GH_TOKEN_${envName(owner)}`
        // Let readSecret continue warming secretCache in the background if cold; cap wait to 250ms.
        const readP = ctx.provider.readSecret(sec).then((kept) => kept[key] ?? null, () => null)
        return Promise.race([readP, new Promise<null>((r) => setTimeout(() => r(null), 250))])
      }
      // The tokens the edge starts with: the sandbox's maker's (what the sandbox itself runs acts
      // as them) and this person's. Others' are given to the running edge when they connect.
      ctx.registry.edge.secrets.push(async (sandbox, planning) => {
        const me = account()
        const stored = !planning ? await storeMine(ctx) : null
        const people = [...new Set([account(sandbox.owner || me), me])]
        const checks = await Promise.all(
          people.map(async (p) => {
            const sec = personSecret(p)
            const ok = planning || (p === me && Boolean(stored)) || (await ctx.provider.hasSecret(sec))
            return { p, sec, ok }
          }),
        )
        const attached = attachedOf(ctx.registry)
        const found: string[] = []
        for (const { p, sec, ok } of checks) {
          if (ok) {
            found.push(sec)
            if (!planning && p === me) attached.add(`${me}\0${sandbox.name}`)
          }
        }
        return found
      })
    },
    doctor: async (ctx): Promise<Finding[]> => {
      const me = account()
      if (served()) {
        return (await ctx.provider.hasSecret(personSecret(me)))
          ? [{ level: "ok", label: `your GitHub token (kept for ${me})` }]
          : [{ level: "fix", label: "your GitHub token", fix: "gh auth login on your machine, then `sbx up` a sandbox from it: your token is kept for the sandboxes you use" }]
      }
      const token = tokenHere()
      if (!token) return [{ level: "fix", label: "your GitHub token", fix: "gh auth login (sandboxes act on GitHub as you, with gh's token)" }]
      try {
        return [{ level: "ok", label: `your GitHub token (${await login(token)})` }]
      } catch (e) {
        return [{ level: "fix", label: "your GitHub token", fix: (e as Error).message }]
      }
    },
    sandbox: (ctx) => ({ env: { GH_TOKEN: `sbx-gh-${account(ctx.sandbox.owner || account())}` } }),
    guest: (ctx) => ({
      env: { SBX_GH_OWNER: account(ctx.sandbox.owner || account()) },
      files: [{ path: "/run/sbx/person.d/github.sh", content: person }],
      steps: [{ kind: "boot", order: 12, name: "github", script: boot }],
    }),
    // What a control plane needs of this person, from their machine: their token, kept as a secret.
    bring: async (ctx) => {
      await storeMine(ctx)
    },
    // Where the profile's credentials are: the running edge gets this person's token, in case it
    // started without it.
    admit: async (ctx, instance) => {
      const me = account()
      if (attachedOf(ctx.registry).delete(`${me}\0${ctx.sandbox.name}`)) return
      const found = served() ? await keptMine(ctx) : await storeMine(ctx, true)
      if (!found) return
      const directAdmit = (
        instance as typeof instance & {
          readonly admitEdgePerson?: (person: string, creds: { readonly token: string; readonly login: string }) => Promise<void>
        }
      ).admitEdgePerson
      if (directAdmit) {
        try {
          await directAdmit(me, { token: found.token, login: found.login })
          return
        } catch (cause) {
          ctx.say(`warning: couldn't give the edge your GitHub token: ${cause instanceof Error ? cause.message : String(cause)}`)
          return
        }
      }
      const r = await instance.sidecarExec("edge", `mkdir -p /run/edge/people && umask 077 && cat > /run/edge/people/${sq(me)}.json`, {
        stdin: JSON.stringify({ token: found.token, login: found.login }),
      })
      if (r.code !== 0) ctx.say(`warning: couldn't give the edge your GitHub token: ${r.stderr.trim().slice(-200)}`)
    },
  }
}
