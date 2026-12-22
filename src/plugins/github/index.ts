/**
 * GitHub, without a token in the sandbox. Two ways:
 *
 * - One token for the profile (the default): the provider replaces the Authorization header on
 *   HTTPS requests to GitHub's hosts with a token it holds as a secret. `git` and `gh` work with
 *   no credential helper; `GH_TOKEN` inside is a placeholder.
 *
 * - Each person as themselves (`perPerson`): each person's sandboxes act on GitHub with their own
 *   token, the one `gh auth token` gives on their machine. A sandbox acts as its maker only:
 *   everyone in it has sudo, so nothing tells people apart there, and a visitor's token would be
 *   the maker's agents' to use. Inside, each account has a placeholder of its own
 *   (`sbx-gh-<account>`); the edge sidecar (plugins/aws) swaps the maker's for their token on the
 *   way out and refuses anyone else's, saying to use a sandbox of their own. The maker's token is
 *   kept as their provider secret so that it is there at every wake. Everyone who can use the
 *   provider account could read those secrets, as they could any other.
 *   With a control plane (core/served.ts) only it can: a person's machine hands their token to
 *   it (`bring`), and the control plane's sbx takes it from the secret, never from a machine.
 *
 *   With the one store of sandbox secrets (`[sandbox_secrets] store`, secrets/store.ts), a
 *   person's token is a fine-grained personal access token they make for this and keep with
 *   `sbx github token --stdin`: limited to the repos and permissions they choose, and running
 *   out on a date. It is kept in the store only, never with a provider, and nothing of their
 *   machine is read (`gh auth token` is not taken). The edge fetches the maker's from the control
 *   plane when it starts, and `sbx doctor` says when it runs out.
 *
 *   With an identity broker (`broker`), no token is kept at all: each person links their GitHub
 *   account at the broker once, and the edge trades the sandbox's identity from the control plane
 *   there (RFC 8693, `resource`) for its maker's GitHub token, kept in memory and got again before
 *   it runs out (an EdgeExchange with `basicUser`, so git's Basic auth is rebuilt with it). The
 *   placeholders and git's setup inside are the same.
 */
import { createHash } from "node:crypto"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { readStdinText } from "../../core/context.ts"
import { STATE_DIR } from "../../core/host.ts"
import { self } from "../../core/self.ts"
import { served } from "../../core/served.ts"
import { secretOf, type Finding, type ProfileContext, type SandboxPlugin } from "../../core/plugin.ts"
import { account } from "../../core/shared.ts"
import { EXPIRES_KEY } from "../../secrets/store.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }

/** Stand-ins for what the plugin asks this machine and GitHub (tests). */
export interface GithubOverrides {
  readonly token?: () => string
  readonly login?: (token: string) => Promise<string>
  /** Whose a token is, and when it runs out (GitHub's github-authentication-token-expiration). */
  readonly about?: (token: string) => Promise<{ readonly login: string; readonly expires?: string }>
  /** The time now, in ms (tests). */
  readonly now?: () => number
}

export interface GithubOptions {
  /** The provider secret holding GITHUB_TOKEN and GITHUB_BASIC (`sbx secret github`). */
  readonly secret?: string
  /** Each person acts as themselves (needs the aws plugin's edge sidecar). */
  readonly perPerson?: boolean
  /** Each person acts as themselves with the token an identity broker gives for them: no token is
   * kept anywhere by sbx. The edge trades the sandbox's identity (from the control plane) at the
   * broker's RFC 8693 token endpoint for its maker's GitHub token. Implies `perPerson`. */
  readonly broker?: GithubBroker
}

/** An identity broker that gives each person's GitHub token for a sandbox's identity. */
export interface GithubBroker {
  /** Its RFC 8693 token endpoint (https). */
  readonly tokenEndpoint: string
  /** The `aud` it expects of the sandbox identity token: who it says it is. */
  readonly audience: string
  /** The `resource` it gives GitHub's tokens for. Default "github". */
  readonly resource?: string
}

/** GitHub's hosts, as the edge routes them: these domains and their subdomains. */
const DOMAINS = ["github.com", "githubusercontent.com"]
/** The ones programs that skip the name service (gh, a Go binary) need in /etc/hosts. */
const HOSTS = ["github.com", "api.github.com", "uploads.github.com", "codeload.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com"]

/** The provider secret holding one person's token. */
export const personSecret = (person: string) => `sbx-github-${person}`
/** A person as their secret's keys name them (`SBX_GH_TOKEN_<this>`): `sbx team merge` renames them. */
export const envName = (person: string) => person.toUpperCase().replace(/[^A-Z0-9]/g, "_")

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

/** Whose a token is and when it runs out, as GitHub says. */
const aboutToken = async (token: string): Promise<{ login: string; expires?: string }> => {
  const user = await fetch("https://api.github.com/user", { headers: { Authorization: `Bearer ${token}`, "User-Agent": "sbxctl", "X-GitHub-Api-Version": "2022-11-28" }, signal: AbortSignal.timeout(15_000) })
  if (!user.ok) throw new Error(`GitHub refused this token (HTTP ${user.status}): make sure it was copied whole, has not run out, and has been approved by the organization if it asks for that`)
  const login = ((await user.json()) as { login: string }).login
  // "2027-03-17 00:00:00 UTC", or none for a token that never runs out.
  const said = user.headers.get("github-authentication-token-expiration")
  const at = said ? Date.parse(said.replace(" UTC", "Z").replace(" ", "T")) : NaN
  return { login, ...(Number.isFinite(at) ? { expires: new Date(at).toISOString() } : {}) }
}

/** How to make what sandboxes take, for a person who gave something else. */
export const FINE_GRAINED_HOWTO =
  "make a fine-grained personal access token at https://github.com/settings/personal-access-tokens/new: " +
  "Resource owner, the organization whose repos you work on (or yourself); " +
  "Repository access, all of its repositories or only the ones you choose; " +
  "Repository permissions, Contents, Pull requests and Issues: Read and write, Workflows: Read and write if you change .github/workflows, Metadata: Read (always on); " +
  "Expiration, a date (90 days, say). An organization may have to approve it. Then keep it: `sbx github token --stdin` with it on stdin (e.g. `pbpaste | sbx github token --stdin`)"

/** What a token is by how it begins: GitHub's prefixes. */
export const tokenKind = (token: string): "fine-grained" | "classic" | "oauth" | "app" | "unknown" =>
  token.startsWith("github_pat_") ? "fine-grained" : token.startsWith("ghp_") ? "classic" : token.startsWith("gho_") ? "oauth" : /^gh[usr]_/.test(token) ? "app" : "unknown"

/** Why a token is not one sandboxes take with the one store, or null when it is. */
export const notFineGrained = (token: string): string | null => {
  const kind = tokenKind(token)
  if (kind === "fine-grained") return null
  const what =
    kind === "classic" ? "a classic personal access token (ghp_), which reaches everything you can and may never run out"
    : kind === "oauth" ? "an OAuth token (gho_), what `gh auth token` gives: it reaches everything you can"
    : kind === "app" ? "a GitHub App's token, not yours"
    : "not a GitHub token sbx knows"
  return `that is ${what}. Sandboxes take a fine-grained personal access token only: ${FINE_GRAINED_HOWTO}`
}

const DAY_MS = 86_400_000
/** How long before a token runs out its person is told. */
export const WARN_DAYS = 14

/** For people: when a token runs out, from now. */
export const expiryLine = (expires: string | undefined, now: number): { readonly text: string; readonly soon: boolean; readonly gone: boolean } => {
  if (!expires) return { text: "it never runs out", soon: false, gone: false }
  const left = Date.parse(expires) - now
  const day = expires.slice(0, 10)
  if (!Number.isFinite(left)) return { text: `it runs out ${expires}`, soon: false, gone: false }
  if (left <= 0) return { text: `it ran out on ${day}`, soon: true, gone: true }
  const days = Math.floor(left / DAY_MS)
  return { text: `it runs out on ${day} (${days === 0 ? "within a day" : `in ${days} day${days === 1 ? "" : "s"}`})`, soon: days < WARN_DAYS, gone: false }
}

/** Where a broker is, for people: its token endpoint's origin. */
const brokerOrigin = (broker: GithubBroker) => {
  try {
    return new URL(broker.tokenEndpoint).origin
  } catch {
    return broker.tokenEndpoint
  }
}
const BROKER_WHY = (broker: GithubBroker) => `each person's GitHub token comes from the identity broker at ${brokerOrigin(broker)}, for each sandbox, and is never kept by sbx`

export const github = (options: GithubOptions = {}, overrides: GithubOverrides = {}): SandboxPlugin => {
  const secret = options.secret ?? "sbx-github"
  const tokenHere = overrides.token ?? localToken
  const login = overrides.login ?? loginOf
  const broker = options.broker
  if (!options.perPerson && !broker) {
    return {
      id: "github",
      kind: "credential",
      requires: ["egress.headerInjection", "secrets"],
      register: (ctx) => {
        ctx.registry.githubToken = async () => {
          const named = secretOf(secret, account())
          if (!(await ctx.provider.hasSecret(named).catch(() => false))) return null
          const readP = ctx.provider.readSecret(named).then((kept) => kept.GITHUB_TOKEN ?? null, () => null)
          return Promise.race([readP, new Promise<null>((r) => setTimeout(() => r(null), 250))])
        }
      },
      doctor: async (ctx): Promise<Finding[]> =>
        (await ctx.provider.hasSecret(secretOf(secret, account())))
          ? [{ level: "ok", label: "GitHub token" }]
          : [
              {
                level: "fix",
                label: "GitHub token",
                fix: secret.includes("{person}")
                  ? `keep yours: sbx secret set ${secretOf(secret, account()).split(".").slice(2).join(".") || secret} ${ctx.profile.flags}   (GITHUB_TOKEN=... on stdin)`
                  : `sbx secret github ${ctx.profile.flags}   (token on stdin, or --from-profile OTHER)`,
              },
            ],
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
  /** This person's token, stored as their provider secret when that is new or changed. */
  const storeMine = (ctx: ProfileContext) => {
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
    const cacheKey = `${ctx.provider.name}\0${ctx.provider.app}\0${me}`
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

  const about = overrides.about ?? aboutToken
  const now = overrides.now ?? Date.now
  /** With the one store, a person's token is the fine-grained one they keep with `sbx github token`. */
  const inStore = (ctx: ProfileContext) => ctx.profile.secretStore !== undefined
  const keyOf = (person: string) => ({ token: `SBX_GH_TOKEN_${envName(person)}`, login: `SBX_GH_LOGIN_${envName(person)}` })

  return {
    id: "github",
    kind: "credential",
    // With a broker nothing is kept: only the edge is needed.
    requires: broker ? ["sidecars"] : ["sidecars", "secrets"],
    commands: [
      {
        name: "github token",
        summary: "keep your fine-grained GitHub token for your sandboxes (--stdin), say whether one is kept and when it runs out, or take it away (--rm); with [sandbox_secrets] store",
        // Kept where the store is, by the control plane, and only ever for whoever runs it.
        remote: true,
        options: {
          stdin: { type: "boolean", description: "the token is on stdin: a fine-grained personal access token (github_pat_...)" },
          rm: { type: "boolean", description: "take your token away" },
          json: { type: "boolean", description: "print what was done as JSON" },
        },
        output: {
          type: "object",
          properties: {
            person: { type: "string", description: "whose token: yours" },
            secret: { type: "string", description: "its name in the store" },
            kept: { type: "boolean", description: "whether one is kept" },
            login: { type: "string", description: "the GitHub account it acts as (when just kept)" },
            expires: { type: ["string", "null"], description: "when it runs out (ISO), null: never" },
            removed: { type: "boolean", description: "with --rm: whether there was one to take away" },
            broker: { type: "string", description: "with an identity broker ([github] broker): where GitHub tokens come from; none is kept" },
          },
        },
        run: async (ctx, { values }) => {
          if (broker) {
            if (values.stdin === true) throw new Error(`profile ${ctx.profile.base} keeps no GitHub token: ${BROKER_WHY(broker)}. Link your GitHub account there instead`)
            if (values.json === true) console.log(JSON.stringify({ person: account(), kept: false, broker: brokerOrigin(broker), ...(values.rm === true ? { removed: false } : {}) }))
            else ctx.say(`profile ${ctx.profile.base} keeps no GitHub token: ${BROKER_WHY(broker)}`)
            return
          }
          if (!inStore(ctx)) {
            throw new Error(`profile ${ctx.profile.base} keeps no GitHub token of yours: without [sandbox_secrets] store its sandboxes use your \`gh auth token\`, kept when you \`sbx up\` from your machine`)
          }
          const me = account()
          const secret = personSecret(me)
          const json = values.json === true
          if (values.stdin === true && values.rm === true) throw new Error("--stdin keeps a token and --rm takes it away: which is it?")
          if (values.rm === true) {
            const removed = ctx.provider.deleteSecret ? await ctx.provider.deleteSecret(secret) : false
            ctx.say(removed ? `took your GitHub token away (${secret}); a sandbox already running keeps it until it sleeps` : "you keep no GitHub token here: nothing to take away")
            if (json) console.log(JSON.stringify({ person: me, secret, kept: false, removed }))
            return
          }
          if (values.stdin === true) {
            const token = (await readStdinText()).trim()
            if (!token) throw new Error(`nothing on stdin: ${FINE_GRAINED_HOWTO}`)
            if (/\s/.test(token)) throw new Error("what is on stdin is more than one token: give the token alone")
            const refused = notFineGrained(token)
            if (refused) throw new Error(refused)
            const found = await about(token)
            const keys = keyOf(me)
            await ctx.provider.putSecret(secret, { [keys.token]: token, [keys.login]: found.login, ...(found.expires ? { [EXPIRES_KEY]: found.expires } : {}) })
            const when = expiryLine(found.expires, now())
            ctx.say(`kept your fine-grained GitHub token (${found.login}) for your sandboxes in ${ctx.profile.secretStore}; ${when.text}`)
            if (!found.expires) ctx.say("note: a token that never runs out stays good until you revoke it; one with a date is safer")
            ctx.say("a sandbox already awake picks it up within minutes; one that sleeps, when it wakes")
            if (json) console.log(JSON.stringify({ person: me, secret, kept: true, login: found.login, expires: found.expires ?? null }))
            return
          }
          const kept = ctx.provider.describeSecret ? await ctx.provider.describeSecret(secret) : { has: await ctx.provider.hasSecret(secret) }
          if (json) console.log(JSON.stringify({ person: me, secret, kept: kept.has, expires: kept.has ? (kept.expires ?? null) : null }))
          else console.log(kept.has ? `your GitHub token is kept (${secret}); ${expiryLine(kept.expires, now()).text}` : `you keep no GitHub token here: ${FINE_GRAINED_HOWTO}`)
          if (!kept.has) process.exitCode = 1
        },
      },
    ],
    register: (ctx) => {
      if (broker) {
        // The maker's token, from the broker for the sandbox's identity: nothing kept anywhere.
        ctx.registry.edge.exchanges.push({
          id: "github",
          domains: DOMAINS,
          tokenEndpoint: broker.tokenEndpoint,
          audience: broker.audience,
          resource: broker.resource || "github",
          // git sends Basic x-access-token:<placeholder>; gh sends `token <placeholder>`.
          basicUser: "x-access-token",
          // The maker's own: a sandbox made for a delegator gets none.
          personOnly: true,
        })
        ctx.registry.edge.hosts.push(...HOSTS)
        return
      }
      ctx.registry.edge.domains.push(...DOMAINS)
      ctx.registry.edge.hosts.push(...HOSTS)
      // Each person's token is theirs to keep, and nobody else's.
      ;(ctx.registry.personSecrets ??= []).push(personSecret)
      // Moved into the one store: only a fine-grained token. Another (what `gh auth token` gave)
      // is not kept there; its person keeps a fine-grained one with `sbx github token --stdin`.
      ;(ctx.registry.migrateDrop ??= []).push({
        applies: (name) => name.startsWith(personSecret("")) && name.length > personSecret("").length,
        why: (name, values) => {
          const token = Object.entries(values).find(([key]) => key.startsWith("SBX_GH_TOKEN_"))?.[1] ?? ""
          return tokenKind(token) === "fine-grained" ? null : `${name} holds a ${tokenKind(token)} token, not a fine-grained one: it is not kept in the store, and its person keeps a new one with \`sbx github token --stdin\``
        },
      })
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
      // The edge's token: the sandbox's maker's, and no one else's (a sandbox acts as its maker).
      ctx.registry.edge.secrets.push(async (sandbox, planning) => {
        // One made for a delegator acts as no person: no one's token.
        if (sandbox.delegated) return []
        const me = account()
        const maker = account(sandbox.owner || me)
        // With the one store: the token the maker kept there (`sbx github token`), nothing of a machine.
        // Named whether or not it is kept yet: one kept later reaches a sandbox already awake.
        if (inStore(ctx)) return [personSecret(maker)]
        // Whoever brings their sandbox up from their own machine keeps their token up to date.
        const stored = !planning && maker === me ? await storeMine(ctx) : null
        const sec = personSecret(maker)
        return planning || Boolean(stored) || (await ctx.provider.hasSecret(sec)) ? [sec] : []
      })
    },
    doctor: async (ctx): Promise<Finding[]> => {
      const me = account()
      if (broker) {
        // Whether a person has linked their account is the broker's to say, for a sandbox's
        // identity only: a sandbox's edge is told why when it hasn't (and its request is refused).
        if (!ctx.profile.sandboxUrl) return [{ level: "fix", label: "GitHub from the identity broker", fix: `the edge trades the sandbox's identity from a control plane at the broker, and profile ${ctx.profile.base} has none: use it through \`sbx serve\`, or set [control] sandbox_url` }]
        return [{ level: "ok", label: `GitHub as you, from the identity broker at ${brokerOrigin(broker)} (no token kept; link your GitHub account there once)` }]
      }
      if (inStore(ctx)) {
        const kept = ctx.provider.describeSecret ? await ctx.provider.describeSecret(personSecret(me)) : { has: await ctx.provider.hasSecret(personSecret(me)) }
        if (!kept.has) return [{ level: "fix", label: "your GitHub token", fix: `${FINE_GRAINED_HOWTO.replace("`sbx github token --stdin`", `\`sbx github token --stdin ${ctx.profile.flags}\``)}` }]
        const when = expiryLine(kept.expires, now())
        if (when.gone) return [{ level: "fix", label: `your GitHub token (${when.text})`, fix: `make a new fine-grained token and keep it: \`sbx github token --stdin ${ctx.profile.flags}\`` }]
        if (when.soon) return [{ level: "fix", label: `your GitHub token (${when.text})`, fix: `make a new fine-grained token before then and keep it: \`sbx github token --stdin ${ctx.profile.flags}\`` }]
        return [{ level: "ok", label: `your GitHub token (fine-grained; ${when.text})` }]
      }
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
    // With the one store, nothing of their machine: they keep a fine-grained one (`sbx github token`).
    bring: async (ctx) => {
      if (!broker && !inStore(ctx)) await storeMine(ctx)
    },
  }
}
