/**
 * Each person's own AWS roles, made by the control plane itself from its team: no deploy when
 * someone joins or leaves. Where they are made and what bounds them is the control plane's
 * deployment's (SBX_AWS_ROLES_PATH, SBX_AWS_ROLES_PROVIDER_ARN, SBX_AWS_ROLES_BOUNDARY, all three);
 * what each person gets is the team's settings (`aws_roles.scopes`, `aws_roles.deny`,
 * core/team-defaults.ts).
 *
 * A sandbox's edge trades its maker's identity token from this control plane (an OIDC issuer) for
 * the maker's role at AWS STS (plugins/aws). For that, every person of the team has, for each
 * scope, `<path><person>.<scope>` (a person's name in sbx has no dot, so no two pairs make one
 * name), trusting only this control plane's tokens for them (aud
 * sts.amazonaws.com, sub sbx:<person>:… or sbx:<person>:<profile>/… for a scope limited to some
 * profiles), with the scope's policies, the configured permissions boundary (required) and deny
 * statements, a session of an hour at most, and tags that say it is the control plane's.
 *
 * It only ever changes roles under its path that carry sbxctl.dev/managed = control-plane (it
 * makes them with it): a role there without the tag is left alone, and one with it whose person
 * left the team, or whose scope is gone, is taken away. Running it again changes nothing that is
 * already right. It uses the control plane's own AWS credentials, and says plainly when IAM
 * refuses it (`sbx team settings`).
 */
import { randomBytes } from "node:crypto"
import { awsEndpointDomain, exportAwsCredentials, signAwsRequest, type AwsCredentials } from "../core/aws-sigv4.ts"
import type { StateProvider } from "../core/state-provider.ts"

type Table = Record<string, unknown>
const isTable = (value: unknown): value is Table => typeof value === "object" && value !== null && !Array.isArray(value)

export const MANAGED_TAG = "sbxctl.dev/managed"
export const MANAGED_VALUE = "control-plane"
export const PERSON_TAG = "sbxctl.dev/person"
export const SCOPE_TAG = "sbxctl.dev/scope"
/** The inline policy every role gets with the configured deny statements. */
export const DENY_POLICY = "sbx-deny"
/** Where the last run's outcome is kept, for `sbx team settings` (any process may read it). */
export const STATUS_KEY = "control/aws-roles-status"
export const MAX_SESSION_SECONDS = 3600

const PATH_RE = /^\/([\w+=,.@-]+\/)*$/
const SCOPE_RE = /^[a-z0-9][a-z0-9-]{0,30}$/
/** A person's name as sbx makes it (core/shared.ts account()): never a dot, which separates the scope. */
const PERSON_RE = /^[a-z_][a-z0-9_-]{0,31}$/
const ARN_RE = /^arn:aws[\w-]*:iam::\d{12}:(policy|oidc-provider)\/[\w+=,.@/-]+$/
const MANAGED_ARN_RE = /^arn:aws[\w-]*:iam::(\d{12}|aws):policy\/[\w+=,.@/-]+$/
const PROFILE_RE = /^[a-z0-9][a-z0-9-]{0,62}$/

export interface Scope {
  readonly profiles?: ReadonlyArray<string>
  readonly managed: ReadonlyArray<string>
  /** One policy document, as JSON text. */
  readonly inline?: string
}

export interface RolesConfig {
  readonly path: string
  readonly providerArn: string
  /** The issuer's host, as the provider's condition keys name it. */
  readonly issuerHost: string
  readonly boundary: string
  readonly deny: ReadonlyArray<Table>
  readonly scopes: Readonly<Record<string, Scope>>
}

/** A JSON policy given as text or as a table. */
const jsonOf = (value: unknown, what: string): Table => {
  if (isTable(value)) return value
  if (typeof value !== "string") throw new Error(`${what} is a JSON object, as text or as a table`)
  let parsed: unknown
  try {
    parsed = JSON.parse(value)
  } catch (cause) {
    throw new Error(`${what} is not JSON: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (!isTable(parsed)) throw new Error(`${what} is a JSON object`)
  return parsed
}

/** What the control plane's deployment gives it for making people's roles. */
export interface RolesEnv {
  readonly path?: string
  readonly providerArn?: string
  readonly boundary?: string
}

export const rolesEnv = (env: Readonly<Record<string, string | undefined>> = process.env): RolesEnv => ({
  ...(env.SBX_AWS_ROLES_PATH ? { path: env.SBX_AWS_ROLES_PATH } : {}),
  ...(env.SBX_AWS_ROLES_PROVIDER_ARN ? { providerArn: env.SBX_AWS_ROLES_PROVIDER_ARN } : {}),
  ...(env.SBX_AWS_ROLES_BOUNDARY ? { boundary: env.SBX_AWS_ROLES_BOUNDARY } : {}),
})

/** The team's `aws_roles` (scopes, deny) checked on their own: a reason when they can't be used. */
export const teamRolesOf = (sections: Table): { readonly deny: ReadonlyArray<Table>; readonly scopes: Readonly<Record<string, Scope>> } | undefined => {
  const raw = sections.aws_roles
  if (raw === undefined) return undefined
  if (!isTable(raw)) throw new Error("aws_roles is a table: aws_roles.scopes, aws_roles.deny")
  const deny = (Array.isArray(raw.deny) ? raw.deny : raw.deny === undefined ? [] : [raw.deny]).map((one, i) => {
    const statement = jsonOf(one, `aws_roles.deny[${i}]`)
    if (statement.Effect !== "Deny") throw new Error(`aws_roles.deny[${i}] is a statement with "Effect": "Deny"`)
    return statement
  })
  if (raw.scopes === undefined) return { deny, scopes: {} }
  if (!isTable(raw.scopes)) throw new Error('aws_roles.scopes says the roles each person gets: { dev = { managed = ["arn:aws:iam::aws:policy/…"] } }')
  const scopes: Record<string, Scope> = {}
  for (const [name, value] of Object.entries(raw.scopes)) {
    if (!SCOPE_RE.test(name)) throw new Error(`aws_roles.scopes: ${JSON.stringify(name)} is not a scope name (lowercase letters, digits and -, 31 at most)`)
    if (!isTable(value)) throw new Error(`aws_roles.scopes.${name} is a table: managed, inline, profiles`)
    const managed = Array.isArray(value.managed) ? value.managed.map(String) : []
    for (const arn of managed) if (!MANAGED_ARN_RE.test(arn)) throw new Error(`aws_roles.scopes.${name}.managed: ${JSON.stringify(arn)} is not a policy ARN`)
    const inline = value.inline === undefined ? undefined : JSON.stringify(jsonOf(value.inline, `aws_roles.scopes.${name}.inline`))
    if (!managed.length && !inline) throw new Error(`aws_roles.scopes.${name} gives nothing: managed policy ARNs, an inline policy, or both`)
    const profiles = Array.isArray(value.profiles) ? value.profiles.map(String) : undefined
    for (const profile of profiles ?? []) if (!PROFILE_RE.test(profile)) throw new Error(`aws_roles.scopes.${name}.profiles: ${JSON.stringify(profile)} is not a profile name`)
    scopes[name] = { managed, ...(inline ? { inline } : {}), ...(profiles?.length ? { profiles } : {}) }
  }
  return { deny, scopes }
}

/**
 * Everything needed to make people's roles, checked: undefined when the team gives no scopes (none
 * are made); a reason when the deployment gives too little, or the team's settings can't be used.
 */
export const rolesConfigOf = (sections: Table, env: RolesEnv = rolesEnv()): RolesConfig | undefined => {
  const team = teamRolesOf(sections)
  if (!team || !Object.keys(team.scopes).length) return undefined
  if (!env.path || !env.providerArn || !env.boundary) {
    throw new Error("the team's settings give aws_roles.scopes, but the control plane's deployment does not say where to make them: SBX_AWS_ROLES_PATH, SBX_AWS_ROLES_PROVIDER_ARN and SBX_AWS_ROLES_BOUNDARY, all three")
  }
  const path = env.path
  if (!PATH_RE.test(path) || path === "/" || path.length > 512) throw new Error(`SBX_AWS_ROLES_PATH is an IAM path of its own, such as "/sbx-team/" (not "/"), not ${JSON.stringify(path)}`)
  const providerArn = env.providerArn
  if (!ARN_RE.test(providerArn) || !providerArn.includes(":oidc-provider/")) throw new Error(`SBX_AWS_ROLES_PROVIDER_ARN is the ARN of an IAM OIDC identity provider (arn:aws:iam::ACCOUNT:oidc-provider/HOST), not ${JSON.stringify(providerArn)}`)
  const issuerHost = providerArn.slice(providerArn.indexOf(":oidc-provider/") + ":oidc-provider/".length)
  const boundary = env.boundary
  if (!ARN_RE.test(boundary) || !boundary.includes(":policy/")) throw new Error(`SBX_AWS_ROLES_BOUNDARY is the ARN of a policy of the account's own (arn:aws:iam::ACCOUNT:policy/NAME), not ${JSON.stringify(boundary)}: an AWS managed policy is no boundary that account controls`)
  return { path, providerArn, issuerHost, boundary, deny: team.deny, scopes: team.scopes }
}

export interface DesiredRole {
  readonly name: string
  readonly person: string
  readonly scope: string
  readonly trust: Table
  readonly managed: ReadonlyArray<string>
  /** Inline policies by name, as JSON text. */
  readonly inline: Readonly<Record<string, string>>
  readonly tags: Readonly<Record<string, string>>
}

/** Who a role trusts: one person's tokens from the issuer, for its scope's profiles. */
export const trustOf = (config: RolesConfig, person: string, scope: Scope): Table => ({
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Principal: { Federated: config.providerArn },
      Action: "sts:AssumeRoleWithWebIdentity",
      Condition: {
        StringEquals: { [`${config.issuerHost}:aud`]: "sts.amazonaws.com" },
        StringLike: { [`${config.issuerHost}:sub`]: scope.profiles?.length ? scope.profiles.map((profile) => `sbx:${person}:${profile}/*`) : [`sbx:${person}:*`] },
      },
    },
  ],
})

/** Every role the team should have; people whose names can't be part of a role name are left out, and said. */
export const desiredRoles = (config: RolesConfig, people: ReadonlyArray<string>): { roles: DesiredRole[]; skipped: string[] } => {
  const roles: DesiredRole[] = []
  const skipped: string[] = []
  for (const person of [...new Set(people)].sort()) {
    if (!PERSON_RE.test(person)) {
      skipped.push(`${person}: not a name an IAM role can carry`)
      continue
    }
    for (const [scope, def] of Object.entries(config.scopes)) {
      const name = `${person}.${scope}`
      if (roles.some((one) => one.name === name)) {
        skipped.push(`${name}: two people or scopes make this one name`)
        continue
      }
      if (name.length > 64) {
        skipped.push(`${name}: longer than an IAM role name may be (64)`)
        continue
      }
      const inline: Record<string, string> = {}
      if (def.inline) inline[scope] = def.inline
      if (config.deny.length) inline[DENY_POLICY] = JSON.stringify({ Version: "2012-10-17", Statement: config.deny })
      roles.push({
        name,
        person,
        scope,
        trust: trustOf(config, person, def),
        managed: [...def.managed].sort(),
        inline,
        tags: { [MANAGED_TAG]: MANAGED_VALUE, [PERSON_TAG]: person, [SCOPE_TAG]: scope },
      })
    }
  }
  return { roles, skipped }
}

/** A role as IAM has it. */
export interface RoleState {
  readonly name: string
  readonly path: string
  readonly trust: Table
  readonly boundary?: string
  readonly maxSession: number
  readonly tags: Readonly<Record<string, string>>
}

/** What the reconciler asks of IAM. */
export interface IamClient {
  listRoles(pathPrefix: string): Promise<ReadonlyArray<{ readonly name: string; readonly path: string }>>
  getRole(name: string): Promise<RoleState | null>
  createRole(role: { name: string; path: string; trust: Table; boundary: string; maxSession: number; tags: Record<string, string>; description: string }): Promise<void>
  updateTrust(name: string, trust: Table): Promise<void>
  putBoundary(name: string, boundary: string): Promise<void>
  updateMaxSession(name: string, seconds: number): Promise<void>
  tagRole(name: string, tags: Record<string, string>): Promise<void>
  listAttached(name: string): Promise<ReadonlyArray<string>>
  attach(name: string, arn: string): Promise<void>
  detach(name: string, arn: string): Promise<void>
  listInline(name: string): Promise<ReadonlyArray<string>>
  getInline(name: string, policy: string): Promise<Table | null>
  putInline(name: string, policy: string, document: string): Promise<void>
  deleteInline(name: string, policy: string): Promise<void>
  deleteRole(name: string): Promise<void>
}

/** JSON as IAM may give it back: keys in order, a list of one as that one. */
const normal = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.length === 1 ? normal(value[0]) : value.map(normal)
  if (isTable(value)) return Object.fromEntries(Object.keys(value).sort().map((key) => [key, normal(value[key])]))
  return value
}
const same = (a: unknown, b: unknown) => JSON.stringify(normal(a)) === JSON.stringify(normal(b))

export interface ReconcileReport {
  readonly at: string
  readonly ok: boolean
  readonly path: string
  readonly roles: ReadonlyArray<string>
  readonly created: ReadonlyArray<string>
  readonly updated: ReadonlyArray<string>
  readonly removed: ReadonlyArray<string>
  readonly skipped: ReadonlyArray<string>
  readonly errors: ReadonlyArray<string>
}

/** What IAM said when it refused, without anything else of the request. */
const why = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).slice(0, 300)

/** Make IAM have exactly the team's roles under the path: idempotent; changes only roles it made. */
export const reconcileRoles = async (
  iam: IamClient,
  config: RolesConfig,
  people: ReadonlyArray<string>,
  now: () => Date = () => new Date(),
  /** People not on the team now whose roles stay as they are for the time being (not yet known to be gone). */
  protect: ReadonlyArray<string> | "all" = [],
  /** Whether this run still holds the lease: asked before each role is taken away. */
  stillHeld: () => Promise<boolean> = async () => true,
): Promise<ReconcileReport> => {
  const { roles, skipped } = desiredRoles(config, people)
  const created: string[] = []
  const updated: string[] = []
  const removed: string[] = []
  const errors: string[] = []
  let existing: ReadonlyArray<{ name: string; path: string }> = []
  try {
    existing = await iam.listRoles(config.path)
  } catch (cause) {
    return { at: now().toISOString(), ok: false, path: config.path, roles: roles.map((one) => one.name), created, updated, removed, skipped, errors: [`listing roles under ${config.path}: ${why(cause)}`] }
  }
  const there = new Set(existing.filter((one) => one.path === config.path).map((one) => one.name))
  for (const role of roles) {
    try {
      let changed = false
      if (!there.has(role.name)) {
        const other = await iam.getRole(role.name)
        if (other) {
          errors.push(`${role.name}: a role of that name exists at ${other.path}, not under ${config.path}; left alone`)
          continue
        }
        await iam.createRole({ name: role.name, path: config.path, trust: role.trust, boundary: config.boundary, maxSession: MAX_SESSION_SECONDS, tags: { ...role.tags }, description: `sbx: ${role.person}'s sandboxes (${role.scope}), made by the control plane` })
        created.push(role.name)
      } else {
        const state = await iam.getRole(role.name)
        if (!state) throw new Error("listed, then not found")
        if (state.tags[MANAGED_TAG] !== MANAGED_VALUE) {
          errors.push(`${role.name}: exists under ${config.path} without ${MANAGED_TAG} = ${MANAGED_VALUE}, so it is not the control plane's to change; left alone`)
          continue
        }
        if (!same(state.trust, role.trust)) {
          await iam.updateTrust(role.name, role.trust)
          changed = true
        }
        if (state.boundary !== config.boundary) {
          await iam.putBoundary(role.name, config.boundary)
          changed = true
        }
        if (state.maxSession !== MAX_SESSION_SECONDS) {
          await iam.updateMaxSession(role.name, MAX_SESSION_SECONDS)
          changed = true
        }
        if (Object.entries(role.tags).some(([key, value]) => state.tags[key] !== value)) {
          await iam.tagRole(role.name, { ...role.tags })
          changed = true
        }
      }
      const attached = new Set(await iam.listAttached(role.name))
      for (const arn of role.managed) {
        if (!attached.has(arn)) {
          await iam.attach(role.name, arn)
          changed = true
        }
      }
      for (const arn of attached) {
        if (!role.managed.includes(arn)) {
          await iam.detach(role.name, arn)
          changed = true
        }
      }
      const inline = await iam.listInline(role.name)
      for (const [policy, document] of Object.entries(role.inline)) {
        const has = inline.includes(policy) ? await iam.getInline(role.name, policy) : null
        if (!has || !same(has, JSON.parse(document))) {
          await iam.putInline(role.name, policy, document)
          changed = true
        }
      }
      for (const policy of inline) {
        if (!(policy in role.inline)) {
          await iam.deleteInline(role.name, policy)
          changed = true
        }
      }
      if (changed && !created.includes(role.name)) updated.push(role.name)
    } catch (cause) {
      errors.push(`${role.name}: ${why(cause)}`)
    }
  }
  const wanted = new Set(roles.map((one) => one.name))
  const kept = new Set(protect === "all" ? [] : protect)
  for (const name of there) {
    if (wanted.has(name) || protect === "all") continue
    try {
      const state = await iam.getRole(name)
      if (!state || state.tags[MANAGED_TAG] !== MANAGED_VALUE) continue
      if (kept.has(state.tags[PERSON_TAG] ?? "")) continue
      if (!(await stillHeld())) {
        errors.push(`stopped before removing ${name}: this run no longer holds the lease`)
        break
      }
      for (const arn of await iam.listAttached(name)) await iam.detach(name, arn)
      for (const policy of await iam.listInline(name)) await iam.deleteInline(name, policy)
      await iam.deleteRole(name)
      removed.push(name)
    } catch (cause) {
      errors.push(`removing ${name}: ${why(cause)}`)
    }
  }
  return { at: now().toISOString(), ok: errors.length === 0, path: config.path, roles: roles.map((one) => one.name), created, updated, removed, skipped, errors }
}

// ---------------------------------------------------------------- one run, as the control plane makes it

/** Where it keeps who it last saw on the team, and who has been missing since when. */
export const SEEN_KEY = "control/aws-roles-seen"
const LEASE_PREFIX = "control/aws-roles-lease/"
/** How long one run may hold the lease. */
export const LEASE_MS = 5 * 60_000
/** How long someone must have been missing (over two reads) before their roles are taken away. */
export const GONE_AFTER_MS = 10 * 60_000

interface Seen {
  readonly at: string
  readonly people: ReadonlyArray<string>
  /** By person: when they were first found missing, and how many reads since. */
  readonly missing: Readonly<Record<string, { readonly since: string; readonly reads: number }>>
}

const readSeen = async (state: StateProvider): Promise<Seen | undefined> => {
  const text = await state.get(SEEN_KEY)
  if (!text) return undefined
  const parsed = JSON.parse(text) as Seen
  if (!isTable(parsed) || !Array.isArray(parsed.people) || !isTable(parsed.missing)) throw new Error(`${SEEN_KEY} is not what it should be`)
  return parsed
}

const leaseKey = (path: string) => `${LEASE_PREFIX}${encodeURIComponent(path)}`

/**
 * Hold the lease for `path`, one conditional write on one item: written where there is none, or
 * over exactly the one read when it has expired or is this holder's own. Only one control plane
 * process makes its roles at a time; a crashed one's lease is taken over once it expires.
 */
export const takeLease = async (state: StateProvider, path: string, holder: string, now: Date): Promise<string | undefined> => {
  const key = leaseKey(path)
  const mine = JSON.stringify({ holder, until: now.getTime() + LEASE_MS, n: Math.random() })
  const there = await state.get(key)
  if (there === null) return (await state.put(key, mine, { ifAbsent: true })) ? mine : undefined
  let lease: { holder?: unknown; until?: unknown } = {}
  try {
    lease = JSON.parse(there) as typeof lease
  } catch {
    // Not a lease: taken over.
  }
  // Taken only once expired, whoever held it: a holder is one run (a random token), never a host.
  void holder
  if (Number(lease.until ?? 0) > now.getTime()) return undefined
  return (await state.put(key, mine, { ifValueEquals: there })) ? mine : undefined
}

/** Hold it longer, while a run is still going: over exactly the one held. */
export const renewLease = async (state: StateProvider, path: string, held: string, now: Date): Promise<string | undefined> => {
  const lease = JSON.parse(held) as { holder: string }
  const mine = JSON.stringify({ holder: lease.holder, until: now.getTime() + LEASE_MS, n: Math.random() })
  return (await state.put(leaseKey(path), mine, { ifValueEquals: held })) ? mine : undefined
}

/** Let it go: it expires at once (written over exactly the one held, so never someone else's). */
export const giveLease = async (state: StateProvider, path: string, held: string) => {
  const lease = JSON.parse(held) as { holder: string }
  await state.put(leaseKey(path), JSON.stringify({ holder: lease.holder, until: 0 }), { ifValueEquals: held })
}

export interface TeamRead {
  /** The names the team signs in as now, as an edge token's owner has them (account()). */
  readonly people: ReadonlyArray<string>
  /** Names of those explicitly taken off (`sbx team rm`). */
  readonly removed: ReadonlyArray<string>
  /** Names of its first admins (the file's). */
  readonly bootstrap: ReadonlyArray<string>
}

/**
 * One run, under the lease, from a team read that succeeded. Someone missing from the team keeps
 * their roles until known to be gone: taken off (`sbx team rm`), or missing from two reads at least
 * GONE_AFTER_MS apart. The first run (nothing seen before) takes nothing away. A read that finds
 * only the first admins, where others not taken off were there, changes nothing until those have
 * been missing long enough to be gone by that rule, so that it can't hold forever.
 */
export const makeTeamRoles = async (options: {
  readonly state: StateProvider
  readonly iam: IamClient
  readonly config: RolesConfig
  readonly team: TeamRead
  readonly holder: string
  readonly now?: () => Date
}): Promise<ReconcileReport | { readonly busy: true }> => {
  const now = options.now ?? (() => new Date())
  const at = now()
  // One run's own token: what the lease is held by, so no other run can pass for it.
  const holder = `${options.holder}#${randomBytes(8).toString("hex")}`
  let lease = await takeLease(options.state, options.config.path, holder, at)
  if (!lease) return { busy: true }
  let lost = false
  // Renewals and the release one after another, so the release lets go of the lease as last held.
  let leaseOps: Promise<void> = Promise.resolve()
  const renew = setInterval(() => {
    leaseOps = leaseOps.then(async () => {
      if (lost) return
      const next = await renewLease(options.state, options.config.path, lease!, now()).catch(() => undefined)
      if (next) lease = next
      else lost = true
    })
  }, LEASE_MS / 3)
  const stillHeld = async () => {
    await leaseOps
    if (lost) return false
    const there = await options.state.get(`${LEASE_PREFIX}${encodeURIComponent(options.config.path)}`).catch(() => null)
    if (there !== lease) lost = true
    return !lost
  }
  const lostReport = (): ReconcileReport => ({ at: at.toISOString(), ok: false, path: options.config.path, roles: [], created: [], updated: [], removed: [], skipped: [], errors: ["this run lost its lease to another before it was done: nothing it saw was kept"] })
  try {
    const seen = await readSeen(options.state)
    const people = [...new Set(options.team.people)]
    const removed = new Set(options.team.removed)
    const missing: Record<string, { since: string; reads: number }> = {}
    const protect: string[] = []
    for (const person of new Set([...(seen?.people ?? []), ...Object.keys(seen?.missing ?? {})])) {
      if (people.includes(person) || removed.has(person)) continue
      const before = seen?.missing[person]
      const entry = { since: before?.since ?? at.toISOString(), reads: (before?.reads ?? 0) + 1 }
      if (!(entry.reads >= 2 && at.getTime() - Date.parse(entry.since) >= GONE_AFTER_MS)) {
        missing[person] = entry
        protect.push(person)
      }
    }
    const record = () => options.state.put(SEEN_KEY, JSON.stringify({ at: at.toISOString(), people, missing } satisfies Seen))
    const onlyBootstrap = people.every((one) => options.team.bootstrap.includes(one))
    if (onlyBootstrap && protect.some((one) => !options.team.bootstrap.includes(one))) {
      if (!(await stillHeld())) return lostReport()
      await record()
      const report: ReconcileReport = { at: at.toISOString(), ok: false, path: options.config.path, roles: [], created: [], updated: [], removed: [], skipped: [], errors: [`the team read as only its first admins (${people.join(", ") || "none"}) where it had ${protect.join(", ")} too: nothing was changed, in case that read was wrong; once they have been missing for ${Math.round(GONE_AFTER_MS / 60_000)} minutes over two reads, their roles are taken away`] }
      await writeRolesStatus(options.state, report)
      return report
    }
    // The first run takes nothing away: it only learns who is there.
    const report = await reconcileRoles(options.iam, options.config, people, now, seen ? protect : "all", stillHeld)
    // What a run that lost the lease saw is kept nowhere: the one that holds it now decides.
    if (!(await stillHeld())) return lostReport()
    await record()
    await writeRolesStatus(options.state, report)
    return report
  } finally {
    clearInterval(renew)
    await leaseOps
    await giveLease(options.state, options.config.path, lease).catch(() => {})
  }
}

export const writeRolesStatus = async (state: StateProvider, report: ReconcileReport) => state.put(STATUS_KEY, JSON.stringify(report))

export const readRolesStatus = async (state: StateProvider): Promise<ReconcileReport | undefined> => {
  const text = await state.get(STATUS_KEY)
  if (!text) return undefined
  try {
    const parsed = JSON.parse(text) as ReconcileReport
    return isTable(parsed) && typeof parsed.at === "string" ? parsed : undefined
  } catch {
    return undefined
  }
}

// ---------------------------------------------------------------- IAM over HTTP (the Query API)

const xmlDecode = (text: string) => text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n))).replace(/&amp;/g, "&")
const tag = (xml: string, name: string): string | undefined => {
  const found = new RegExp(`<${name}>([\\s\\S]*?)</${name}>`).exec(xml)
  return found ? xmlDecode(found[1]!) : undefined
}
const blocks = (xml: string, name: string): string[] => [...xml.matchAll(new RegExp(`<${name}>([\\s\\S]*?)</${name}>`, "g"))].map((m) => m[1]!)

export class IamError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`)
  }
}

/** IAM through its Query API, signed with the control plane's own credentials. */
export const awsIamClient = (options: { readonly credentials?: () => Promise<AwsCredentials>; readonly fetch?: typeof fetch; readonly endpoint?: string } = {}): IamClient => {
  const credentials = options.credentials ?? (() => exportAwsCredentials())
  const doFetch = options.fetch ?? fetch
  const endpoint = options.endpoint ?? `https://iam.${awsEndpointDomain("us-east-1")}/`
  const call = async (action: string, params: Record<string, string> = {}): Promise<string> => {
    const body = new URLSearchParams({ Action: action, Version: "2010-05-08", ...params }).toString()
    const signed = signAwsRequest({ method: "POST", url: endpoint, region: "us-east-1", service: "iam", credentials: await credentials(), headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" }, body })
    const response = await doFetch(signed.url, { method: "POST", headers: signed.headers, body })
    const text = await response.text()
    if (!response.ok) throw new IamError(tag(text, "Code") ?? `HTTP ${response.status}`, tag(text, "Message") ?? "refused")
    return text
  }
  const getRole = async (name: string): Promise<RoleState | null> => {
    let xml: string
    try {
      xml = await call("GetRole", { RoleName: name })
    } catch (cause) {
      if (cause instanceof IamError && cause.code === "NoSuchEntity") return null
      throw cause
    }
    const role = tag(xml, "Role") ?? ""
    const boundaryBlock = tag(role, "PermissionsBoundary")
    const tags: Record<string, string> = {}
    for (const member of blocks(tag(role, "Tags") ?? "", "member")) tags[tag(member, "Key") ?? ""] = tag(member, "Value") ?? ""
    return {
      name,
      path: tag(role, "Path") ?? "/",
      trust: JSON.parse(decodeURIComponent(tag(role, "AssumeRolePolicyDocument") ?? "%7B%7D")) as Table,
      ...(boundaryBlock ? { boundary: tag(boundaryBlock, "PermissionsBoundaryArn") ?? "" } : {}),
      maxSession: Number(tag(role, "MaxSessionDuration") ?? 3600),
      tags,
    }
  }
  const paged = async (action: string, params: Record<string, string>, item: (xml: string) => string[]): Promise<string[]> => {
    const out: string[] = []
    let marker: string | undefined
    do {
      const xml = await call(action, { ...params, ...(marker ? { Marker: marker } : {}) })
      out.push(...item(xml))
      marker = tag(xml, "IsTruncated") === "true" ? tag(xml, "Marker") : undefined
    } while (marker)
    return out
  }
  const tagParams = (tags: Record<string, string>) => Object.fromEntries(Object.entries(tags).flatMap(([key, value], i) => [[`Tags.member.${i + 1}.Key`, key], [`Tags.member.${i + 1}.Value`, value]]))
  return {
    listRoles: async (pathPrefix) => {
      const items = await paged("ListRoles", { PathPrefix: pathPrefix }, (xml) => blocks(tag(xml, "Roles") ?? "", "member"))
      return items.map((member) => ({ name: tag(member, "RoleName") ?? "", path: tag(member, "Path") ?? "/" }))
    },
    getRole,
    createRole: async (role) => {
      await call("CreateRole", {
        RoleName: role.name,
        Path: role.path,
        AssumeRolePolicyDocument: JSON.stringify(role.trust),
        PermissionsBoundary: role.boundary,
        MaxSessionDuration: String(role.maxSession),
        Description: role.description.slice(0, 1000),
        ...tagParams(role.tags),
      })
    },
    updateTrust: async (name, trust) => void (await call("UpdateAssumeRolePolicy", { RoleName: name, PolicyDocument: JSON.stringify(trust) })),
    putBoundary: async (name, boundary) => void (await call("PutRolePermissionsBoundary", { RoleName: name, PermissionsBoundary: boundary })),
    updateMaxSession: async (name, seconds) => void (await call("UpdateRole", { RoleName: name, MaxSessionDuration: String(seconds) })),
    tagRole: async (name, tags) => void (await call("TagRole", { RoleName: name, ...tagParams(tags) })),
    listAttached: async (name) => paged("ListAttachedRolePolicies", { RoleName: name }, (xml) => blocks(tag(xml, "AttachedPolicies") ?? "", "member").map((member) => tag(member, "PolicyArn") ?? "")),
    attach: async (name, arn) => void (await call("AttachRolePolicy", { RoleName: name, PolicyArn: arn })),
    detach: async (name, arn) => void (await call("DetachRolePolicy", { RoleName: name, PolicyArn: arn })),
    listInline: async (name) => paged("ListRolePolicies", { RoleName: name }, (xml) => blocks(tag(xml, "PolicyNames") ?? "", "member").map(xmlDecode)),
    getInline: async (name, policy) => {
      try {
        const xml = await call("GetRolePolicy", { RoleName: name, PolicyName: policy })
        return JSON.parse(decodeURIComponent(tag(xml, "PolicyDocument") ?? "%7B%7D")) as Table
      } catch (cause) {
        if (cause instanceof IamError && cause.code === "NoSuchEntity") return null
        throw cause
      }
    },
    putInline: async (name, policy, document) => void (await call("PutRolePolicy", { RoleName: name, PolicyName: policy, PolicyDocument: document })),
    deleteInline: async (name, policy) => void (await call("DeleteRolePolicy", { RoleName: name, PolicyName: policy })),
    deleteRole: async (name) => void (await call("DeleteRole", { RoleName: name })),
  }
}
