/**
 * Each person's own AWS roles, made by the control plane itself from its team (`aws_roles` in the
 * team's settings, core/team-defaults.ts): no deploy when someone joins or leaves.
 *
 * A sandbox's edge trades its maker's identity token from this control plane (an OIDC issuer) for
 * the maker's role at AWS STS (plugins/aws). For that, every person of the team has, for each
 * scope, `<path><person>-<scope>`, trusting only this control plane's tokens for them (aud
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
const PERSON_RE = /^[a-z0-9][a-z0-9_.-]{0,31}$/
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

/**
 * The team's `aws_roles`, checked: undefined when it says no path (no roles are made), a reason
 * when it can't be used.
 */
export const rolesConfigOf = (sections: Table): RolesConfig | undefined => {
  const raw = sections.aws_roles
  if (raw === undefined) return undefined
  if (!isTable(raw)) throw new Error("aws_roles is a table: aws_roles.path, provider_arn, boundary, deny, scopes")
  if (raw.path === undefined || raw.path === "") return undefined
  const path = String(raw.path)
  if (!PATH_RE.test(path) || path === "/" || path.length > 512) throw new Error(`aws_roles.path is an IAM path of its own, such as "/sbx-team/" (not "/"), not ${JSON.stringify(path)}`)
  const providerArn = String(raw.provider_arn ?? "")
  if (!ARN_RE.test(providerArn) || !providerArn.includes(":oidc-provider/")) throw new Error(`aws_roles.provider_arn is the ARN of an IAM OIDC identity provider (arn:aws:iam::ACCOUNT:oidc-provider/HOST), not ${JSON.stringify(providerArn)}`)
  const issuerHost = providerArn.slice(providerArn.indexOf(":oidc-provider/") + ":oidc-provider/".length)
  const boundary = String(raw.boundary ?? "")
  if (!MANAGED_ARN_RE.test(boundary)) throw new Error("aws_roles.boundary is required: the ARN of the permissions boundary every role made gets (arn:aws:iam::ACCOUNT:policy/NAME)")
  const deny = (Array.isArray(raw.deny) ? raw.deny : raw.deny === undefined ? [] : [raw.deny]).map((one, i) => {
    const statement = jsonOf(one, `aws_roles.deny[${i}]`)
    if (statement.Effect !== "Deny") throw new Error(`aws_roles.deny[${i}] is a statement with "Effect": "Deny"`)
    return statement
  })
  if (!isTable(raw.scopes) || !Object.keys(raw.scopes).length) throw new Error('aws_roles.scopes says the roles each person gets: { dev = { managed = ["arn:aws:iam::aws:policy/…"] } }')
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
  return { path, providerArn, issuerHost, boundary, deny, scopes }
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
      const name = `${person}-${scope}`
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
export const reconcileRoles = async (iam: IamClient, config: RolesConfig, people: ReadonlyArray<string>, now: () => Date = () => new Date()): Promise<ReconcileReport> => {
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
  for (const name of there) {
    if (wanted.has(name)) continue
    try {
      const state = await iam.getRole(name)
      if (!state || state.tags[MANAGED_TAG] !== MANAGED_VALUE) continue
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
