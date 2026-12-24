/**
 * The operations that are the control plane's own (not one sbx command each): who you are, what
 * it serves, the telemetry and dashboard views, secrets and ways in to a sandbox's port, and the
 * profiles' settings changed several at once. With the HTTP route each has had, and still has.
 */
import { tomlLiteral } from "./command-docs.ts"
import { OpError, PROFILE_PARAM, bool, int, list, nullable, object, open, str, type HttpBinding, type JsonSchema, type Operation } from "./operation.ts"

const profileOf = (input: Record<string, unknown>) => (typeof input.profile === "string" && input.profile ? input.profile : undefined)

/** A routed command's HTTP routes, by operation name: the REST resources that are one command each. */
export const COMMAND_ROUTES: Readonly<Record<string, ReadonlyArray<HttpBinding>>> = {
  profile_ls: [{ method: "GET", path: "/v1/profiles" }],
  profile_add: [{ method: "POST", path: "/v1/profiles", status: 201 }],
  profile_settings: [{ method: "GET", path: "/v1/profiles/{name}" }],
  profile_rm: [{ method: "DELETE", path: "/v1/profiles/{name}" }],
  profile_history: [{ method: "GET", path: "/v1/profiles/{name}/history" }],
  profile_rename: [{ method: "POST", path: "/v1/profiles/{name}/rename", body: { name: "new_name" } }],
  webhook_ls: [{ method: "GET", path: "/v1/profiles/{profile}/webhooks" }],
  webhook_add: [{ method: "POST", path: "/v1/profiles/{profile}/webhooks", status: 201 }],
  webhook_change: [{ method: "PATCH", path: "/v1/profiles/{profile}/webhooks/{name}" }],
  webhook_rm: [{ method: "DELETE", path: "/v1/profiles/{profile}/webhooks/{name}" }],
  webhook_test: [{ method: "POST", path: "/v1/profiles/{profile}/webhooks/{name}/test", status: 202 }],
  webhook_deliveries: [{ method: "GET", path: "/v1/profiles/{profile}/webhooks/{name}/deliveries" }],
  team_ls: [{ method: "GET", path: "/v1/team" }],
  team_add: [{ method: "POST", path: "/v1/team" }],
  team_change: [{ method: "PUT", path: "/v1/team/{name}" }],
  team_rm: [{ method: "DELETE", path: "/v1/team/{name}" }],
  team_email_add: [{ method: "POST", path: "/v1/team/{name}/emails" }],
  team_email_rm: [{ method: "DELETE", path: "/v1/team/emails/{email}" }],
  team_merge: [{ method: "POST", path: "/v1/team/{name}/merge" }],
  team_settings: [{ method: "GET", path: "/v1/team/settings" }],
  team_history: [{ method: "GET", path: "/v1/team/settings/history" }],
  team_set: [{ method: "PUT", path: "/v1/team/settings/{key}" }],
  team_unset: [{ method: "DELETE", path: "/v1/team/settings/{key}" }],
}

const PERSON = open(
  {
    person: str("their name in sbx: what sandboxes call them"),
    email: nullable(str("the email they signed in with")),
    admin: bool("whether they may change what is the team's"),
    signedIn: bool("false on a control plane nobody signs in to (a machine's own)"),
  },
  ["person", "admin", "signedIn"],
)

const TELEMETRY_FILTER = {
  sandbox: str("only this sandbox"),
  state: str("only sandboxes whose agent is in this state (working, waiting, idle, ...)"),
}

const LATEST = open(
  {
    profile: str("the profile"),
    sandbox: str("the sandbox"),
    owner: str("who made it"),
    event: str("what the last report was for (boot, heartbeat, sleep)"),
    reportedAt: str("when the sandbox reported it (ISO 8601)"),
    receivedAt: str("when the control plane received it (ISO 8601)"),
    stale: bool("no report for longer than expected: it may be asleep or gone"),
    agentActive: bool("whether a coding agent is working in it"),
    agentState: str("the agents' state: working, waiting, idle, none, ..."),
    agentSessionCount: int("how many agent sessions it has"),
    agentApps: list({ type: "string" }, "which agents (claude, codex, ...)"),
    hardware: open({}, [], "CPU, memory, power"),
    sessions: list(open({}), "each agent session's state"),
  },
  ["profile", "sandbox"],
)

const MONITORED = open(
  {
    sandbox_id: str("its id"),
    name: str("its name"),
    type: str("dev, preview, ..."),
    owner: str("who made it"),
    team: nullable(str("its team, from the team tag, [tags] team, or SBX_DASHBOARD_TEAM")),
    project: str("its project or repo"),
    status: str("awake, asleep, ..."),
    active: bool("whether it is running now"),
    source: str("where it was read: sbx-state or sbx-tracking"),
    provider: nullable(str("modal, nitro, exe")),
    repo: nullable(str("its repo")),
    branch: nullable(str("its branch")),
    created_at: str("when it was made"),
    woke_at: nullable(str("when it last woke")),
    slept_at: nullable(str("when it last slept")),
    tags: { type: "object", additionalProperties: { type: "string" }, description: "its tags" },
  },
  ["sandbox_id", "name", "status"],
)

const DASHBOARD_FILTERS: Record<string, JsonSchema> = {
  type: str("only these types (comma-separated)"),
  owner: str("only these owners (comma-separated)"),
  team: str("only these teams (comma-separated)"),
  project: str("only these projects (comma-separated)"),
  status: str("only these statuses (comma-separated)"),
  state: str("only these states (comma-separated)"),
  provider: str("only these providers (comma-separated)"),
  source: str("only from these sources: sbx-state, sbx-tracking"),
  q: str("text anywhere in a sandbox's name, owner, repo or tags"),
}

const searchOf = (input: Record<string, unknown>, keys: ReadonlyArray<string>) => {
  const search = new URLSearchParams()
  for (const key of keys) if (input[key] !== undefined && input[key] !== null && input[key] !== "") search.set(key, String(input[key]))
  return search
}

export const resourceOperations = (): Operation[] => [
  {
    name: "about",
    title: "What this control plane is",
    description: "What this control plane is: sbxctl's version, the profiles it serves, the default one, and how people sign in. Needs no sign-in.",
    group: "control",
    input: object({}),
    output: open(
      {
        name: str('"sbxctl"'),
        version: str("its version"),
        profiles: list({ type: "string" }, "the profiles it serves"),
        defaultProfile: str("the profile a request that names none is about"),
        signIn: nullable(open({ issuer: str("where people sign in"), clientId: str("the client they sign in to") })),
      },
      ["name", "version", "profiles"],
    ),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1" }],
    run: async (ctx) => ctx.kit.about(),
  },
  {
    name: "me",
    title: "Who you are",
    description: "Who the control plane takes you to be in a profile: your name in sandboxes, your email, and whether you are an admin there.",
    group: "control",
    input: object({ profile: PROFILE_PARAM }),
    output: PERSON,
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/me" }],
    run: async (ctx, input) => ctx.kit.me(ctx, profileOf(input)),
  },
  {
    name: "config",
    title: "The profiles, as your machine uses them",
    description: "Every profile you may use, as sections of a config.toml, with your own settings in: what `sbx login` gives a machine.",
    group: "profiles",
    input: object({ profile: PROFILE_PARAM }),
    output: open({ defaultProfile: str("the default profile"), profiles: { type: "object", additionalProperties: { type: "object" }, description: "each profile's sections, by name" }, person: str("your name in sbx") }, ["profiles"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/config" }],
    run: async (ctx, input) => ctx.kit.config(ctx, profileOf(input)),
  },
  {
    name: "commands",
    title: "Every command",
    description: "Every sbx command (the command table), and the ones the profile's plugins add, with where each runs.",
    group: "control",
    input: object({ profile: PROFILE_PARAM }),
    output: open({ commands: list(open({ name: str("as typed after `sbx`"), args: str("its arguments"), summary: str("what it does") }, ["name"]), "the command table"), profile: str("the profile"), pluginCommands: list(open({ name: str("its name"), plugin: str("whose") }, ["name"]), "the profile's plugins' commands") }, ["commands"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/commands" }],
    run: async (ctx, input) => ctx.kit.commands(ctx, profileOf(input)),
  },
  {
    name: "profile_update",
    title: "Change several settings of a profile",
    description:
      "Change a profile's settings in one go: each of `set` as `profile_set` would, then each of `unset`, in order. What was changed before one is refused stays changed, and is said. With `team`, for everyone, also what is otherwise each person's own.",
    group: "profiles",
    input: object(
      {
        name: str("the profile"),
        set: { type: "object", description: 'settings to set, by SECTION.KEY: { "sleep.idle_minutes": 60, "sandbox.repo": "acme/app" }', additionalProperties: true },
        unset: list({ type: "string" }, "settings to take out again, by SECTION.KEY"),
        team: bool("for everyone, also a setting that is otherwise each person's own (its maker's or an admin's)"),
      },
      ["name"],
    ),
    output: open({ profile: str("the profile"), changes: list(open({}), "what each change printed") }, ["profile", "changes"]),
    effect: "change",
    idempotent: true,
    http: [{ method: "PATCH", path: "/v1/profiles/{name}" }],
    run: async (ctx, input) => {
      const name = String(input.name ?? "")
      const set = (input.set ?? {}) as Record<string, unknown>
      const unset = (input.unset ?? []) as unknown[]
      if (typeof set !== "object" || set === null || Array.isArray(set) || !Array.isArray(unset) || unset.some((key) => typeof key !== "string")) throw new OpError(400, '{ "set": { "section.key": value }, "unset": ["section.key"] }')
      const steps = [
        ...Object.entries(set).map(([key, value]) => {
          if (value === undefined || value === null) throw new OpError(400, "a setting is set to a value (to take one out: unset)")
          return { argv: ["profile", "set", name, key], value: tomlLiteral(value) }
        }),
        ...(unset as string[]).map((key) => ({ argv: ["profile", "unset", name, key], value: undefined })),
      ]
      if (!steps.length) throw new OpError(400, 'nothing to change: { "set": {...} } or { "unset": [...] }')
      const changes: unknown[] = []
      for (const step of steps) {
        const argv = [...step.argv, ...(input.team ? ["--team"] : []), "--json", ...(step.value !== undefined ? ["--", step.value] : [])]
        const done = await ctx.kit.command(ctx, name, argv)
        if (done.exit !== 0) {
          const said = done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `sbx ${argv.slice(0, 2).join(" ")} failed (exit ${done.exit})`
          throw new OpError(done.exit === 1 || done.exit === 2 ? (/only an admin|only they|is not yours|may not/.test(said) ? 403 : 400) : 502, said, { error: said, changes })
        }
        changes.push(done.document ?? {})
      }
      return { profile: name, changes }
    },
  },
  {
    name: "secret",
    title: "Keep, look for or take away a secret",
    description:
      "A secret of a profile's sandbox provider: `has` says whether it is kept, `put` keeps it (its values, NAME: text), `rm` takes it away. A person keeps and takes away their own (a profile names it p.{person}.NAME); one that is the team's is an admin's. A secret is never read back.",
    group: "profiles",
    input: object(
      {
        profile: PROFILE_PARAM,
        action: { type: "string", enum: ["has", "put", "rm"], description: "has: whether it is kept; put: keep it; rm: take it away" },
        name: str("the secret's name: letters, digits, dashes, dots and underscores"),
        values: { type: "object", additionalProperties: { type: "string" }, description: "for put: its values, NAME: text (64 KB at most)" },
        provider: str("which of the profile's providers (without it, its first)"),
      },
      ["action", "name"],
    ),
    output: open({ has: bool("whether it is kept"), removed: bool("whether one was taken away") }),
    effect: "change",
    http: [{ method: "POST", path: "/v1/secret" }],
    run: async (ctx, input) => ctx.kit.secret(ctx, profileOf(input), input),
  },
  {
    name: "connect",
    title: "A way in to a sandbox's port",
    description:
      "A way in to a port of a running sandbox, for a program to connect to: where the provider has a proxy of its own, its URL with a token (send it as `header`, Authorization by default); where the way in lives with this control plane, a WebSocket path here (`carry`) and its token. The first lasts until its token expires, also when whoever asked is taken off the team meanwhile; the second ends then. Name the sandbox (`sandbox`), or its instance (`instance`).",
    group: "sandboxes",
    input: object(
      {
        profile: PROFILE_PARAM,
        sandbox: str("the sandbox, by name: it has to be awake"),
        instance: str("or its instance's id, as the provider has it"),
        port: int("the port in the sandbox", { minimum: 1, maximum: 65535 }),
        provider: str("which of the profile's providers it runs on (without it, its first)"),
        metadata: str("JSON the sandbox is told about who connects: { \"from\": \"...\" }"),
      },
      ["port"],
    ),
    output: open({ url: str("where to connect"), token: str("the token to send"), header: str("the header to send it in"), carry: str("a WebSocket path on this control plane, for a way in it carries") }, ["token"]),
    effect: "change",
    openWorld: true,
    http: [{ method: "POST", path: "/v1/connect" }],
    run: async (ctx, input) => ctx.kit.connect(ctx, profileOf(input), input),
  },
  {
    name: "telemetry_ls",
    title: "The sandboxes' latest telemetry",
    list: { items: "sandboxes", key: ["sandbox"], text: ["sandbox", "owner", "agentState", "agentApps", "event"] },
    description: "What each of the profile's sandboxes last reported: hardware, and whether an agent is working in it.",
    group: "telemetry",
    input: object({
      profile: PROFILE_PARAM,
      ...TELEMETRY_FILTER,
      active: bool("only those whose agent is working (true) or not (false)"),
      staleSeconds: int("a report older than this many seconds is stale", { minimum: 1 }),
    }),
    output: open({ profile: str("the profile"), dialect: str("postgres or sqlite"), database: str("where it is kept"), sandboxes: list(LATEST, "each sandbox's latest report") }, ["profile", "sandboxes"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/telemetry" }],
    run: async (ctx, input) => ctx.kit.telemetry.list(ctx, profileOf(input), input),
  },
  {
    name: "telemetry_agents",
    title: "The agents' sessions",
    list: { items: "sessions", key: ["sandbox", "source", "sessionId", "recordId"], text: ["sandbox", "app", "state", "title", "label"] },
    description: "Every coding agent session the profile's sandboxes reported: which app, its state, what it is doing.",
    group: "telemetry",
    input: object({ profile: PROFILE_PARAM, ...TELEMETRY_FILTER, app: str("only this agent (claude, codex, ...)") }),
    output: open({ profile: str("the profile"), sessions: list(open({ sandbox: str("the sandbox"), source: str("what reported it: rex or psp"), recordId: str("the session's record"), sessionId: str("the agent's own id for it"), app: nullable(str("the agent")), state: str("its state"), title: nullable(str("what it is about")), updatedAt: str("when it last changed") }), "the sessions") }, ["profile", "sessions"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/telemetry/agents" }],
    run: async (ctx, input) => ctx.kit.telemetry.agents(ctx, profileOf(input), input),
  },
  {
    name: "telemetry_show",
    title: "One sandbox's telemetry",
    description: "One sandbox's latest report, and (with `history`) its earlier ones.",
    group: "telemetry",
    input: object(
      {
        profile: PROFILE_PARAM,
        sandbox: str("the sandbox"),
        history: int("how many earlier reports to give too (0 to 1000)", { minimum: 0, maximum: 1000 }),
        since: str("only reports since then (ISO 8601)"),
        staleSeconds: int("a report older than this many seconds is stale", { minimum: 1 }),
      },
      ["sandbox"],
    ),
    output: open({ profile: str("the profile"), sandbox: str("the sandbox"), latest: LATEST, history: list(open({}), "earlier reports, the newest first") }, ["profile", "sandbox"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/telemetry/{sandbox}" }],
    run: async (ctx, input) => ctx.kit.telemetry.sandbox(ctx, profileOf(input), String(input.sandbox ?? ""), input),
  },
  {
    name: "telemetry_rm",
    title: "Forget a sandbox's telemetry",
    description: "Delete what a sandbox reported (its maker's or an admin's to do).",
    group: "telemetry",
    input: object({ profile: PROFILE_PARAM, sandbox: str("the sandbox") }, ["sandbox"]),
    output: open({ deleted: bool("true"), profile: str("the profile"), sandbox: str("the sandbox") }, ["deleted"]),
    effect: "destroy",
    idempotent: true,
    http: [{ method: "DELETE", path: "/v1/telemetry/{sandbox}" }],
    run: async (ctx, input) => ctx.kit.telemetry.remove(ctx, profileOf(input), String(input.sandbox ?? "")),
  },
  {
    name: "dashboard_sandboxes",
    title: "Every sandbox you may see, across profiles",
    list: { items: "sandboxes", key: ["sandbox_id"], text: ["name", "owner", "team", "project", "status", "provider", "repo", "branch", "tags"] },
    description: "The dashboard's view: every sandbox of every profile you may use (an admin: all), merged from where sbx keeps them and the tracking table, with facets and a summary.",
    group: "dashboard",
    input: object({ ...DASHBOARD_FILTERS, groupBy: str("summarize by this field: owner, team, project, provider, type, status") }),
    output: open({ fetchedAt: str("when (ISO 8601)"), sandboxes: list(MONITORED, "the sandboxes"), facets: open({}, [], "the values each filter can take"), summary: open({}, [], "counts"), sources: open({}, [], "what each source gave") }, ["sandboxes"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/dashboard/sandboxes" }],
    run: async (ctx, input) => ctx.kit.dashboard.sandboxes(ctx, searchOf(input, [...Object.keys(DASHBOARD_FILTERS), "groupBy"])),
  },
  {
    name: "dashboard_sandbox",
    title: "One sandbox, as the dashboard has it",
    description: "One sandbox of the dashboard's view, by its sandbox_id or its name.",
    group: "dashboard",
    input: object({ id: str("its sandbox_id, or its name") }, ["id"]),
    output: open({ sandbox: MONITORED }, ["sandbox"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/dashboard/sandboxes/{id}" }],
    run: async (ctx, input) => ctx.kit.dashboard.sandbox(ctx, String(input.id ?? "")),
  },
  {
    name: "dashboard_history",
    title: "How many sandboxes there were, over time",
    description: "The dashboard's history: counts of sandboxes over time, from snapshots taken every 15 minutes.",
    group: "dashboard",
    input: object({
      ...DASHBOARD_FILTERS,
      range: str("how far back: 24h, 7d, 30d"),
      seriesBy: str("a series for each value of this field"),
      basis: str("what is counted"),
    }),
    output: open({}, [], "the series"),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/dashboard/history" }],
    run: async (ctx, input) => ctx.kit.dashboard.history(ctx, searchOf(input, [...Object.keys(DASHBOARD_FILTERS), "range", "seriesBy", "basis"])),
  },
  {
    name: "board_ls",
    title: "The boards you may use",
    description: "Each profile's message board you may use (a board for people and their sandboxes' agents), with its address. Its own operations are the board_* ones.",
    group: "board",
    input: object({ profile: PROFILE_PARAM }),
    output: open({ profiles: list(open({ profile: str("the profile"), url: str("its board's address") }, ["profile", "url"]), "the boards") }, ["profiles"]),
    effect: "read",
    idempotent: true,
    http: [{ method: "GET", path: "/v1/board" }],
    run: async (ctx, input) => ctx.kit.boards(ctx, profileOf(input), ""),
  },
]
