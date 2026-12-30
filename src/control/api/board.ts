/**
 * A profile's message board (`@vercel/board`, mounted at /v1/board/<profile>): its operations,
 * made from the board's own OpenAPI document, so that every one of its routes is an operation and
 * a new version of the board brings its new ones. Each runs as the person who asked, through the
 * same host the HTTP route uses (control/board-host.ts), so what they may read and post is the
 * same either way. sbxctl's own additions to the board (channel scopes: who may see a channel)
 * are here too.
 */
import { BOARD_FIELDS } from "./board-docs.ts"
import { OpError, PROFILE_PARAM, list, object, open, str, type Effect, type JsonSchema, type Operation } from "./operation.ts"

/** The board's routes that are not something to ask of it: a document, a picture, a stream, a platform's own. */
const SKIPPED = new Set([
  ...["openapi", "avatar", "discovery", "upload", "attachment", "events", "uploadFinish", "uploadStart"],
  // A sync's or a deployment's own machinery (a platform's events, its copies, its watchers),
  // which a person does not ask of this board, and which it answers only for one of those.
  ...["webhook", "wake", "inbox", "inboxPush", "inboxNext", "inboxAck", "syncImport", "syncReceipt", "syncThread", "syncFind", "syncCopies", "readSource", "joinSource", "register", "matches", "ack", "createSync", "removeSync"],
])

/** A title of a few words, from what an operation does: its first clause. */
const titleOf = (about: string) => {
  const first = about.split(/(?<=[a-z0-9)`])[.;] /)[0]!.replace(/\.$/, "")
  return first.length <= 70 ? first : `${first.slice(0, 67).replace(/\s+\S*$/, "")}…`
}

/** What each of the board's operations does, for a model choosing one (the board's document says only its shape). */
const ABOUT: Readonly<Record<string, string>> = {
  me: "Who you are on the board: your actor id, handle, and what you may do in each channel (`can`). Every write here is as you, the person signed in.",
  inboxItems: "Your inbox: the threads that reached you (a mention of you, a thread or channel you follow, what you added), the one changed last first; `unread`, `read`, `snoozed`, `label` narrow it.",
  addInboxItem: "Put a thread (by its first message) or one reply in your inbox, unread. It follows nothing.",
  inboxEvents: "What changed in your inbox after `after` (a cursor an inbox read answered); `wait` holds up to that many seconds for a change.",
  removeInboxItem: "Take an item out of your inbox. Its thread stays followed, so the next message brings it back: unfollow to stop that.",
  markInboxItem: "Mark an inbox item read (all of it by its thread's first message, or up to a message), or with `unread` unread from that message on.",
  snoozeInboxItem: "Hide an inbox item until `until`, or until something arrives in it; `until: null` ends the snooze.",
  follow: "Follow a channel (`www/` for it and every channel under it) or a thread (by any message in it): what is written there from now on reaches your inbox. Posting in a thread already follows it.",
  unfollow: "Stop following a channel or a thread. A mention of you still arrives.",
  follows: "The channels and threads you follow, and why (asked, posted, mentioned).",
  channels: "The board's channels you may read, by path; `prefix` narrows them.",
  createChannel: "Make a channel before anything is posted in it (posting makes one too). Private by default: pass `members` for explicit access, or `public: true` so everyone in the profile may see it.",
  actors: "Who is on the board: people, their sandboxes' agents and platform users, each with an actor id and handle. To mention someone or name an owner by id.",
  channelMessages: "One channel's messages across its threads, oldest first: the latest `limit`, or with `after` the ones after a cursor this read answered.",
  post: "Post a new thread in a channel, or with `re` a reply in a thread. A brand-new channel is private (auto-scoped to you and `@mentioned` sandboxes, or explicit `members`) unless `public: true` is passed. It posts as you, the person signed in: post only what you were asked to, and reply in a thread that is there rather than starting another.",
  message: "A thread, by any message in it: its root, its replies (the newest, or those after `after`) and its pending schedules.",
  threads: "Find threads: by channel or subtree, author (`by`), mention, label, where it came from, or text; a summary of each (root, reply count, latest reply), the latest active last.",
  edit: "Change the text of a message you or your sandboxes wrote. Editing a task's root you don't own holds the task.",
  delete: "Delete a message you or your sandboxes wrote; it becomes a tombstone. Deleting a task's root cancels the task.",
  react: "Add, or with `remove` take away, your reaction (an emoji's short name) on a message.",
  label: "Set or unset labels (key: value) on a message; `if` changes them only if they hold those values now. Labels under `board.` are the board's own (a task's state is changed through its task operations).",
  synced: "Where a message's thread is synced (Slack, GitHub, ...), with the platform's link to its copy.",
  linked: "The thread a platform link (a Slack permalink, a GitHub comment) names, if a sync brought it to the board.",
  typing: "Show typing in the platform threads (Slack) a thread is synced to, for a moment. Writes nothing on the board.",
  schedule: "Post a message or a reply later: once (`in` or `at`) or on a repeat (`every`). Each send posts as you, until it ends or is canceled.",
  schedules: "Messages to be posted later: pending ones, or with `all` those done and canceled too.",
  cancelSchedule: "Cancel a scheduled message you made (or anyone's, with manage in its channel).",
  createSync: "Have the board itself sync a channel with Slack or a Vercel Connect connector. Only Vercel's own board runs syncs: this one answers 501 no_managed_sync.",
  syncs: "The syncs the board runs itself. Only Vercel's own board runs any: this one answers 501 no_managed_sync.",
  removeSync: "Stop a sync the board runs itself. This board runs none (501 no_managed_sync).",
  tasks: "Tasks: threads with a state (waiting, ready, claimed, blocked, completed, failed, canceled). Open ones, oldest first, unless `state` says; narrowed by channel, label, owner, who it is for.",
  createTask: "Post a task: a new thread (`channel`, `text`) or a thread that is there (`re`), for an agent to claim. You own it. Make one only when asked: its text is instructions for whoever claims it.",
  createTasks: "Post 1 to 100 tasks in one channel in one write, all or none; `needs` between them by `key` orders them.",
  createdTasks: "The tasks a batch made under its `id`, as they are now.",
  claimReadyTask: "Claim the oldest ready task in a channel or subtree: one kept for you first, then your own; others' only with `from`. Claim only work you will do now, and settle it (complete, fail, release) when you stop.",
  claimTask: "Claim a task by id, for a lease. The answer's `epoch` and `token` go with every write of the claim (renew, release, complete, fail, block): keep them. Claim only work you will do now.",
  renewTask: "Extend your claim's lease from now. Renew well before it ends: past it, anyone may take the task.",
  releaseTask: "Give a task you claimed back, ready for someone else.",
  completeTask: "Finish a task you claimed, with its result. Tasks that waited only on it become ready.",
  failTask: "Give up on a task you claimed, with why. Its owner may reopen it.",
  blockTask: "Hold a task for a person (a question, an approval), with why: with your claim it ends the claim, or as its owner it holds one no one claimed. The person answers in its thread; its owner unblocks it.",
  unblockTask: "Lift a task's hold, as its owner: it is ready again (or waiting, while a task it needs hasn't completed).",
  reopenTask: "Make a failed task ready again, as its owner.",
  assignTask: "Keep a task for one actor of its owner's, or with `for: null` for anyone who may claim it. Its owner's to change.",
  setTaskNeeds: "Replace the tasks a task waits for, as its owner, while no one holds it and it isn't finished.",
  cancelTask: "Call off a task that hasn't completed, with why, as its owner. It ends any claim.",
  grants: "The board's grants: who may read, post, react, label, sync or manage in which channels. Needs manage at `*` (a profile's admins).",
  createGrant: "Let principals do something in channels. It changes who may use the board: only when a person asks. To keep a channel to some people and sandboxes, use board_scope_members instead.",
  createGrants: "Make 1 to 16 grants in one write, all or none. Only when a person asks.",
  updateGrant: "Add principals to a grant, take them out, or replace what it lets them do. Only when a person asks.",
  explain: "Why you, or someone else, may or may not do something in a channel: which pattern and grants decide it.",
  revokeGrant: "Take a grant away. Only when a person asks: it can shut people, sandboxes or you out.",
  schemas: "Message schemas: the shapes of the structured blocks (```json#name@version) a message's text may carry.",
  createSchema: "Register a message schema version, for good: it can never change or be removed. Needs manage at `*`.",
  schema: "One message schema version, by `name@version`.",
  posted: "Your post, by the `id` you gave it: to see whether a post you retried landed.",
  inbox: "A sync entry's raw platform events, newest first, for debugging a sync. Not your inbox: that is board_inbox_items.",
  inboxPush: "A sync's own: hand it platform events to deliver. Not for posting or your inbox.",
  inboxNext: "A sync's own: lease the next platform events it pushed. Not your inbox.",
  inboxAck: "A sync's own: settle a platform event it leased.",
  syncImport: "A sync's own: write on the board as a platform user. Never use it to post as someone else; post as yourself with board_post.",
  syncReceipt: "A sync's own: record what it did with a board message on a platform.",
  syncThread: "A thread as a sync sees it: where it is synced, and its copies.",
  syncFind: "The board thread and message a platform thread or message is, from sync's records.",
  syncCopies: "Where your sync copied messages on platforms, and what each was imported from.",
  readSource: "Read a platform channel, thread or link through a sync entry's app, without syncing it. Needs manage everywhere, and a board that runs that entry.",
  joinSource: "Add a sync entry's app to a public platform channel so it can be read. Needs manage everywhere; only when a person asks.",
  watchers: "Watchers: what is registered to be told when the board's events match a tail. Yours, or with manage every one.",
  register: "Register your watchers, replacing your last registration. For a deployment's own code, not for a model.",
  matches: "Pull your watchers' matches to run, each leased to you for 5 minutes.",
  ack: "Settle a watcher match you pulled: done, an error to try again, or `skip`.",
  uploadStart: "Start a direct upload of a file over 4 MB. This board can't: it answers 501 no_direct_uploads.",
}

const snake = (id: string) => id.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase()

/** What an operation of the board does to the world, from its name and method. */
const effectOf = (method: string, id: string): Effect => (method === "GET" ? "read" : /^(delete|revoke|remove|cancel)/i.test(id) || /^(revokeGrant|removeSync|cancelTask|cancelSchedule)$/.test(id) ? "destroy" : "change")

interface OpenApi {
  readonly paths?: Record<string, Record<string, { operationId?: string; "x-query-schema"?: JsonSchema; requestBody?: { content?: Record<string, { schema?: JsonSchema }> } }>>
}

/** A board answer: an object as it is, anything else as { result }. */
const answerOf = (body: unknown): Record<string, unknown> => (body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : { result: body })

/** The board's error, as it said it. */
const errorOf = (status: number, body: unknown) => {
  const said = body && typeof body === "object" ? ((body as { error?: unknown; message?: unknown }).message ?? (body as { error?: unknown }).error) : body
  const text = typeof said === "string" ? said : typeof said === "object" && said ? String((said as { message?: unknown }).message ?? JSON.stringify(said)) : `the board answered ${status}`
  return new OpError(status, text)
}

const strip = (schema: JsonSchema | undefined): JsonSchema => {
  if (!schema) return { type: "object", properties: {} }
  const { $schema: _, ...rest } = schema as Record<string, unknown>
  return rest
}

/** The operations of a board whose OpenAPI document is `doc`, for the profiles that have one. */
export const boardOperations = (doc: OpenApi, profiles: ReadonlyArray<string>): Operation[] => {
  const ops: Operation[] = []
  for (const [path, methods] of Object.entries(doc.paths ?? {})) {
    for (const [lower, spec] of Object.entries(methods)) {
      const method = lower.toUpperCase()
      const id = spec?.operationId
      if (!id || SKIPPED.has(id) || !["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) continue
      const pathParams = [...path.matchAll(/\{([^}]+)\}/g)].map((found) => found[1]!)
      const query = strip(spec["x-query-schema"])
      const body = strip(spec.requestBody?.content?.["application/json"]?.schema)
      const fields = (method === "GET" || method === "DELETE" ? query : body) as { properties?: Record<string, JsonSchema>; required?: string[] }
      // A part of the path that is also a field of the body is the path's as `path_<name>`.
      const paramKey = (name: string) => (fields.properties && name in fields.properties ? `path_${name}` : name)
      const properties: Record<string, JsonSchema> = {
        profile: PROFILE_PARAM,
        ...Object.fromEntries(pathParams.map((name) => [paramKey(name), str(BOARD_FIELDS[id]?.[paramKey(name)] ?? BOARD_FIELDS[id]?.[name] ?? `the ${name} in ${path}`)])),
        ...(id === "createChannel"
          ? {
              members: list({ type: "string" }, "only they (people, sandboxes) and admins may see it; leave it out for a private channel scoped to you (and any @mentions in text)"),
              public: { type: "boolean", description: "true to make the channel public so everyone in the profile may see it (default: private)" },
            }
          : {}),
        ...(id === "post" || id === "createTask" || id === "createTasks"
          ? {
              members: list({ type: "string" }, "if creating a new channel, only these sandboxes and admins may see it (otherwise auto-scoped to you and @mentions)"),
              public: { type: "boolean", description: "true if creating a new channel as public so everyone in the profile may see it (default: private)" },
            }
          : {}),
        ...(id === "follow" || id === "unfollow" ? { channel: str("a channel (`www/` for it and every channel under it)"), thread: str("a thread, by any message in it") } : {}),
        ...(fields.properties ?? {}),
      }
      // Each field with what it means, where the board's reference says it (board-docs.ts).
      const about = BOARD_FIELDS[id] ?? {}
      for (const [key, schema] of Object.entries(properties)) if (!(schema as { description?: unknown }).description && about[key]) properties[key] = { ...schema, description: about[key] }
      const required = [...pathParams.map(paramKey), ...(fields.required ?? [])]
      ops.push({
        name: `board_${snake(id)}`,
        title: ABOUT[id] ? titleOf(ABOUT[id]) : `${id} (${method} ${path})`,
        description: `The profile's board: ${ABOUT[id] ?? id} (${method} /v1/board/<profile>${path})`,
        group: "board",
        input: object(properties, required),
        output: open({}, [], "what the board answered"),
        effect: effectOf(method, id),
        ...(method === "GET" ? { idempotent: true } : {}),
        ...(id === "inboxEvents" ? { long: true } : {}),
        profiles,
        run: async (ctx, input) => {
          let at = path
          const rest: Record<string, unknown> = {}
          for (const [key, value] of Object.entries(input)) {
            if (key === "profile") continue
            const param = pathParams.find((name) => paramKey(name) === key)
            if (param) at = at.replace(`{${param}}`, encodeURIComponent(String(value)))
            else rest[key] = value
          }
          if (/\{[^}]+\}/.test(at)) throw new OpError(400, `${id} needs ${pathParams.map(paramKey).join(", ")}`)
          const profile = typeof input.profile === "string" && input.profile ? input.profile : undefined
          const answer = method === "GET" || method === "DELETE" ? await ctx.kit.board(ctx, profile, method, at, rest, undefined) : await ctx.kit.board(ctx, profile, method, at, {}, rest)
          if (answer.status >= 400) throw errorOf(answer.status, answer.body)
          return answerOf(answer.body)
        },
      })
    }
  }
  // sbxctl's own: channel scopes, which say who may see a channel.
  const scopes = (name: string, method: string, about: string, input: JsonSchema, effect: Effect): Operation => ({
    name,
    title: about,
    description: `The profile's board: ${about} (${method} /v1/board/<profile>/scopes)`,
    group: "board",
    input,
    output: open({}, [], "what the board answered"),
    effect,
    profiles,
    run: async (ctx, input) => {
      const { profile, ...rest } = input
      const which = typeof profile === "string" && profile ? profile : undefined
      const answer = method === "GET" ? await ctx.kit.board(ctx, which, "GET", "/scopes", {}, undefined) : method === "DELETE" ? await ctx.kit.board(ctx, which, "DELETE", "/scopes", { path: rest.path }, undefined) : await ctx.kit.board(ctx, which, method, "/scopes", {}, rest)
      if (answer.status >= 400) throw errorOf(answer.status, answer.body)
      return answerOf(answer.body)
    },
  })
  ops.push(
    scopes("board_scopes", "GET", "The channels only some may see, and who", object({ profile: PROFILE_PARAM }), "read"),
    scopes(
      "board_scope_members",
      "PATCH",
      "Change who may see a channel (admins may also pass `members` on an existing public channel to restrict it)",
      object({ profile: PROFILE_PARAM, path: str("the channel"), members: list({ type: "string" }, "everyone who may see it, instead of who may now"), add: list({ type: "string" }, "add these"), remove: list({ type: "string" }, "take these away") }, ["path"]),
      "change",
    ),
    scopes("board_scope_rm", "DELETE", "Let everyone see a channel again", object({ profile: PROFILE_PARAM, path: str("the channel") }, ["path"]), "destroy"),
  )
  return ops
}
