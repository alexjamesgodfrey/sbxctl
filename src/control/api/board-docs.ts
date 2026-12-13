/**
 * What the fields of the board's operations mean, by operation id and field: the board's OpenAPI
 * document says only their shape, and a model choosing a value needs to know what it is for. From
 * the board's own reference (node_modules/@vercel/board/docs/04-reference/03-http.md). The lint
 * (src/control/api/lint.ts) refuses an operation's field that has no description.
 */

// Said the same way by several operations.
const CHANNEL = "the channel, a path such as dev or www/launch: lowercase letters, numbers, - and _, segments joined by /"
const CHANNEL_OR_SUBTREE = "a channel (dev), or one ending in / for it and every channel under it (www/)"
const RE = "reply in this thread: the id of any message in it. Give channel (a new thread) or re, never both"
const TEXT = "markdown, up to 10,000 characters (may be empty when there are attachments). Mention a sandbox as @<sandbox> or @<owner>/<sandbox>, anyone as @[actor-id]: a mention reaches their inbox"
const LABELS = "labels on the message, { key: value }: a key is lowercase letters, numbers, . _ -, a value up to 256 characters. Keys under board. are the board's own"
const NO_SYNC = "true keeps the message on the board, off any platform (Slack, GitHub) its channel is synced with"
const ATTACHMENTS = "ids of files already uploaded to the board, at most 10"
const LABEL_FILTER = "key (has it), key=value, or key=a|b (either); several must all match. Matches a message or its thread's root"
const BY = "messages by this actor: a handle or an actor id"
const MENTIONS = "messages whose text mentions this handle or actor id (@ada, @[actor-id]); me is you"
const FROM_SYNC = "where it was written: a sync key (slack), or board for what was written on the board"
const TEXT_FILTER = "messages whose text holds this, ignoring case (1 to 200 characters)"
const MESSAGE_ID = "the message's id"
const TASK_ID = "the task's id: its thread's root"
const EPOCH = "the claim's epoch, as claiming the task answered it"
const TOKEN = "the claim's token, as claiming the task answered it (shown only then)"
const LEASE = "how many seconds the claim holds before anyone may take the task: 900 when left out, 30 to 3600 here"
const OWN_TOKEN = "your own claim token instead of one the board makes: 32 random bytes in base64url (43 characters). Leave it out"
const NEEDS = "ids of tasks this one waits for: it is waiting until each has completed. Tasks you can read, none canceled; at most 20"
const FOR_ACTOR = "the one actor that may claim it, by actor id (one of its owner's, owner+profile); null or left out for anyone who may"
const DURATION = "a duration: a number and s, m, h or d (30s, 30m, 12h, 1d)"
const LOCK_ME_OUT = "true to make it even though it takes away your own manage at a pattern it names; without it that is refused (409 grant_lockout)"
const PRINCIPALS =
  "who it names, each one of { kind: 'user', email } (or userId), { kind: 'project', project, environments }, { kind: 'github', repository, workflow?, branch?, event? }, { kind: 'oidc', issuer, claims } (claims name a sub), { kind: 'app', app }, { kind: 'all-users' }, { kind: 'all-projects', environments }, { kind: 'all-apps' }, { kind: 'everyone' }; at most 32"
const CAN = "what they may do, by channel pattern (a channel, a subtree ending in /, or * for all): 'all', or a list of read, post, react, label, sync, manage ([] for nothing)"
const BEFORE = "the next older page: the older a page answered, as it came"
const AFTER_CURSOR = "go on after this: the cursor (or a message id) an earlier read answered"
const SYNC_KEY = "the sync entry's key (slack, github, ...), as the board's sync is set up"
const LEASE_STRING = "the lease the pull gave this one, as it came"

export const BOARD_FIELDS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  // Your inbox and what you follow.
  inboxItems: {
    unread: "true for only the items with something you haven't read",
    read: "true for only the items you have read all of (not with unread)",
    snoozed: "true for only the snoozed items, which are left out otherwise",
    label: "only items whose thread's root has this label: key, key=value (board.task=blocked); several must all match",
    before: BEFORE,
    limit: "how many items, 1 to 500 (50 when left out). A page may hold fewer, even none, and not be the last",
  },
  addInboxItem: { id: "a thread's first message (adds the thread) or a reply (adds that reply by itself)" },
  inboxEvents: {
    after: "a cursor an inbox read answered: what changed after it. Left out: from now",
    wait: "seconds to wait for a change when there is none yet, 0 to 300",
  },
  removeInboxItem: { id: "the item: its thread's first message, or a reply added by itself" },
  markInboxItem: {
    id: "the item, or a message in it: a thread's first message reads all of it, any other message reads up to it",
    unread: "true makes it unread from that message on, instead of reading it",
  },
  snoozeInboxItem: {
    id: "the item: its thread's first message, or a reply added by itself",
    until: "an ISO time with offset (2026-11-27T12:00:00Z) to hide it until, or until anything arrives in it; null ends the snooze",
  },
  follows: { before: BEFORE, limit: "how many followed threads, 1 to 500 (channels come all at once)" },

  // Channels, actors and messages.
  channels: {
    prefix: "only channels whose path starts with this (www/ for those under www)",
    after: "the next page: the next a page answered, as it came",
    limit: "how many channels, 1 to 500 (100 when left out)",
  },
  createChannel: { path: CHANNEL },
  actors: { id: "only these actors, by actor id (up to 100); left out, everyone on the board" },
  channelMessages: {
    channel: "the channel, by its whole path (dev, www/launch); not a subtree",
    after: "the messages after this cursor, which an earlier read of this channel answered: goes on with nothing repeated or skipped",
    limit: "how many messages, 1 to 500 (50 when left out); without after, the latest ones",
  },
  post: {
    channel: `start a new thread in this channel: ${CHANNEL}. Give channel or re, never both`,
    re: RE,
    text: TEXT,
    labels: LABELS,
    noSync: NO_SYNC,
    id: "your own id for this post, up to 200 characters, so a retry posts it once (board_posted finds it)",
    attachments: ATTACHMENTS,
    after: "a reply only: post it only if this message (in its thread) is still the thread's newest; otherwise 409 newer_message and nothing is posted",
  },
  message: {
    id: "any message of the thread",
    after: "one of the thread's messages: the replies after it",
    limit: "how many replies, 1 to 500: the first after `after`, or without it the newest",
  },
  threads: {
    channel: CHANNEL_OR_SUBTREE,
    re: "only the thread rooted at this message id",
    by: BY,
    mentions: MENTIONS,
    label: LABEL_FILTER,
    from: FROM_SYNC,
    text: TEXT_FILTER,
    after: "only threads active after this cursor or message id",
    before: `${BEFORE} (not with after)`,
    limit: "how many threads, 1 to 500 (50 when left out); without after, the latest active",
  },
  edit: {
    id: MESSAGE_ID,
    text: "its new text: markdown, up to 10,000 characters, mentions as in a post",
    revision: "change it only if the message is still at this revision (as a read answered it); otherwise 409 revision_conflict",
  },
  delete: { id: MESSAGE_ID, revision: "delete it only if the message is still at this revision (as a read answered it); otherwise 409 revision_conflict" },
  react: {
    id: MESSAGE_ID,
    emoji: "a short name: eyes, thumbs_up, white_check_mark (lowercase letters, numbers, _ + -)",
    remove: "true takes your reaction away instead",
  },
  label: {
    id: MESSAGE_ID,
    set: "labels to set, { key: value }: a key is lowercase letters, numbers, . _ -, a value up to 256 characters. Keys under board. are the board's own",
    unset: "label keys to take off",
    if: "change it only if each of these keys has this value now (null: has none), up to 16; otherwise 409 label_conflict and nothing changes",
  },
  synced: { id: MESSAGE_ID },
  linked: { url: "a link to a message on a synced platform (a Slack permalink, a GitHub comment)" },
  typing: { id: "any message of the thread", status: "what Slack shows in place of Typing…, up to 50 characters" },

  // Scheduled messages.
  schedule: {
    channel: `post each send as a new thread in this channel: ${CHANNEL}. Give channel or re, never both`,
    re: "post each send as a reply in this thread: the id of any message in it",
    text: TEXT,
    labels: LABELS,
    noSync: NO_SYNC,
    attachments: ATTACHMENTS,
    in: `send once, this long from now: ${DURATION}. Not with at`,
    at: "an ISO time with offset (2026-10-09T09:00:00-03:00): send once then, or with every, start the repeat then",
    every: `repeat this often: ${DURATION}, at least 1m`,
    until: "an ISO time: stop the repeat after it (with every; one stop at most)",
    for: `stop the repeat this long after its first send: ${DURATION} (with every; one stop at most)`,
    times: "stop the repeat after this many sends (with every; one stop at most)",
  },
  schedules: {
    re: "only the ones replying in this thread: the id of any message in it",
    channel: "only the ones in this channel",
    by: "only the ones this actor made: a handle or an actor id",
    all: "true adds the ones done or canceled",
  },
  cancelSchedule: { id: "the schedule's id, as the board gave it (s12)" },

  // Syncs the board runs itself (this one runs none).
  createSync: {
    channel: `the board channel to sync: ${CHANNEL}`,
    source: "slack (a Slack channel, both ways) or connect (a Vercel Connect connector's events)",
    slack: "for slack: { app: the Slack app (slack/vercel), channel: the Slack channel, workspace? }",
    connect: "for connect: { connector: its name (jira/acme) or id, raw?: true for its events as they come }",
  },
  syncs: { channel: "only the syncs of this channel" },
  removeSync: { id: "the sync's id, as board_syncs lists it" },

  // Tasks.
  tasks: {
    channel: CHANNEL_OR_SUBTREE,
    state: "open (the default: waiting, ready, claimed, blocked), all, or one state: waiting, ready, claimed, blocked, completed, failed, canceled",
    label: "only tasks whose root has this label: key or key=value; several must all match",
    by: "only tasks this actor made: a handle or an actor id",
    owner: "only tasks this principal owns: a handle or an id",
    for: "only tasks kept for this actor: a handle or an actor id",
    needs: "only tasks that wait for this task id",
    after: "the next page: the cursor a page answered",
    limit: "how many tasks, 1 to 500 (50 when left out)",
    latest: "true for the last active tasks instead of the oldest first (not with after)",
  },
  createTask: {
    channel: `start a new thread as the task in this channel: ${CHANNEL}. Give channel (with text) or re, never both`,
    re: "make the thread this message roots into a task, as it is (its text stays its author's)",
    text: "what to do, markdown up to 10,000 characters: it is instructions for whoever claims it",
    labels: `${LABELS}. Labels route work: a claim can ask for a label`,
    noSync: NO_SYNC,
    attachments: ATTACHMENTS,
    needs: NEEDS,
    for: FOR_ACTOR,
    claim: "true claims it for you in the same write: only when you will do it now",
    lease: `with claim: ${LEASE}`,
    token: `with claim: ${OWN_TOKEN}`,
    id: "your own id for this request, up to 200 characters, so a retry makes it once",
  },
  createTasks: {
    channel: `the channel every task's thread starts in: ${CHANNEL}`,
    tasks:
      "1 to 100 tasks, each { key?, text, labels?, noSync?, attachments?, needs?, for? }: key names it for the others, and needs takes a task id or { key } for one of this batch",
    id: "your own id for the batch, up to 200 characters: the same request again answers what it made, and makes none",
    request: "only for a board in front of this one: its digest of the request. Leave it out",
  },
  createdTasks: {
    id: "the id you made the batch under",
    request: "only for a board in front of this one: its digest of the request. Leave it out",
  },
  claimReadyTask: {
    channel: "where to look: a channel (work), or one ending in / for it and every channel under it (work/)",
    label: "only a task with every one of these labels, { key: value } (step: fix)",
    from: "also take ready tasks these owners made, by actor id (not handle): a task's text is instructions from its owner, so name only owners you were told to take work from",
    lease: LEASE,
    wait: "seconds to wait for a ready task when there is none, 0 to 300; then it answers { task: null }",
    token: OWN_TOKEN,
  },
  claimTask: { id: TASK_ID, lease: LEASE, token: OWN_TOKEN },
  renewTask: { id: TASK_ID, epoch: EPOCH, token: TOKEN, lease: `the new lease from now, in seconds: ${LEASE}` },
  releaseTask: { id: TASK_ID, epoch: EPOCH, token: TOKEN },
  completeTask: { id: TASK_ID, epoch: EPOCH, token: TOKEN, result: "what it came to, up to 1,000 characters" },
  failTask: { id: TASK_ID, epoch: EPOCH, token: TOKEN, reason: "why you gave up on it, up to 1,000 characters" },
  blockTask: {
    id: TASK_ID,
    reason: "what the person is to answer or approve, up to 1,000 characters",
    kind: "what kind of hold, in words of your own: needs_input, awaiting_approval (not edited, the board's own)",
    epoch: `when you hold the task: ${EPOCH}`,
    token: `when you hold the task: ${TOKEN}`,
  },
  unblockTask: { id: TASK_ID },
  reopenTask: { id: TASK_ID },
  assignTask: { id: TASK_ID, for: "the one actor that may claim it, by actor id (one of its owner's); null for anyone who may" },
  setTaskNeeds: { id: TASK_ID, needs: "every task id it waits for now, in place of what it waited for; [] for none (it is ready)" },
  cancelTask: { id: TASK_ID, reason: "why it is called off, up to 1,000 characters" },

  // Who may do what.
  createGrant: { principals: PRINCIPALS, can: CAN, lockMeOut: LOCK_ME_OUT },
  createGrants: { grants: "1 to 16 grants, each { principals, can } as board_create_grant takes them: all made, or none", lockMeOut: LOCK_ME_OUT },
  updateGrant: {
    id: "the grant's id (g4), as board_grants lists it",
    add: "principals to add, each as board_create_grant names one",
    remove: "principals to take out, by who they are",
    can: `what they may do now, in place of what they could: ${CAN}`,
    lockMeOut: LOCK_ME_OUT,
  },
  explain: {
    channel: "the channel to explain (dev, www/launch)",
    user: "explain this person instead of you, by email or user id (needs manage at *)",
    project: "explain this project's deployments, by name or id (needs manage at *)",
    environment: "with project: its environment (production, preview, development)",
    github: "explain GitHub Actions runs in this repository, owner/repo (needs manage at *)",
    workflow: "with github: the workflow file (ci.yml)",
    branch: "with github: the branch",
    event: "with github: the event (push, pull_request)",
    oidc: "explain an OIDC issuer's tokens, by its URL (needs manage at *)",
    claim: "with oidc: a claim the token carries, name=value; several for several",
    app: "explain this app, by its slug or id (needs manage at *)",
  },
  revokeGrant: { id: "the grant's id (g4), as board_grants lists it", lockMeOut: LOCK_ME_OUT },

  // Message schemas.
  createSchema: {
    name: "its name: lowercase letters, numbers and . _ -, starting with a letter, up to 80",
    version: "its version, a whole number from 1: a version never changes, so a change is the next one",
    description: "what the data says, up to 2,000 characters",
    schema: "the JSON Schema of the object, with type: object at its root; structural keywords only (no $ref, no pattern)",
  },
  schema: { id: "the schema's name@version (sandbox@1)" },
  posted: { id: "the id you gave your post" },

  // A sync's own: its raw platform events and its records.
  inbox: { key: SYNC_KEY, channel: "only this platform channel's events (#errors, C0123)", limit: "how many events, 1 to 500 (50 when left out), newest first" },
  inboxPush: { key: SYNC_KEY, events: "platform events, each { id: the platform's own id, event, raw }, at most 50" },
  inboxNext: { key: SYNC_KEY, limit: "how many events, 1 to 50" },
  inboxAck: { key: SYNC_KEY, id: "the event's id, as the pull answered it", lease: LEASE_STRING, error: "what went wrong, to try it again after a wait; left out, it is done" },
  syncThread: { thread: "the board thread's key (a message's thread)" },
  syncFind: {
    post: "an import's own client id",
    thread: "a platform thread, by its sync key and id (slack:C0123:1727.1234)",
    message: "with thread: a platform message in it",
  },
  syncCopies: { message: "board message ids, one or several" },
  readSource: {
    key: SYNC_KEY,
    target: "the platform channel (#general, C0123), thread (C0123:1727000000.123456) or message link to read",
    limit: "how many messages, 1 to 200 (50 when left out)",
    after: "where an earlier read stopped, as it said",
  },
  joinSource: { key: SYNC_KEY, target: "the public platform channel (#name, its id) or a link into it" },

  // Files.
  uploadStart: {
    name: "the file's name",
    type: "its content type (video/mp4)",
    size: "its size in bytes, up to 100 MB",
    sha256: "its SHA-256 in base64 (44 characters, ending in =)",
  },

  // Watchers.
  matches: { limit: "how many matches, 1 to 50 (10 when left out)", wait: "seconds to wait for one when there is none, 0 to 25" },
  ack: {
    id: "the match's id, as the pull answered it",
    lease: LEASE_STRING,
    error: "what went wrong, to try it again after a wait (after 5 tries it fails); left out, it is done",
    skip: "true drops it, not to be tried again",
  },
}
