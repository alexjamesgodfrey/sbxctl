/**
 * What runs in an awake sandbox, read with one command run inside it: the boot's state, the
 * last setup run, T3's threads and the Docker containers. `sbx inspect NAME` prints it, and the
 * TUI shows the same.
 *
 * The script prints one line of JSON. Each part is the raw output of one command, base64-encoded
 * so that the line needs nothing but coreutils to build and no quoting; a command that is missing
 * or fails leaves its part empty, which reads here as "not there".
 */
export interface Thread {
  title: string
  status: string
  updatedAt: string | null
  archived: boolean
}

export interface Container {
  name: string
  image: string
  status: string
}

/** What runs in an awake sandbox. A part is null when it was not there to read. */
export interface LiveDetails {
  /** The boot's state: "booting", "ready" or "failed: why". */
  boot: string | null
  /** The last run of the setup scripts. */
  setup: { exitCode: number; at: string } | null
  /** null: T3 did not answer. */
  threads: Thread[] | null
  /** null: the sandbox has no Docker. */
  containers: Container[] | null
}

/** How long a sandbox gets to answer before the read is given up on. */
export const INSPECT_SECONDS = 90

export const INSPECT_SCRIPT = `
[ -f /var/lib/sbx/sbx.env ] && . /var/lib/sbx/sbx.env
part() { "$@" 2>/dev/null | base64 | tr -d '\\n'; }
docker=false; command -v docker >/dev/null 2>&1 && docker=true
printf '{"state":"%s","setup":"%s","threads":"%s","docker":%s,"containers":"%s"}\\n' \\
  "$(part cat /run/sbx/state)" \\
  "$(part cat /var/lib/sbx/setup-status)" \\
  "$(part timeout 20 t3 thread list --json --project "\${SBX_WORKDIR:-}" --base-dir /root/.t3)" \\
  "$docker" \\
  "$(part timeout 20 docker ps --format '{{json .}}')"
`

/** T3's threads as it lists them; null when what it printed is not that. */
const threads = (text: string): Thread[] | null => {
  let list: unknown
  try {
    list = JSON.parse(text)
  } catch {
    return null
  }
  if (!Array.isArray(list)) return null
  return list.map((thread: { threadId?: string; title?: string; status?: string; updatedAt?: string; archivedAt?: string | null }) => ({
    title: thread.title ?? thread.threadId ?? "untitled",
    status: thread.status ?? "unknown",
    updatedAt: thread.updatedAt ?? null,
    archived: Boolean(thread.archivedAt),
  }))
}

/** `docker ps --format '{{json .}}'`: one container a line. */
const containers = (text: string): Container[] =>
  text.split("\n").flatMap((each) => {
    try {
      const { Names, Image, Status } = JSON.parse(each) as { Names?: string; Image?: string; Status?: string }
      return [{ name: Names ?? "?", image: Image ?? "?", status: Status ?? "" }]
    } catch {
      return []
    }
  })

export const parseInspect = (stdout: string): LiveDetails => {
  const printed = stdout.split("\n").findLast((text) => text.startsWith("{"))
  if (!printed) throw new Error("the sandbox did not answer the read")
  const raw = JSON.parse(printed) as { state: string; setup: string; threads: string; docker: boolean; containers: string }
  const decoded = (part: string) => Buffer.from(part, "base64").toString("utf8").trim()
  const setup = /^(\d+) (\S+)/.exec(decoded(raw.setup))
  return {
    boot: decoded(raw.state) || null,
    setup: setup ? { exitCode: Number(setup[1]), at: setup[2]! } : null,
    threads: threads(decoded(raw.threads)),
    containers: raw.docker ? containers(decoded(raw.containers)) : null,
  }
}
