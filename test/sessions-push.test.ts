/**
 * What a sandbox's push does with what is not taken: one session holds up no other, it is tried again
 * later, and it is said. And with an exporter that prints a lot, fails or hangs.
 *
 * The control plane is the real one, behind a proxy that counts and refuses.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-sessions-push-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const SECRET = "s".repeat(40)
process.env.SBX_SANDBOX_SECRET = SECRET
process.env.SBX_SESSIONS_DATABASE_URL = `sqlite://${join(TMP, "sessions.db")}`
for (const name of ["SBX_TOKEN", "SBX_SERVED", "SBX_CONTROL", "SBX_SANDBOX_CALLER"]) delete process.env[name]
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const { signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { serve } = await import("../src/control/server.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { sqlSessions } = await import("../src/sessions/stores.ts")

const GUEST = join(import.meta.dir, "../src/guest/main.ts")
const EXPORTER = join(import.meta.dir, "../src/plugins/claude/guest/sessions.py")
const KNOWLEDGE = join(TMP, "knowledge")

type Body = { command: string; stdin: string }
type Sent = { sessions: Array<{ id: string; transcript?: string }> }
/** What the proxy does with a request: an answer of its own, or undefined to hand it on. */
let instead: (sent: Sent) => Response | undefined = () => undefined
let requests: Array<{ bytes: number; sent: Sent }> = []
let cp: ReturnType<typeof serve>
let proxy: ReturnType<typeof Bun.serve>

beforeAll(() => {
  mkdirSync(join(TMP, "config"))
  writeFileSync(join(TMP, "oauth.json"), "{}")
  const file = join(TMP, "config", "config.toml")
  writeFileSync(file, `default_profile = "work"\n[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\noauth_file = "${TMP}/oauth.json"\n[profiles.work.modal]\nprofile = "m"\n[profiles.work.knowledge]\npath = "${KNOWLEDGE}"\nperson = "ana"\n[profiles.work.sessions]\nenabled = true\nstores = ["knowledge", "sql"]\n`)
  cp = serve({ root: tomlRoot(file), host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, join(import.meta.dir, "../src/cli.ts")], wakeEveryMs: 0 })
  proxy = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (req) => {
      const raw = await req.text()
      const sent = JSON.parse((JSON.parse(raw) as Body).stdin) as Sent
      requests.push({ bytes: raw.length, sent })
      const own = instead(sent)
      if (own) return own
      const got = await fetch(`http://127.0.0.1:${cp.server.port}/v1/call`, { method: "POST", headers: req.headers, body: raw })
      const answer = await got.text()
      return new Response(answer, { status: got.status })
    },
  })
})
afterAll(async () => {
  proxy?.stop(true)
  await cp?.stop()
})

let n = 0
/** A sandbox with Claude Code's own files in it, and the exporter that is put into sandboxes. */
const sandbox = (command?: string) => {
  const name = `box-${++n}`
  const at = join(TMP, name)
  const projects = join(at, "home/.claude/projects/-work-app")
  mkdirSync(projects, { recursive: true })
  mkdirSync(join(at, "parts"))
  writeFileSync(join(at, "parts/sessions.json"), JSON.stringify({ sources: [{ harness: "claude", command: command ?? `python3 ${EXPORTER}` }], pushSeconds: 300 }))
  writeFileSync(join(at, "guest.json"), JSON.stringify({ v: 1, version: "test", commit: "", profile: "work", sandbox: name, owner: "ada", bootId: "b1", repo: "https://github.com/acme/app", branch: "main", workdir: at, api: `http://127.0.0.1:${proxy.port}` }))
  writeFileSync(join(at, "token"), signSandboxToken({ profile: "work", sandbox: name, owner: "ada", bootId: "b1" }, SECRET))
  requests = []
  instead = () => undefined
  let clock = 1_800_000_000
  const files = new Map<string, string>()
  const run = async (...args: string[]) => {
    requests = []
    const env = { PATH: process.env.PATH ?? "", HOME: at, SBX_SESSION_HOMES: join(at, "home"), SBX_GUEST_CONFIG: join(at, "guest.json"), SBX_GUEST_PARTS: join(at, "parts"), SBX_GUEST_TOKEN_FILE: join(at, "token"), SBX_GUEST_STATE: join(at, "state"), SBX_GUEST_PID: join(at, "daemon.pid"), SBX_GUEST_LOG: join(at, "daemon.log") }
    const child = Bun.spawn([process.execPath, GUEST, ...args], { env, stdout: "pipe", stderr: "pipe" })
    const [stdout, stderr, status] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
    return { stdout, stderr, status, bytes: requests.reduce((sum, one) => sum + one.bytes, 0) }
  }
  return {
    name,
    at,
    write: (id: string, text: string) => {
      files.set(id, text)
      writeFileSync(join(projects, `${id}.jsonl`), text)
      clock += 60
      utimesSync(join(projects, `${id}.jsonl`), clock, clock)
    },
    has: (id: string) => files.get(id) ?? "",
    push: () => run("sessions", "push", "--json"),
    /** The daemon's push, which waits before it tries again what was not taken. */
    byItself: () => run("daemon", "--once"),
    log: () => readFileSync(join(at, "daemon.log"), "utf8"),
  }
}
const turn = (text: string, tool = 0) =>
  `${JSON.stringify({ type: "user", timestamp: "2026-12-24T00:00:00Z", cwd: "/work/app", message: { content: text } })}\n${tool ? `${JSON.stringify({ type: "user", message: { content: [{ type: "tool_result", content: "x".repeat(tool) }] } })}\n` : ""}`
const said = (raw: string) =>
  `${raw.split("\n").filter(Boolean).flatMap((line) => { const { content } = (JSON.parse(line) as { message: { content: unknown } }).message; return typeof content === "string" ? [`## User\n\n${content}`] : [] }).join("\n\n")}\n`

/** Both stores have the session as the sandbox does, to the letter. */
const expectStored = async (box: ReturnType<typeof sandbox>, id: string) => {
  const at = join(KNOWLEDGE, "v1/repos/acme/app/people/ada/sessions/items", box.name, "claude", id)
  expect(readFileSync(join(at, "native"), "utf8") === box.has(id)).toBe(true)
  expect(readFileSync(join(at, "transcript.md"), "utf8") === said(box.has(id))).toBe(true)
  const db = sqlSessions({ url: process.env.SBX_SESSIONS_DATABASE_URL! })
  const got = await db.get({ profile: "work", sandbox: box.name, harness: "claude" }, id)
  await db.close()
  expect(got.kind === "found" && got.session.transcript === said(box.has(id))).toBe(true)
}

describe("a session", () => {
  test("is stored to the letter, one longer than what is kept too, and that is said once", async () => {
    const box = sandbox()
    box.write("s1", turn("the first question, é and 🙂", 300_000))
    expect((await box.push()).status).toBe(0)
    await expectStored(box, "s1")
    expect((await box.push()).bytes).toBe(0)
    box.write("s1", turn("one", 8_100_000))
    expect(JSON.parse((await box.push()).stdout).cut).toEqual([{ harness: "claude", id: "s1" }])
    box.write("s1", box.has("s1") + turn("two"))
    const again = await box.push()
    expect(again.status).toBe(0)
    expect(again.stderr).not.toContain("longer than what is kept")
  })
})

describe("an exporter that hangs", () => {
  const session = (id: string) => JSON.stringify({ id, title: "t", updatedAt: "2026-12-06T09:00:00Z", transcript: `this is ${id}` })
  const prints = (id: string) => `known=$(cat); case "$known" in *'"${id}"'*) ;; *) echo '${session(id)}';; esac`
  /** Two harnesses, the first of which hangs; how a push ended, or null when it did not in 10 s. */
  const pushed = async (first: string) => {
    const box = sandbox()
    writeFileSync(join(box.at, "parts/sessions.json"), JSON.stringify({ sources: [{ harness: "stuck", command: first }, { harness: "codex", command: prints("after") }], pushSeconds: 300 }))
    const push = async () => {
      requests = []
      const env = { PATH: process.env.PATH ?? "", HOME: box.at, SBX_GUEST_CONFIG: join(box.at, "guest.json"), SBX_GUEST_PARTS: join(box.at, "parts"), SBX_GUEST_TOKEN_FILE: join(box.at, "token"), SBX_GUEST_STATE: join(box.at, "state"), SBX_SESSIONS_EXPORT_TIMEOUT_MS: "1000" }
      const child = Bun.spawn([process.execPath, GUEST, "sessions", "push", "--json"], { env, stdout: "pipe", stderr: "ignore" })
      const status = await Promise.race([child.exited, Bun.sleep(10_000).then(() => null)])
      if (status === null) return child.kill("SIGKILL"), null
      return { status, ...(JSON.parse(await new Response(child.stdout).text()) as { sent: number; warnings: string[] }) }
    }
    return { box, push }
  }
  const silent = "said nothing for 1s"
  const lingers = "did not end 1s after it had said everything"
  // PID: where what hangs writes its own, to see that it was ended.
  const kinds: Array<[string, string, string | null, boolean]> = [
    ["says nothing at all", "echo $$ > PID; exec sleep 60", silent, false],
    ["says nothing at all, in a process of its own", "(echo $BASHPID > PID; exec sleep 60); true", silent, false],
    ["says everything, and does not end", `${prints("s1")}; echo $$ > PID; exec sleep 60 >&- 2>&-`, lingers, true],
    ["says everything, and does not end, with stderr open", `${prints("s1")}; echo $$ > PID; exec >&-; sleep 60; true`, lingers, true],
    ["ends, and leaves a process that holds stdout", `${prints("s1")}; (echo $BASHPID > PID; exec sleep 60) & sleep 0.2`, silent, true],
    // It ended well: what it left behind is its own business.
    ["ends, and leaves a process that holds stderr", `${prints("s1")}; (echo $BASHPID > PID; exec sleep 60 >&-) & sleep 0.2`, null, true],
  ]
  for (const [kind, command, why, says] of kinds) {
    test.concurrent(`the next harness is read, and what was sent stays remembered: one that ${kind}`, async () => {
      const pid = join(TMP, `pid-${Bun.hash(kind)}`)
      const pids = () => readFileSync(pid, "utf8").trim().split("\n").map(Number)
      /** Not `kill 0`: one that was ended may stay as a zombie where nothing reaps it. */
      const runs = (one: number) => /^[^Z]/.test(Bun.spawnSync(["ps", "-o", "stat=", "-p", String(one)]).stdout.toString().trim())
      const { push } = await pushed(command.replace("> PID", `>> ${pid}`))
      try {
        const first = await push()
        expect(first).not.toBeNull()
        expect(first).toMatchObject({ status: why ? 1 : 0, sent: says ? 2 : 1, warnings: why ? [expect.stringContaining(`stuck: it ${why}`)] : [] })
        expect(pids().map(runs)).toEqual([why === null])
        expect(await push()).toMatchObject({ sent: 0 })
      } finally {
        for (const one of pids()) if (runs(one)) process.kill(one, "SIGKILL")
      }
    }, 30_000)
  }
})

describe("what is not taken", () => {
  const refuse = (id: string, answer: () => Response) => (sent: Sent) => (sent.sessions.some((one) => one.id === id) ? answer() : undefined)
  const kinds: Array<[string, () => Response]> = [
    ["a store that cannot keep it", () => Response.json({ exit: 0, stdout: "", stderr: "", document: { received: 1, stored: { knowledge: 1 }, skipped: {}, failed: { sql: "string is too long for tsvector" } } })],
    ["a command that failed", () => Response.json({ exit: 1, stdout: "", stderr: "sbx: no store took the sessions", document: null })],
    ["a proxy's 413", () => new Response("<html>too large</html>", { status: 413 })],
  ]
  for (const [kind, answer] of kinds) {
    test(`one session holds up no other, and waits before it is sent again: ${kind}`, async () => {
      const box = sandbox()
      for (const id of ["a", "bad", "c"]) box.write(id, turn(`this is ${id}`, 20_000))
      instead = refuse("bad", answer)
      await box.byItself()
      await expectStored(box, "a")
      await expectStored(box, "c")
      expect(box.log()).toContain("claude bad: ")
      expect(box.log()).toContain("(tried again in 5 minutes)")
      expect((await box.byItself()).bytes).toBe(0)
      // Asked for, it is tried, and said again.
      const asked = await box.push()
      expect(asked.status).toBe(1)
      expect(asked.stderr).toContain("sbx: claude bad: ")
      expect(requests).toHaveLength(1)
      instead = () => undefined
      expect((await box.push()).status).toBe(0)
      await expectStored(box, "bad")
    })
  }

  /** What the push remembers of each session, and `later`: as if the time these wait for had come. */
  const waits = (box: ReturnType<typeof sandbox>) => {
    const file = join(box.at, "state/sessions-memory.json")
    const all = JSON.parse(readFileSync(file, "utf8")) as { claude: Record<string, { failed?: { until: number } }> }
    return {
      minutes: (id: string) => Math.round(((all.claude[id]?.failed?.until ?? 0) - Date.now()) / 60_000),
      later: (...ids: string[]) => {
        for (const id of ids) if (all.claude[id]?.failed) all.claude[id].failed.until = 0
        writeFileSync(file, JSON.stringify(all))
      },
    }
  }
  const down = kinds[0]![1]

  test("a store that was down for hours: each is tried within 20 minutes, and once one is taken the others wait no longer", async () => {
    const box = sandbox()
    const ids = ["a", "b", "c"]
    for (const id of ids) box.write(id, turn(`this is ${id}`))
    instead = down
    for (let i = 0; i < 7; i++) {
      await box.byItself()
      for (const id of ids) expect(waits(box).minutes(id)).toBeLessThanOrEqual(20)
      waits(box).later(...ids)
    }
    await box.byItself()
    instead = () => undefined
    expect((await box.byItself()).bytes).toBe(0)
    waits(box).later("b")
    await box.byItself()
    await expectStored(box, "b")
    await box.byItself()
    await expectStored(box, "a")
    await expectStored(box, "c")
  }, 60_000)

  test("one that is refused while others are taken is tried ever later, also when it is the only new one", async () => {
    const box = sandbox()
    box.write("bad", turn("this is bad"))
    instead = refuse("bad", down)
    const waited: number[] = []
    for (let i = 0; i < 6; i++) {
      if (i < 2) box.write("live", turn(`turn ${i}`))
      await box.byItself()
      waited.push(waits(box).minutes("bad") + 1)
      waits(box).later("bad")
    }
    expect(waited).toEqual([5, 10, 20, 40, 80, 160])
  }, 60_000)

  test("a control plane that is down is asked once, and nothing counts as sent", async () => {
    const box = sandbox()
    for (const id of ["a", "b"]) box.write(id, turn(`this is ${id}`))
    instead = () => Response.json({ error: "down" }, { status: 500 })
    const ran = await box.push()
    expect(ran.status).toBe(1)
    expect(ran.stderr).toContain("down")
    expect(requests).toHaveLength(1)
    instead = () => undefined
    expect(JSON.parse((await box.push()).stdout)).toMatchObject({ sent: 2, warnings: [] })
    await expectStored(box, "a")
  })

  test("a harness that cannot be read is said, with exit 1; what it printed before is stored", async () => {
    const line = JSON.stringify({ id: "s1", title: "t", updatedAt: "2026-12-06T09:00:00Z", transcript: "kept" })
    const box = sandbox(`cat >/dev/null; echo '${line}'; echo 'its database is locked' >&2; exit 3`)
    const ran = await box.push()
    expect(ran.status).toBe(1)
    expect(ran.stderr).toContain("sbx: claude: its database is locked")
    expect(JSON.parse(ran.stdout)).toMatchObject({ sent: 1 })
  })

  test("more than 512 MB from one harness is read as it comes", async () => {
    const line = JSON.stringify({ id: "s1", title: "t", updatedAt: "2026-12-06T09:00:00Z", transcript: "the last of many" })
    const box = sandbox(`cat >/dev/null; yes "$(head -c 100000 /dev/zero | tr '\\0' x)" | head -c 540000000; echo; echo '${line}'`)
    const ran = await box.push()
    expect(ran.stderr).not.toContain("ENOBUFS")
    expect(JSON.parse(ran.stdout)).toMatchObject({ sent: 1, warnings: [] })
  }, 60_000)
})
