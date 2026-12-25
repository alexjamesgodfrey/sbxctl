/**
 * Sessions in the knowledge store: the layout, the stores (a directory, an S3 bucket), what the
 * sessions plugin stores from the harnesses' own exporters, how it is listed, searched, read and
 * restored, and what a sandbox is handed. The exporters and the MCP server run inside a sandbox;
 * here they run under this machine's python3 on files in a temp directory.
 */
import { Database } from "bun:sqlite"
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { allEntries, indexKey, part, readIndex, repoKey } from "../src/core/knowledge.ts"
import type { CommandContext, GuestContribution, Instance, ProfileContext, Registry, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { localStore } from "../src/knowledge/local.ts"
import { modalVolumeStore, type ModalVolumeClient } from "../src/knowledge/modal.ts"
import { s3Store } from "../src/knowledge/s3.ts"
import { antigravity } from "../src/plugins/antigravity/index.ts"
import { claude } from "../src/plugins/claude/index.ts"
import { codex } from "../src/plugins/codex/index.ts"
import { opencode } from "../src/plugins/opencode/index.ts"
import { sessions } from "../src/plugins/sessions/index.ts"
import { knowledgeSessions } from "../src/sessions/stores.ts"
import { t3 } from "../src/plugins/t3/index.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-sessions-test-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
let n = 0
const dir = () => join(TMP, `d${++n}`)
const registry = (): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } })
const REPO = "https://github.com/acme/app"
const HEAD = "0123456789abcdef0123456789abcdef01234567"
const hasPython = spawnSync("python3", ["--version"]).status === 0

describe("the layout", () => {
  test("a repo is on top, by its GitHub name; another host goes before the owner; no repo has a place too", () => {
    expect(repoKey("https://github.com/acme/app")).toBe("acme/app")
    expect(repoKey("https://github.com/acme/app.git")).toBe("acme/app")
    expect(repoKey("git@github.com:acme/app.git")).toBe("acme/app")
    expect(repoKey("https://gitlab.com/acme/team/app")).toBe("gitlab.com_acme_team/app")
    expect(repoKey(null)).toBe("_none/_none")
    expect(repoKey("nonsense")).toBe("_none/_none")
    expect(indexKey("acme/app", "ana-gh", "sessions", "api")).toBe("v1/repos/acme/app/people/ana-gh/sessions/_index/api.jsonl")
    // Names from outside (a sandbox, a session id) are made safe before they are part of a key.
    expect(part("../../etc")).toBe("__.._etc")
    expect(indexKey("acme/app", "ana", "sessions", "a/b")).toBe("v1/repos/acme/app/people/ana/sessions/_index/a_b.jsonl")
  })
})

describe("a knowledge store that is a directory", () => {
  test("keeps text by key, lists by prefix, and has nothing where nothing was put", async () => {
    const root = dir()
    const store = localStore({ path: root })
    expect(await store.get("v1/repos/acme/app/people/ana/sessions/_index/api.jsonl")).toBeNull()
    expect(await store.list("v1/repos/")).toEqual([])
    await store.put("v1/repos/acme/app/people/ana/sessions/_index/api.jsonl", "one\n")
    await store.put("v1/repos/acme/app/people/ana/sessions/items/api/claude/s1/transcript.md", "hello")
    await store.put("v1/repos/acme/web/people/bo/notes/_index/laptop.jsonl", "two\n")
    expect(readFileSync(join(root, "v1/repos/acme/app/people/ana/sessions/_index/api.jsonl"), "utf8")).toBe("one\n")
    expect((await store.list("v1/repos/acme/app/people/")).length).toBe(2)
    expect((await store.list("v1/repos/")).length).toBe(3)
    expect(store.description).toContain(root)
  })

  test("a key cannot leave the directory", async () => {
    const store = localStore({ path: dir() })
    for (const key of ["../x", "/etc/passwd", "v1//x", "v1/../../x", ""]) expect(store.put(key, "x")).rejects.toThrow("not a key")
  })
})

describe("a knowledge store that is an S3 bucket", () => {
  /** An `aws` that keeps objects in memory: `s3 sync` down writes them as files, `s3 cp -` up takes stdin. */
  const bucket = (objects: Record<string, string> = {}, fail?: string) => {
    const calls: string[][] = []
    const run = async (_command: string, args: ReadonlyArray<string>, options?: { input?: string }) => {
      calls.push([...args])
      if (fail) return { code: 255, stdout: "", stderr: fail, timedOut: false }
      if (args[1] === "sync") {
        for (const [key, body] of Object.entries(objects)) {
          const file = join(dirname(args[3]!), key)
          mkdirSync(dirname(file), { recursive: true })
          writeFileSync(file, body)
        }
      } else if (args[1] === "cp") objects[args[3]!.replace("s3://team-knowledge/", "")] = options?.input ?? ""
      return { code: 0, stdout: "", stderr: "", timedOut: false }
    }
    return { run: run as never, calls, objects }
  }

  test("reads through a copy brought up to date once, and writes to the bucket and the copy", async () => {
    const aws = bucket({ "v1/repos/acme/app/people/bo/sessions/_index/web.jsonl": "theirs\n" })
    const store = s3Store({ bucket: "team-knowledge", region: "eu-west-1", profile: "work" }, { run: aws.run, dir: dir() })
    expect(store.description).toBe("S3 bucket team-knowledge (eu-west-1)")
    expect(await store.get("v1/repos/acme/app/people/bo/sessions/_index/web.jsonl")).toBe("theirs\n")
    expect(await store.list("v1/repos/")).toEqual(["v1/repos/acme/app/people/bo/sessions/_index/web.jsonl"])
    await store.put("v1/repos/acme/app/people/ana/sessions/_index/api.jsonl", "mine\n")
    expect(aws.objects["v1/repos/acme/app/people/ana/sessions/_index/api.jsonl"]).toBe("mine\n")
    expect(await store.get("v1/repos/acme/app/people/ana/sessions/_index/api.jsonl")).toBe("mine\n")
    expect(aws.calls.filter((c) => c[1] === "sync").length).toBe(1)
    expect(aws.calls[0]!.slice(0, 3)).toEqual(["s3", "sync", "s3://team-knowledge/v1/"])
    // What was taken out of the bucket leaves the copy too: else it is read, and indexed, again.
    expect(aws.calls[0]).toContain("--delete")
    for (const call of aws.calls) expect(call.slice(-4)).toEqual(["--region", "eu-west-1", "--profile", "work"])
  })

  test("says what to do when AWS is signed out, and refuses a name that is no bucket", async () => {
    const store = s3Store({ bucket: "team-knowledge" }, { run: bucket({}, "Your session has expired. Please reauthenticate").run, dir: dir() })
    expect(store.list("v1/")).rejects.toThrow(/could not read S3 bucket team-knowledge \(us-west-2\): Your session has expired.*Sign in to AWS/)
    expect(() => s3Store({ bucket: "" })).toThrow("bucket is the name of an S3 bucket")
    expect(() => s3Store({ bucket: "s3://x/y" })).toThrow("bucket is the name of an S3 bucket")
  })
})

describe("a knowledge store that is a Modal Volume", () => {
  /** In-memory Modal Volume v2 control plane + block storage, speaking the real two-phase protocol. */
  const fakeModalVolume = (initial: Record<string, { body: string; mtime?: number }> = {}, opts: { version?: 1 | 2; fail?: string } = {}) => {
    const version = opts.version ?? 2
    const blobs = new Map<string, Uint8Array>()
    const files = new Map<string, { blocks: string[]; size: number; mtime: number }>()
    const encoder = new TextEncoder()
    const calls = { getOrCreate: 0, list: 0, get: 0, put: 0, downloads: 0, uploads: 0 }
    let clock = 1_700_000_000
    const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")
    const sha256Hex = (data: Uint8Array) => new Bun.CryptoHasher("sha256").update(data).digest("hex")

    for (const [key, entry] of Object.entries(initial)) {
      const bytes = encoder.encode(entry.body)
      const hash = sha256Hex(bytes)
      if (bytes.byteLength > 0) blobs.set(hash, bytes)
      files.set(key, { blocks: bytes.byteLength > 0 ? [hash] : [], size: bytes.byteLength, mtime: entry.mtime ?? ++clock })
    }

    const notFound = (msg: string) => Object.assign(new Error(msg), { code: 5 })
    const cpClient: ModalVolumeClient = {
      volumeGetOrCreate: (async () => {
        calls.getOrCreate++
        if (opts.fail) throw new Error(opts.fail)
        return { volumeId: "vo-test123", version, metadata: { version, name: "sbx-knowledge", creationInfo: undefined } }
      }) as ModalVolumeClient["volumeGetOrCreate"],

      volumeListFiles2: (async function* (req: { path: string }) {
        calls.list++
        if (opts.fail) throw new Error(opts.fail)
        const base = req.path === "/" ? "" : req.path.replace(/^\/+|\/+$/g, "")
        const entries = [...files.entries()]
          .filter(([k]) => !base || k === base || k.startsWith(`${base}/`))
          .map(([k, f]) => ({ path: `/${k}`, type: 1, mtime: f.mtime, size: f.size }))
        if (base && entries.length === 0) throw notFound(`no such path: ${req.path}`)
        // Also include a directory entry to verify directories are ignored.
        yield { entries: [{ path: "/v1", type: 2, mtime: 0, size: 0 }, ...entries] }
      }) as unknown as ModalVolumeClient["volumeListFiles2"],

      volumeGetFile2: (async (req: { path: string }) => {
        calls.get++
        if (opts.fail) throw new Error(opts.fail)
        const f = files.get(req.path)
        if (!f) throw notFound(`no such file: ${req.path}`)
        return {
          getUrls: f.blocks.map((h) => `https://modal-blocks.test/get/${h}`),
          size: f.size,
          start: 0,
          len: f.size,
        }
      }) as ModalVolumeClient["volumeGetFile2"],

      volumePutFiles2: (async (req: { files: Array<{ path: string; size: number; blocks: Array<{ contentsSha256: Uint8Array; putResponse?: Uint8Array }> }> }) => {
        calls.put++
        if (opts.fail) throw new Error(opts.fail)
        const missingBlocks: Array<{ fileIndex: number; blockIndex: number; putUrl: string }> = []
        for (let fi = 0; fi < req.files.length; fi++) {
          const f = req.files[fi]!
          for (let bi = 0; bi < f.blocks.length; bi++) {
            const b = f.blocks[bi]!
            const h = hex(b.contentsSha256)
            if (!blobs.has(h) && !b.putResponse) {
              missingBlocks.push({ fileIndex: fi, blockIndex: bi, putUrl: `https://modal-blocks.test/put/${h}` })
            }
          }
        }
        if (missingBlocks.length > 0) return { missingBlocks }
        for (const f of req.files) {
          files.set(f.path, { blocks: f.blocks.map((b) => hex(b.contentsSha256)), size: f.size, mtime: ++clock })
        }
        return { missingBlocks: [] }
      }) as ModalVolumeClient["volumePutFiles2"],
    }

    const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (init?.method === "PUT") {
        calls.uploads++
        const hash = url.split("/").pop()!
        const data = init.body instanceof Uint8Array ? new Uint8Array(init.body) : new Uint8Array(await new Response(init.body).arrayBuffer())
        expect(sha256Hex(data)).toBe(hash)
        blobs.set(hash, data)
        return new Response(new Uint8Array([1, 2, 3]), { status: 200 })
      }
      calls.downloads++
      const hash = url.split("/").pop()!
      const data = blobs.get(hash)
      if (!data) return new Response("not found", { status: 404 })
      return new Response(Buffer.from(data), { status: 200 })
    }) as unknown as typeof fetch

    return { cpClient, fetch: fakeFetch, calls, files, blobs }
  }

  test("lists, reads, writes (including multi-block and empty files), and caches reads by remote mtime and size", async () => {
    const vol = fakeModalVolume({
      "v1/repos/acme/app/people/bo/sessions/_index/web.jsonl": { body: "theirs\n", mtime: 100 },
    })
    const cacheDir = dir()
    const store = modalVolumeStore(
      { volume: "team-knowledge", profile: "acme", environment: "prod" },
      { cpClient: vol.cpClient, fetch: vol.fetch, dir: cacheDir, blockSize: 16 },
    )
    expect(store.name).toBe("modal")
    expect(store.description).toBe("Modal volume team-knowledge (acme/prod)")

    // Missing file returns null; listing a missing prefix returns [].
    expect(await store.get("v1/repos/acme/app/people/ana/sessions/_index/api.jsonl")).toBeNull()
    expect(await store.list("v1/repos/other/")).toEqual([])

    // List + get downloads once; a second list + get with unchanged mtime/size hits the local cache.
    expect(await store.list("v1/repos/")).toEqual(["v1/repos/acme/app/people/bo/sessions/_index/web.jsonl"])
    expect(await store.get("v1/repos/acme/app/people/bo/sessions/_index/web.jsonl")).toBe("theirs\n")
    expect(vol.calls.downloads).toBe(1)

    const store2 = modalVolumeStore(
      { volume: "team-knowledge", profile: "acme", environment: "prod" },
      { cpClient: vol.cpClient, fetch: vol.fetch, dir: cacheDir, blockSize: 16 },
    )
    expect(await store2.list("v1/repos/")).toEqual(["v1/repos/acme/app/people/bo/sessions/_index/web.jsonl"])
    expect(await store2.get("v1/repos/acme/app/people/bo/sessions/_index/web.jsonl")).toBe("theirs\n")
    expect(vol.calls.downloads).toBe(1) // served from local cache

    // Writing a multi-block file uploads missing blocks and commits; writing identical content deduplicates.
    const big = "0123456789abcdef-second-block-third-block"
    await store.put("v1/repos/acme/app/people/ana/sessions/items/api/claude/s1/transcript.md", big)
    expect(vol.calls.uploads).toBe(3) // 41 bytes / 16-byte blocks = 3 blocks
    expect(await store.get("v1/repos/acme/app/people/ana/sessions/items/api/claude/s1/transcript.md")).toBe(big)

    // Reading back from a fresh store downloads all 3 blocks and reassembles them in order.
    expect(await store2.get("v1/repos/acme/app/people/ana/sessions/items/api/claude/s1/transcript.md")).toBe(big)
    expect(vol.calls.downloads).toBe(4)

    // Writing the same bytes again needs no block uploads (content-addressed dedup).
    const uploadsBefore = vol.calls.uploads
    await store.put("v1/repos/acme/app/people/ana/sessions/items/api/claude/s2/transcript.md", big)
    expect(vol.calls.uploads).toBe(uploadsBefore)

    // Empty file: 0 blocks, reads back as "".
    await store.put("v1/repos/acme/app/people/ana/sessions/_index/empty.jsonl", "")
    expect(await store2.get("v1/repos/acme/app/people/ana/sessions/_index/empty.jsonl")).toBe("")

    // Remote update (new mtime/size) invalidates the local cache on next list + get.
    await store.put("v1/repos/acme/app/people/bo/sessions/_index/web.jsonl", "updated remotely\n")
    expect(await store2.list("v1/repos/")).toContain("v1/repos/acme/app/people/bo/sessions/_index/web.jsonl")
    expect(await store2.get("v1/repos/acme/app/people/bo/sessions/_index/web.jsonl")).toBe("updated remotely\n")
  })

  test("refuses a v1 volume, invalid volume names, missing credentials, and bad keys", async () => {
    const v1 = fakeModalVolume({}, { version: 1 })
    const store = modalVolumeStore({ volume: "old-vol", profile: "acme" }, { cpClient: v1.cpClient, fetch: v1.fetch, dir: dir() })
    await expect(store.list("v1/")).rejects.toThrow(/is a v1 volume; the Modal knowledge store requires a v2 volume/)

    expect(() => modalVolumeStore({ volume: "", profile: "acme" })).toThrow("volume is the name of a Modal Volume")
    expect(() => modalVolumeStore({ volume: "bad/name", profile: "acme" })).toThrow("volume is the name of a Modal Volume")
    expect(() => modalVolumeStore({ volume: "sbx-knowledge" })).toThrow("needs a profile in ~/.modal.toml, a secret, or a token")

    const ok = fakeModalVolume()
    const valid = modalVolumeStore({ volume: "sbx-knowledge", profile: "acme" }, { cpClient: ok.cpClient, fetch: ok.fetch, dir: dir() })
    for (const key of ["../x", "/etc/passwd", "v1//x", "v1/../../x", ""]) {
      await expect(valid.put(key, "x")).rejects.toThrow("not a key")
    }
  })

  test("works end-to-end with the sessions plugin", async () => {
    const vol = fakeModalVolume()
    const store = modalVolumeStore({ volume: "sbx-knowledge", profile: "acme" }, { cpClient: vol.cpClient, fetch: vol.fetch, dir: dir() })
    const plugin = sessions({ stores: () => [knowledgeSessions(store)], person: async () => "ana-gh" })
    const box = sandbox({ claude: [{ id: "m1", title: "Modal volume test", updatedAt: "2026-12-05T10:00:00Z", transcript: "## User\n\nhello modal\n" }] })
    await plugin.beforeSleep!(box.ctx(), box.instance)
    const listed = JSON.parse(await command(plugin, "sessions ls", [], { json: true }))
    expect(listed.store).toBe("knowledge")
    expect(listed.sessions.map((s: { id: string }) => s.id)).toEqual(["m1"])
    expect(await command(plugin, "sessions show", ["m1"])).toBe("## User\n\nhello modal\n")
  })
})

/** A sandbox whose harnesses print `out[harness]`; it records what each command was given. */
const sandbox = (out: Record<string, object[] | null>, restore: Record<string, string> = {}) => {
  const asked: Record<string, unknown> = {}
  const said: string[] = []
  const reg = registry()
  for (const harness of Object.keys(out)) reg.sessionSources.push({ harness, command: `export ${harness}`, ...(restore[harness] ? { restore: `restore ${harness}` } : {}) })
  const instance = {
    exec: async (command: string, options?: { stdin?: string }) => {
      if (command.startsWith("git -C ")) return { code: 0, stdout: `${HEAD}\n`, stderr: "" }
      if (command.startsWith("export ")) {
        const harness = command.replace("export ", "")
        asked[harness] = JSON.parse(options?.stdin ?? "{}")
        const lines = out[harness]
        return lines === null ? { code: 1, stdout: "", stderr: "python3: not found" } : { code: 0, stdout: lines!.map((l) => JSON.stringify(l)).join("\n") + "\nnot json\n", stderr: "" }
      }
      asked[command.split(" ")[0] === "restore" ? command : command.includes("sessions receive") ? "handed" : "written"] = command.includes("cat >") ? { command, text: options?.stdin } : JSON.parse(options?.stdin ?? "{}")
      return { code: 0, stdout: command.startsWith("restore ") ? `${restore[command.replace("restore ", "")]}\n` : "1\n", stderr: "" }
    },
  } as unknown as Instance
  const ctx = (over: Record<string, unknown> = {}) =>
    ({ profile: { name: "work" }, registry: reg, say: (m: string) => said.push(m), sandbox: { name: "api", owner: "", repo: REPO, branch: "main", workdir: "/work/app", firstBoot: false, ...over } }) as unknown as SandboxContext
  return { instance, ctx, asked, said }
}

/** Run one of the plugin's commands, with what it printed. */
const command = async (plugin: SandboxPlugin, name: string, positionals: string[] = [], values: Record<string, unknown> = {}, open: CommandContext["open"] = async () => null) => {
  const printed: string[] = []
  const log = console.log
  console.log = (...args: unknown[]) => void printed.push(args.join(" "))
  try {
    await plugin.commands!.find((c) => c.name === name)!.run({ profile: { name: "work" }, say: (m: string) => printed.push(m), open } as unknown as CommandContext, { values, positionals })
  } finally {
    console.log = log
  }
  return printed.join("\n")
}
const made = (store = localStore({ path: dir() }), inSandbox = true) => ({ store, plugin: sessions({ stores: () => [knowledgeSessions(store)], person: async () => "ana-gh", inSandbox }) })

describe("the sessions plugin", () => {
  test("stores what each harness has, under the repo and the person, and asks only for what is new", async () => {
    const { store, plugin } = made()
    const box = sandbox({
      claude: [{ id: "s1", title: "Fix the  login\nbug", updatedAt: "2026-12-01T10:00:00Z", createdAt: "2026-12-01T09:00:00Z", cwd: "/work/app", transcript: "## User\n\nthe login is broken\n", native: "{}\n" }],
      t3: [{ id: "mcp:1/2", title: "", updatedAt: "2026-12-02T10:00:00Z", transcript: "[user]\nhello world\n" }, { id: "empty", transcript: "" }],
    })
    await plugin.beforeSleep!(box.ctx(), box.instance)
    expect(box.asked).toEqual({ claude: {}, t3: {} })
    expect(box.said).toEqual(["sessions: stored 2 from api (claude 1, t3 1)"])
    const at = "v1/repos/acme/app/people/ana-gh/sessions/items/api"
    const entries = await readIndex(store, "acme/app", "ana-gh", "sessions", "api")
    expect(entries).toMatchObject([
      {
        v: 1, folder: "sessions", id: "s1", repo: "acme/app", person: "ana-gh", source: "api", title: "Fix the login bug", createdAt: "2026-12-01T09:00:00Z", updatedAt: "2026-12-01T10:00:00Z",
        bodyKey: `${at}/claude/s1/transcript.md`,
        extra: { harness: "claude", profile: "work", branch: "main", commit: HEAD, cwd: "/work/app", nativeKey: `${at}/claude/s1/native` },
      },
      {
        v: 1, folder: "sessions", id: "mcp:1/2", repo: "acme/app", person: "ana-gh", source: "api", title: "mcp:1/2", updatedAt: "2026-12-02T10:00:00Z",
        bodyKey: `${at}/t3/mcp:1_2/transcript.md`,
        extra: { harness: "t3", profile: "work", branch: "main", commit: HEAD },
      },
    ])
    expect(await store.get(entries[0]!.bodyKey)).toBe("## User\n\nthe login is broken\n")
    expect(await store.get(`${at}/claude/s1/native`)).toBe("{}\n")

    // The next time each harness is told what is stored, and a changed session replaces its entry.
    const later = sandbox({ claude: [{ id: "s1", title: "Fix the login bug", updatedAt: "2026-12-03T10:00:00Z", transcript: "## User\n\nthe login is broken\n\n## Claude\n\nfixed\n" }], t3: [] })
    await plugin.ready!(later.ctx(), later.instance, { pair: false, open: false })
    expect(later.asked.claude).toEqual({ s1: "2026-12-01T10:00:00Z" })
    expect(later.asked.t3).toEqual({ "mcp:1/2": "2026-12-02T10:00:00Z" })
    const after = await readIndex(store, "acme/app", "ana-gh", "sessions", "api")
    expect(after.map((e) => `${e.id} ${e.updatedAt}`)).toEqual(["s1 2026-12-03T10:00:00Z", "mcp:1/2 2026-12-02T10:00:00Z"])
    expect(await store.get(after[0]!.bodyKey)).toContain("fixed")
  })

  test("someone else's sandbox is stored under them; a sandbox with no repo has its place; a failing harness is said", async () => {
    const { store, plugin } = made()
    const theirs = sandbox({ codex: null, claude: [{ id: "s1", updatedAt: "2026-12-01T10:00:00Z", transcript: "t" }] })
    await plugin.beforeSleep!(theirs.ctx({ owner: "Bo", repo: null }), theirs.instance)
    expect(theirs.said).toEqual(["sessions: could not read codex's (python3: not found)", "sessions: stored 1 from api (claude 1)"])
    expect([...(await store.list("v1/"))].sort()).toEqual(["v1/repos/_none/_none/people/bo/sessions/_index/api.jsonl", "v1/repos/_none/_none/people/bo/sessions/items/api/claude/s1/transcript.md"])
    // Nothing new: nothing is written and nothing is said.
    const quiet = sandbox({ claude: [] })
    await plugin.beforeSleep!(quiet.ctx(), quiet.instance)
    expect(quiet.said).toEqual([])
  })

  test("a sandbox you made is handed what is stored about its repo, anyone's, and no other repo's", async () => {
    const { store, plugin } = made()
    const api = sandbox({ claude: [{ id: "aaa-1", title: "Login bug", updatedAt: "2026-12-01T10:00:00Z", transcript: "the login page throws\n" }] })
    await plugin.beforeSleep!(api.ctx(), api.instance)
    const web = sandbox({ codex: [{ id: "bbb-2", title: "Dark mode", updatedAt: "2026-12-02T10:00:00Z", transcript: "add a dark mode toggle\n" }] })
    await plugin.beforeSleep!(web.ctx({ name: "web", owner: "bo" }), web.instance)
    const other = sandbox({ codex: [{ id: "ccc-3", title: "Elsewhere", updatedAt: "2026-12-03T10:00:00Z", transcript: "another repo\n" }] })
    await plugin.beforeSleep!(other.ctx({ name: "docs", repo: "https://github.com/acme/docs" }), other.instance)

    // A new sandbox has no sessions to read out yet, and is handed the repo's.
    const fresh = sandbox({ claude: [{ id: "never", updatedAt: "x", transcript: "t" }] })
    await plugin.ready!(fresh.ctx({ name: "new", firstBoot: true }), fresh.instance, { pair: false, open: false })
    expect(fresh.asked.claude).toBeUndefined()
    const handed = fresh.asked.handed as { files: Record<string, string> }
    expect(Object.keys(handed.files).sort()).toEqual(["ana-gh/api/claude/aaa-1.md", "bo/web/codex/bbb-2.md", "index.jsonl"])
    expect(handed.files["index.jsonl"]!.trim().split("\n").map((l) => JSON.parse(l))).toMatchObject([
      { id: "bbb-2", title: "Dark mode", harness: "codex", sandbox: "web", person: "bo", updatedAt: "2026-12-02T10:00:00Z", file: "bo/web/codex/bbb-2.md" },
      { id: "aaa-1", title: "Login bug", harness: "claude", sandbox: "api", person: "ana-gh", updatedAt: "2026-12-01T10:00:00Z", file: "ana-gh/api/claude/aaa-1.md" },
    ])
    // Not into someone else's sandbox, not without a repo, and not when turned off.
    const theirs = sandbox({})
    await plugin.ready!(theirs.ctx({ owner: "bo" }), theirs.instance, { pair: false, open: false })
    await plugin.ready!(theirs.ctx({ repo: null }), theirs.instance, { pair: false, open: false })
    expect(theirs.asked.handed).toBeUndefined()
    const off = sandbox({})
    await made(store, false).plugin.ready!(off.ctx(), off.instance, { pair: false, open: false })
    expect(off.asked.handed).toBeUndefined()
    // A profile with a control plane: this machine reads nothing out (its stores are there), and the
    // control plane does it after the boot it runs.
    const client = sandbox({ claude: [{ id: "c1", updatedAt: "2026-12-05T10:00:00Z", transcript: "x\n" }] })
    await plugin.ready!({ ...client.ctx(), profile: { name: "work", controlUrl: "https://cp.example" } } as unknown as SandboxContext, client.instance, { pair: false, open: false })
    expect(client.asked.claude).toBeUndefined()
    await plugin.afterBoot!(client.ctx(), client.instance)
    expect(client.asked.claude).toBeUndefined()
    process.env.SBX_SERVED = "1"
    try {
      await plugin.afterBoot!(client.ctx(), client.instance)
    } finally {
      delete process.env.SBX_SERVED
    }
    expect(client.asked.claude).toBeDefined()

    // The agents get an MCP server over those files, unless nothing is put in sandboxes.
    const reg = registry()
    plugin.register!({ registry: reg } as unknown as ProfileContext)
    expect(reg.mcpServers).toEqual([{ name: "sessions", command: "/usr/local/bin/sbx", args: ["mcp"] }])
    const none = registry()
    made(store, false).plugin.register!({ registry: none } as unknown as ProfileContext)
    expect(none.mcpServers).toEqual([])
  })

  test("lists, searches and shows what is stored, from every repo, person and sandbox", async () => {
    const { store, plugin } = made()
    const api = sandbox({ claude: [{ id: "aaa-1", title: "Login bug", updatedAt: "2026-12-01T10:00:00Z", transcript: "## User\n\nthe login page throws a TypeError on submit\n" }] })
    await plugin.beforeSleep!(api.ctx(), api.instance)
    const web = sandbox({ codex: [{ id: "bbb-2", title: "Dark mode", updatedAt: "2026-12-02T10:00:00Z", transcript: "## User\n\nadd a dark mode toggle\n" }] })
    await plugin.beforeSleep!(web.ctx({ name: "web", owner: "bo", repo: "https://github.com/acme/site" }), web.instance)
    expect((await allEntries(store, "sessions")).map((e) => `${e.repo}/${e.person}/${e.source}/${e.id}`)).toEqual(["acme/site/bo/web/bbb-2", "acme/app/ana-gh/api/aaa-1"])
    expect((await allEntries(store, "sessions", "acme/app")).map((e) => e.id)).toEqual(["aaa-1"])

    const listed = JSON.parse(await command(plugin, "sessions ls", [], { json: true }))
    expect(listed.sessions).toMatchObject([
      { id: "bbb-2", title: "Dark mode", harness: "codex", sandbox: "web", person: "bo", repo: "acme/site", updatedAt: "2026-12-02T10:00:00Z", branch: "main", commit: HEAD },
      { id: "aaa-1", title: "Login bug", harness: "claude", sandbox: "api", person: "ana-gh", repo: "acme/app", updatedAt: "2026-12-01T10:00:00Z", branch: "main", commit: HEAD },
    ])
    const ids = async (values: Record<string, unknown>) => JSON.parse(await command(plugin, "sessions ls", [], { json: true, ...values })).sessions.map((s: { id: string }) => s.id)
    expect(await ids({ harness: "claude" })).toEqual(["aaa-1"])
    expect(await ids({ repo: "acme/site" })).toEqual(["bbb-2"])
    expect(await ids({ person: "bo" })).toEqual(["bbb-2"])
    expect(await command(plugin, "sessions ls", [], { sandbox: "nowhere" })).toBe("no sessions")

    const found = JSON.parse(await command(plugin, "sessions search", ["typeerror", "LOGIN"], { json: true }))
    expect(found.results.map((s: { id: string }) => s.id)).toEqual(["aaa-1"])
    expect(found.results[0].snippet).toContain("throws a TypeError on submit")
    expect(JSON.parse(await command(plugin, "sessions search", ["toggle"], { json: true, repo: "acme/app" })).results).toEqual([])

    expect(await command(plugin, "sessions show", ["bbb"])).toBe("## User\n\nadd a dark mode toggle\n")
    expect(JSON.parse(await command(plugin, "sessions show", ["aaa-1"], { json: true })).session.transcript).toContain("TypeError")
    expect(command(plugin, "sessions show", ["zzz"])).rejects.toThrow("no stored session zzz")
    expect(command(plugin, "sessions search")).rejects.toThrow("say what to look for")
  })

  test("sync is for a sandbox that is awake, and says so for one that is asleep", async () => {
    const { store, plugin } = made()
    expect(command(plugin, "sessions sync", ["api"])).rejects.toThrow("api is asleep")
    const box = sandbox({ t3: [{ id: "t1", updatedAt: "2026-12-01T10:00:00Z", transcript: "hi" }] })
    const out = JSON.parse(await command(plugin, "sessions sync", ["api"], { json: true }, async () => ({ ctx: box.ctx(), instance: box.instance })))
    expect(out).toEqual({ sandbox: "api", stores: ["knowledge"], stored: { t3: 1 }, failed: {}, handedOver: 1 })
  })

  test("restore: a harness that can take a session back is given its own record; any other gets the transcript as a file", async () => {
    const { plugin } = made()
    const box = sandbox(
      { claude: [{ id: "s1", title: "Login", updatedAt: "2026-12-01T10:00:00Z", transcript: "## User\n\nlogin\n", native: "{\"a\":1}\n" }], t3: [{ id: "t1", title: "Thread", updatedAt: "2026-12-02T10:00:00Z", transcript: "[user]\nhi\n" }] },
      { claude: "in /work/app: claude --resume s1" },
    )
    await plugin.beforeSleep!(box.ctx(), box.instance)
    const open = async () => ({ ctx: box.ctx({ name: "new", workdir: "/work/app" }), instance: box.instance })
    expect(JSON.parse(await command(plugin, "sessions restore", ["s1", "new"], { json: true }, open))).toMatchObject({ id: "s1", into: "new", how: "resumable", next: "in /work/app: claude --resume s1" })
    expect(box.asked["restore claude"]).toEqual({ id: "s1", cwd: "/work/app", native: "{\"a\":1}\n" })
    expect(JSON.parse(await command(plugin, "sessions restore", ["t1", "new"], { json: true }, open))).toMatchObject({ how: "transcript", next: "its transcript is at /var/lib/sbx/knowledge/restored/t3-t1.md in new: start a new session and have the agent read it" })
    expect(box.asked.written).toEqual({ command: "mkdir -p /var/lib/sbx/knowledge/restored && cat > '/var/lib/sbx/knowledge/restored/t3-t1.md' && chmod 644 '/var/lib/sbx/knowledge/restored/t3-t1.md'", text: "[user]\nhi\n" })
    expect(command(plugin, "sessions restore", ["s1", "new"])).rejects.toThrow("new is asleep")
    expect(command(plugin, "sessions restore", ["s1"], {}, open)).rejects.toThrow("say into which sandbox")
  })
})

describe("the harnesses say where their sessions are", () => {
  const sources = (plugin: SandboxPlugin) => {
    const reg = registry()
    plugin.register!({ registry: reg } as unknown as ProfileContext)
    const files = (plugin.guest!({ registry: reg, sandbox: { name: "api", owner: "" }, state: { get: () => ({}), set: () => {} }, planning: false } as never) as GuestContribution).files ?? []
    return { sources: reg.sessionSources, script: (path: string) => files.find((f) => f.path === path)!.content }
  }
  const python = (script: string, input: object, env: Record<string, string>) => {
    const done = spawnSync("python3", ["-c", script], { input: JSON.stringify(input), env: { PATH: process.env.PATH ?? "", ...env }, encoding: "utf8" })
    if (done.status !== 0) throw new Error(done.stderr)
    return done.stdout
  }
  const lines = (out: string) => out.split("\n").filter(Boolean).map((l) => JSON.parse(l))
  const stamp = (file: string) => utimesSync(file, new Date("2026-12-01T10:00:00Z"), new Date("2026-12-01T10:00:00Z"))

  test("each registers commands that the files it adds can run; the sessions plugin names none of them", () => {
    const all = [[claude(), "claude", true], [codex(), "codex", false], [opencode(), "opencode", true], [antigravity(), "antigravity", false], [t3({}, { desktopVersion: () => "" }), "t3", false]] as const
    for (const [plugin, harness, restores] of all) {
      const got = sources(plugin)
      expect(got.sources).toEqual([{ harness, command: `python3 /run/sbx/sessions.d/${harness}.py`, ...(restores ? { restore: `python3 /run/sbx/sessions.d/${harness}-restore.py` } : {}) }])
      expect(got.script(`/run/sbx/sessions.d/${harness}.py`)).toContain("json.load(sys.stdin)")
      if (restores) expect(got.script(`/run/sbx/sessions.d/${harness}-restore.py`)).toContain('got["native"]')
    }
    expect(readFileSync(join(import.meta.dir, "../src/plugins/sessions/index.ts"), "utf8")).not.toMatch(/\.claude|\.codex|opencode|antigravity|thread list/)
  })

  test.skipIf(!hasPython)("Claude Code: what was said, without tool calls; nothing that is already stored; and a session put back where it resumes", () => {
    const home = dir()
    mkdirSync(join(home, ".claude/projects/-work-app"), { recursive: true })
    const file = join(home, ".claude/projects/-work-app/s1.jsonl")
    const raw =
      [
        { type: "custom-title", customTitle: "Login bug", sessionId: "s1" },
        { type: "user", message: { role: "user", content: "the login is broken" }, timestamp: "2026-12-01T09:00:00Z", cwd: "/work/app" },
        { type: "assistant", message: { role: "assistant", content: [{ type: "text", text: "Looking." }, { type: "tool_use", name: "Bash", input: { command: "secret-thing" } }] } },
        { type: "user", message: { role: "user", content: [{ type: "tool_result", content: "tool output" }] } },
        { type: "assistant", isSidechain: true, message: { role: "assistant", content: "a subagent's aside" } },
        { type: "assistant", message: { role: "assistant", content: [{ type: "text", text: "Fixed." }] } },
      ].map((l) => JSON.stringify(l)).join("\n") + "\nnot json\n"
    writeFileSync(file, raw)
    stamp(file)
    const script = sources(claude()).script("/run/sbx/sessions.d/claude.py")
    expect(lines(python(script, {}, { SBX_SESSION_HOMES: home }))).toEqual([
      { id: "s1", title: "Login bug", updatedAt: "2026-12-01T10:00:00Z", createdAt: "2026-12-01T09:00:00Z", cwd: "/work/app", transcript: "## User\n\nthe login is broken\n\n## Claude\n\nLooking.\n\n## Claude\n\nFixed.\n", native: raw },
    ])
    expect(lines(python(script, { s1: "2026-12-01T10:00:00Z" }, { SBX_SESSION_HOMES: home }))).toEqual([])

    const elsewhere = dir()
    const said = python(sources(claude()).script("/run/sbx/sessions.d/claude-restore.py"), { id: "s1", cwd: "/work/my.app", native: raw }, { SBX_SESSION_HOME: elsewhere })
    expect(said.trim()).toBe("in /work/my.app: claude --resume s1")
    expect(readFileSync(join(elsewhere, ".claude/projects/-work-my-app/s1.jsonl"), "utf8")).toBe(raw)
  })

  test.skipIf(!hasPython)("Codex: the same, by the session's own id, without what Codex puts in the person's mouth", () => {
    const home = dir()
    mkdirSync(join(home, ".codex/sessions/2026/12/01"), { recursive: true })
    const file = join(home, ".codex/sessions/2026/12/01/rollout-2026-12-01T09-00-00-abc.jsonl")
    const message = (role: string, text: string) => ({ type: "response_item", payload: { type: "message", role, content: [{ type: role === "assistant" ? "output_text" : "input_text", text }] } })
    writeFileSync(
      file,
      [
        { type: "session_meta", timestamp: "2026-12-01T09:00:00Z", payload: { id: "abc", cwd: "/work/app", timestamp: "2026-12-01T09:00:00Z" } },
        message("developer", "be careful"),
        message("user", "<environment_context>cwd</environment_context>"),
        message("user", "add a dark mode toggle"),
        { type: "response_item", payload: { type: "function_call", name: "shell" } },
        message("assistant", "Done."),
      ].map((l) => JSON.stringify(l)).join("\n") + "\n",
    )
    stamp(file)
    const script = sources(codex()).script("/run/sbx/sessions.d/codex.py")
    expect(lines(python(script, {}, { SBX_SESSION_HOMES: home }))).toEqual([
      { id: "abc", title: "add a dark mode toggle", updatedAt: "2026-12-01T10:00:00Z", createdAt: "2026-12-01T09:00:00Z", cwd: "/work/app", transcript: "## User\n\nadd a dark mode toggle\n\n## Codex\n\nDone.\n" },
    ])
    expect(lines(python(script, { abc: "2026-12-01T10:00:00Z" }, { SBX_SESSION_HOMES: home }))).toEqual([])
    expect(existsSync(file)).toBe(true)
  })

  test.skipIf(!hasPython)("Antigravity: from its own log of a conversation, the person's and the model's words", () => {
    const root = dir()
    const file = join(root, "brain/conv-1/.system_generated/logs/transcript.jsonl")
    const t3File = join(root, "brain/conv-t3/.system_generated/logs/transcript.jsonl")
    mkdirSync(dirname(file), { recursive: true })
    mkdirSync(dirname(t3File), { recursive: true })
    writeFileSync(
      file,
      [
        { step_index: 0, source: "USER_EXPLICIT", type: "USER_INPUT", created_at: "2026-12-01T09:00:00Z", content: "<USER_REQUEST>\nwhy is the build slow\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nnot theirs\n</ADDITIONAL_METADATA>" },
        { step_index: 1, source: "MODEL", type: "PLANNER_RESPONSE", thinking: "private", tool_calls: [{ name: "run", args: {} }] },
        { step_index: 2, source: "MODEL", type: "GENERIC", content: "Created At: 2026-12-01T09:00:01Z\nexit_code: 0\nraw tool output" },
        { step_index: 3, source: "SYSTEM", type: "GENERIC", content: "tool output" },
        { step_index: 4, source: "MODEL", type: "PLANNER_RESPONSE", content: "The cache is cold." },
      ].map((l) => JSON.stringify(l)).join("\n") + "\n",
    )
    writeFileSync(
      t3File,
      [
        {
          step_index: 0,
          source: "USER_EXPLICIT",
          type: "USER_INPUT",
          created_at: "2026-12-01T09:05:00Z",
          content: "<USER_REQUEST>\n<t3_code_instructions>\nboilerplate rules\n</t3_code_instructions>\n\n<user_request>\nrun the aggregations\n</user_request><runtime_info>meta</runtime_info>\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nnot theirs\n</ADDITIONAL_METADATA>",
        },
        { step_index: 1, source: "MODEL", type: "PLANNER_RESPONSE", content: "Running the aggregations now." },
      ].map((l) => JSON.stringify(l)).join("\n") + "\n",
    )
    stamp(file)
    stamp(t3File)
    const script = sources(antigravity()).script("/run/sbx/sessions.d/antigravity.py")
    expect(lines(python(script, {}, { SBX_SESSION_ROOTS: root }))).toEqual([
      { id: "conv-1", title: "why is the build slow", updatedAt: "2026-12-01T10:00:00Z", createdAt: "2026-12-01T09:00:00Z", transcript: "## User\n\nwhy is the build slow\n\n## Antigravity\n\nThe cache is cold.\n" },
      { id: "conv-t3", title: "run the aggregations", updatedAt: "2026-12-01T10:00:00Z", createdAt: "2026-12-01T09:05:00Z", transcript: "## User\n\nrun the aggregations\n\n## Antigravity\n\nRunning the aggregations now.\n" },
    ])
    expect(lines(python(script, { "conv-1": "2026-12-01T10:00:00Z", "conv-t3": "2026-12-01T10:00:00Z" }, { SBX_SESSION_ROOTS: root }))).toEqual([])
  })

  test.skipIf(!hasPython)("OpenCode: skips idle CLI invocations when nothing unsynced exists, uses --standalone, and falls back for 1.x", () => {
    const root = dir()
    const workdir = join(root, "work/app")
    const otherDir = join(root, "elsewhere/repo")
    const binDir = join(root, "bin")
    const dataHome = join(root, "xdg")
    const dbPath = join(dataHome, "opencode/opencode.db")
    const logPath = join(root, "opencode-calls.jsonl")
    mkdirSync(workdir, { recursive: true })
    mkdirSync(otherDir, { recursive: true })
    mkdirSync(binDir, { recursive: true })
    mkdirSync(join(dbPath, ".."), { recursive: true })

    const fakeBin = join(binDir, "opencode")
    writeFileSync(
      fakeBin,
      [
        "#!/usr/bin/env python3",
        "import json, os, sys",
        "args = sys.argv[1:]",
        "with open(os.environ['FAKE_OPENCODE_LOG'], 'a', encoding='utf-8') as f:",
        "    f.write(json.dumps({'cwd': os.getcwd(), 'args': args}) + '\\n')",
        "if os.environ.get('FAKE_OPENCODE_V1') == '1' and '--standalone' in args:",
        "    sys.stderr.write('Unknown argument: standalone\\n')",
        "    sys.exit(1)",
        "rest = [a for a in args if a != '--standalone']",
        "if rest[:2] == ['session', 'list']:",
        "    print(os.environ['FAKE_OPENCODE_LIST'])",
        "elif rest[:2] == ['session', 'export']:",
        "    sys.stdout.write(os.environ['FAKE_OPENCODE_EXPORT'])",
      ].join("\n") + "\n",
    )
    chmodSync(fakeBin, 0o755)

    const updatedMs = 1_764_583_200_000 // 2025-12-01T10:00:00Z
    const createdMs = 1_764_579_600_000 // 2025-12-01T09:00:00Z
    const updatedIso = "2025-12-01T10:00:00Z"
    const createdIso = "2025-12-01T09:00:00Z"
    const exportedJson = JSON.stringify({
      messages: [
        { type: "user", text: "debug sleep loop" },
        { type: "assistant", content: [{ type: "text", text: "Fixed idle polling." }] },
      ],
    })
    const baseEnv = (extra: Record<string, string> = {}) => ({
      PATH: `${binDir}:${process.env.PATH ?? ""}`,
      SBX_WORKDIR: workdir,
      XDG_DATA_HOME: dataHome,
      FAKE_OPENCODE_LOG: logPath,
      FAKE_OPENCODE_LIST: JSON.stringify([{ id: "ses_1", created: createdMs, updated: updatedMs, directory: workdir }]),
      FAKE_OPENCODE_EXPORT: exportedJson,
      ...extra,
    })
    const calls = () => {
      if (!existsSync(logPath)) return []
      const content = readFileSync(logPath, "utf8").trim()
      rmSync(logPath)
      return content ? content.split("\n").map((line) => JSON.parse(line) as { cwd: string; args: string[] }) : []
    }
    const script = sources(opencode()).script("/run/sbx/sessions.d/opencode.py")

    // 1. No DB yet -> zero CLI calls.
    expect(lines(python(script, {}, baseEnv()))).toEqual([])
    expect(calls()).toEqual([])

    // 2. DB has only kv/project + empty session_v2 -> zero CLI calls.
    const db = new Database(dbPath)
    db.exec(`
      CREATE TABLE kv (key TEXT PRIMARY KEY, time_updated INTEGER);
      CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT, time_active INTEGER);
      CREATE TABLE session_v2 (id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, directory TEXT, time_created INTEGER, time_updated INTEGER);
      CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
      INSERT INTO kv VALUES ('models-dev:v4:catalog', ${updatedMs});
      INSERT INTO project VALUES ('p_app', '${workdir}', ${updatedMs});
      INSERT INTO project VALUES ('p_other', '${otherDir}', ${updatedMs});
    `)
    expect(lines(python(script, {}, baseEnv()))).toEqual([])
    expect(calls()).toEqual([])

    // 3. Session with zero messages -> zero CLI calls.
    db.exec(`INSERT INTO session_v2 VALUES ('ses_empty', 'p_app', NULL, '${workdir}', ${createdMs}, ${updatedMs});`)
    expect(lines(python(script, {}, baseEnv()))).toEqual([])
    expect(calls()).toEqual([])

    // 4. Session with messages outside SBX_WORKDIR -> zero CLI calls.
    db.exec(`
      INSERT INTO session_v2 VALUES ('ses_other', 'p_other', NULL, '${otherDir}', ${createdMs}, ${updatedMs});
      INSERT INTO session_message VALUES ('msg_other', 'ses_other', ${createdMs}, ${updatedMs});
    `)
    expect(lines(python(script, {}, baseEnv()))).toEqual([])
    expect(calls()).toEqual([])

    // 5. Session with messages in SBX_WORKDIR -> runs with --standalone and exports JSON.
    db.exec(`
      INSERT INTO session_v2 VALUES ('ses_1', 'p_app', NULL, '${workdir}', ${createdMs}, ${updatedMs});
      INSERT INTO session_message VALUES ('msg_1', 'ses_1', ${createdMs}, ${updatedMs});
    `)
    db.close()

    expect(lines(python(script, {}, baseEnv()))).toEqual([
      {
        id: "ses_1",
        title: "debug sleep loop",
        updatedAt: updatedIso,
        createdAt: createdIso,
        cwd: workdir,
        transcript: "## User\n\ndebug sleep loop\n\n## OpenCode\n\nFixed idle polling.\n",
        native: exportedJson,
      },
    ])
    expect(calls().map((call) => call.args)).toEqual([
      ["--standalone", "session", "list", "--format", "json", "-n", "200"],
      ["--standalone", "session", "export", "ses_1"],
    ])

    // 6. Re-running once stored in known -> zero CLI calls.
    expect(lines(python(script, { ses_1: updatedIso }, baseEnv()))).toEqual([])
    expect(calls()).toEqual([])

    // 7. 1.x fallback when --standalone is rejected.
    expect(lines(python(script, {}, baseEnv({ FAKE_OPENCODE_V1: "1" })))).toEqual([
      {
        id: "ses_1",
        title: "debug sleep loop",
        updatedAt: updatedIso,
        createdAt: createdIso,
        cwd: workdir,
        transcript: "## User\n\ndebug sleep loop\n\n## OpenCode\n\nFixed idle polling.\n",
        native: exportedJson,
      },
    ])
    expect(calls().map((call) => call.args)).toEqual([
      ["--standalone", "session", "list", "--format", "json", "-n", "200"],
      ["session", "list", "--format", "json", "-n", "200"],
      ["--standalone", "session", "export", "ses_1"],
      ["session", "export", "ses_1"],
    ])
  })

  test.skipIf(!hasPython)("OpenCode: reads uncheckpointed WAL rows instead of falling back to immutable=1", () => {
    const root = dir()
    const workdir = join(root, "work/app")
    const binDir = join(root, "bin")
    const dataHome = join(root, "xdg")
    const dbPath = join(dataHome, "opencode/opencode.db")
    mkdirSync(workdir, { recursive: true })
    mkdirSync(binDir, { recursive: true })
    mkdirSync(join(dbPath, ".."), { recursive: true })

    const updatedMs = 1_764_583_200_000
    const createdMs = 1_764_579_600_000
    const exportedJson = JSON.stringify({
      messages: [
        { type: "user", text: "wal session" },
        { type: "assistant", content: [{ type: "text", text: "Read from WAL." }] },
      ],
    })
    const fakeBin = join(binDir, "opencode")
    writeFileSync(
      fakeBin,
      [
        "#!/usr/bin/env python3",
        "import json, os, sys",
        "args = [a for a in sys.argv[1:] if a != '--standalone']",
        "if args[:2] == ['session', 'list']:",
        `    print(${JSON.stringify(JSON.stringify([{ id: "ses_wal", created: createdMs, updated: updatedMs, directory: workdir }]))})`,
        "elif args[:2] == ['session', 'export']:",
        `    sys.stdout.write(${JSON.stringify(exportedJson)})`,
      ].join("\n") + "\n",
    )
    chmodSync(fakeBin, 0o755)

    const db = new Database(dbPath)
    try {
      db.exec(`
        PRAGMA journal_mode = WAL;
        CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT, time_active INTEGER);
        CREATE TABLE session_v2 (id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, directory TEXT, time_created INTEGER, time_updated INTEGER);
        CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
        INSERT INTO project VALUES ('p_app', '${workdir}', ${updatedMs});
      `)
      // Write committed rows that stay in -wal while the Database handle remains open.
      db.exec(`
        INSERT INTO session_v2 VALUES ('ses_wal', 'p_app', NULL, '${workdir}', ${createdMs}, ${updatedMs});
        INSERT INTO session_message VALUES ('msg_wal', 'ses_wal', ${createdMs}, ${updatedMs});
      `)
      expect(existsSync(`${dbPath}-wal`)).toBe(true)
      expect(statSync(`${dbPath}-wal`).size).toBeGreaterThan(0)

      const script = sources(opencode()).script("/run/sbx/sessions.d/opencode.py")
      const exported = lines(python(script, {}, { PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_WORKDIR: workdir, XDG_DATA_HOME: dataHome }))
      expect(exported.map((s) => s.id)).toEqual(["ses_wal"])
    } finally {
      db.close()
    }
  })
})

describe("inside a sandbox without a control plane: its own sbx reads what it was handed", () => {
  const at = dir()
  mkdirSync(at, { recursive: true })
  writeFileSync(join(at, "guest.json"), JSON.stringify({ v: 1, version: "test", commit: "", profile: "work", sandbox: "api", owner: "ana", bootId: "b", repo: REPO, branch: "main", workdir: "/nowhere", api: "" }))
  const env = { PATH: process.env.PATH ?? "", HOME: at, SBX_SESSIONS_DIR: join(at, "sessions"), SBX_GUEST_CONFIG: join(at, "guest.json"), SBX_GUEST_PARTS: join(at, "guest.d"), SBX_GUEST_TOKEN_FILE: join(at, "token") }
  const sbx = (args: string[], input?: string) => spawnSync("bun", [join(import.meta.dir, "../src/guest/main.ts"), ...args], { input, env, encoding: "utf8" })

  test("what is handed over replaces what was there, and nothing lands outside", () => {
    const give = (given: Record<string, string>) => sbx(["sessions", "receive"], JSON.stringify({ files: given }))
    expect(give({ "old/x.md": "old", "index.jsonl": "" }).status).toBe(0)
    const index = [
      { id: "aaa-1", title: "Login bug", harness: "claude", sandbox: "api", person: "ana", repo: "acme/app", updatedAt: "2026-12-01T10:00:00Z", file: "ana/api/claude/aaa-1.md" },
      { id: "bbb-2", title: "Dark mode", harness: "codex", sandbox: "web", person: "bo", repo: "acme/app", updatedAt: "2026-12-02T10:00:00Z", file: "bo/web/codex/bbb-2.md" },
    ]
    const done = give({ "ana/api/claude/aaa-1.md": "the login page throws a TypeError on submit", "bo/web/codex/bbb-2.md": "add a dark mode toggle", "../../escape.md": "no", "index.jsonl": index.map((e) => JSON.stringify(e)).join("\n") + "\n" })
    expect(done.status).toBe(0)
    expect(existsSync(join(at, "sessions/old/x.md"))).toBe(false)
    expect(readFileSync(join(at, "sessions/bo/web/codex/bbb-2.md"), "utf8")).toBe("add a dark mode toggle")
    expect(existsSync(join(at, "escape.md"))).toBe(false)
  })

  test("search, ls and show read it, and say where they read from", () => {
    const found = JSON.parse(sbx(["sessions", "search", "typeerror", "login", "--json"]).stdout)
    expect(found.source).toContain("not the control plane")
    expect(found.results).toEqual([expect.objectContaining({ id: "aaa-1", title: "Login bug", snippet: "the login page throws a TypeError on submit" })])
    expect(JSON.parse(sbx(["sessions", "ls", "--person", "bo", "--json"]).stdout).sessions.map((s: { id: string }) => s.id)).toEqual(["bbb-2"])
    expect(JSON.parse(sbx(["sessions", "show", "bbb", "--json"]).stdout).session).toMatchObject({ id: "bbb-2", transcript: "add a dark mode toggle", truncated: false })
    // Pushing needs a control plane; an option it does not know is refused.
    const push = sbx(["sessions", "push"])
    expect(push.status).toBe(1)
    expect(push.stderr).toContain("sbx: this sandbox's profile does not keep sessions")
    expect(sbx(["sessions", "ls", "--nope"]).status).toBe(2)
  })

  test("the MCP server is the same commands: its tools, a search, a session, and an error for what it does not know", () => {
    const ask = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "search_sessions", arguments: { query: "typeerror login" } } },
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "read_session", arguments: { id: "bbb" } } },
      { jsonrpc: "2.0", id: 5, method: "resources/list" },
    ]
    const done = sbx(["mcp"], ask.map((a) => JSON.stringify(a)).join("\n") + "\n")
    const replies = done.stdout.trim().split("\n").map((l) => JSON.parse(l))
    expect(replies.map((r) => r.id)).toEqual([1, 2, 3, 4, 5])
    expect(replies[0].result).toMatchObject({ protocolVersion: "2025-06-18", serverInfo: { name: "sbx-sessions" } })
    expect(replies[1].result.tools.map((t: { name: string }) => t.name)).toEqual(["search_sessions", "list_sessions", "read_session"])
    expect(JSON.parse(replies[2].result.content[0].text).results).toEqual([expect.objectContaining({ id: "aaa-1", snippet: "the login page throws a TypeError on submit" })])
    expect(JSON.parse(replies[3].result.content[0].text).session).toMatchObject({ id: "bbb-2", transcript: "add a dark mode toggle", truncated: false })
    expect(replies[4].error.code).toBe(-32601)
  })

  test("handed fallback supports relative --since, --until, --offset, URL --repo, uppercase --harness, and chunked show --offset", () => {
    const recent = new Date(Date.now() - 10 * 60_000).toISOString()
    const index = [
      { id: "rec-1", title: "Recent work", harness: "claude", sandbox: "api", person: "ana", repo: "acme/app", updatedAt: recent, file: "ana/api/claude/rec-1.md" },
      { id: "old-1", title: "Old work", harness: "codex", sandbox: "web", person: "bo", repo: "acme/app", updatedAt: "2026-11-01T10:00:00Z", file: "bo/web/codex/old-1.md" },
    ]
    const give = sbx(["sessions", "receive"], JSON.stringify({
      files: {
        "ana/api/claude/rec-1.md": "0123456789abcdefghijklmnopqrstuvwxyz",
        "bo/web/codex/old-1.md": "old transcript line with target keyword",
        "index.jsonl": index.map((e) => JSON.stringify(e)).join("\n") + "\n",
      },
    }))
    expect(give.status).toBe(0)

    const sinceRel = JSON.parse(sbx(["sessions", "ls", "--since", "1h", "--repo", "https://github.com/acme/app.git", "--harness", "CLAUDE", "--json"]).stdout)
    expect(sinceRel.sessions.map((s: { id: string }) => s.id)).toEqual(["rec-1"])

    const untilOld = JSON.parse(sbx(["sessions", "ls", "--until", "2026-11-15T00:00:00Z", "--json"]).stdout)
    expect(untilOld.sessions.map((s: { id: string }) => s.id)).toEqual(["old-1"])

    const paged = JSON.parse(sbx(["sessions", "ls", "--offset", "1", "--limit", "1", "--json"]).stdout)
    expect(paged.total).toBe(2)
    expect(paged.sessions.map((s: { id: string }) => s.id)).toEqual(["old-1"])

    const chunk1 = JSON.parse(sbx(["sessions", "show", "rec-1", "--max-chars", "10", "--offset", "0", "--json"]).stdout)
    expect(chunk1.session).toMatchObject({ transcript: "0123456789", truncated: true, chars: 36 })
    const chunk2 = JSON.parse(sbx(["sessions", "show", "rec-1", "--max-chars", "10", "--offset", "10", "--json"]).stdout)
    expect(chunk2.session).toMatchObject({ transcript: "abcdefghij", truncated: true, chars: 36 })
    const chunkEnd = JSON.parse(sbx(["sessions", "show", "rec-1", "--max-chars", "10", "--offset", "30", "--json"]).stdout)
    expect(chunkEnd.session).toMatchObject({ transcript: "uvwxyz", truncated: false, chars: 36 })
  })
})

describe("concurrent session handOver and resilient sync", () => {
  const sandbox = (out: Record<string, object[] | null | "throw">) => {
    const asked: Record<string, unknown> = {}
    const said: string[] = []
    return {
      asked,
      said,
      ctx: (over: Partial<SandboxContext["sandbox"]> = {}): SandboxContext => ({
        profile: { name: "work", base: "work", dir: dir(), providerDir: dir(), flags: "" },
        settings: { cpu: 2, memoryMiB: 1024, timeoutHours: 1, idleMinutes: 10, keepSnapshots: 1, git: { name: "", email: "" }, welcome: { enabled: true, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} },
        provider: { name: "fake", description: "fake", app: "sbx", capabilities: new Set(), hasSecret: async () => false, putSecret: async () => {}, readSecret: async () => ({}), identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }) },
        registry: {
          ...registry(),
          sessionSources: Object.keys(out).map((harness) => ({ harness, command: `export ${harness}` })),
        },
        sandbox: { name: "api", repo: REPO, branch: "main", workdir: "/work/app", repos: ["app"], extraRepos: [], firstBoot: false, kind: "dev", owner: "", ...over },
        state: { get: () => ({}), set: () => {} },
        local: { get: () => ({}), set: () => {} },
        planning: false,
        say: (line) => void said.push(line),
      }),
      instance: {
        id: "sb-1",
        exec: async (command: string, opts?: { stdin?: string }) => {
          if (command.startsWith("git ")) return { code: 0, stdout: `${HEAD}\n`, stderr: "" }
          if (command.startsWith("export ")) {
            const harness = command.replace("export ", "")
            asked[harness] = JSON.parse(opts?.stdin ?? "{}")
            const lines = out[harness]
            if (lines === "throw") throw new Error("transport reset")
            return lines === null ? { code: 1, stdout: "", stderr: "python3: not found" } : { code: 0, stdout: lines!.map((l) => JSON.stringify(l)).join("\n") + "\n", stderr: "" }
          }
          asked[command.includes("sessions receive") ? "handed" : "written"] = JSON.parse(opts?.stdin ?? "{}")
          return { code: 0, stdout: "1\n", stderr: "" }
        },
        tunnelUrl: async () => "",
        connectToken: async () => ({ url: "", token: "" }),
        sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
      } as unknown as Instance,
    }
  }

  test("handOver fetches transcripts concurrently while preserving newest-first index order", async () => {
    const base = localStore({ path: dir() })
    let inFlight = 0
    let maxInFlight = 0
    const trackedStore = {
      ...base,
      get: async (key: string) => {
        inFlight++
        if (inFlight > maxInFlight) maxInFlight = inFlight
        await new Promise((r) => setTimeout(r, 15))
        try {
          return await base.get(key)
        } finally {
          inFlight--
        }
      },
    }
    const plugin = sessions({ stores: () => [knowledgeSessions(trackedStore)], person: async () => "ana-gh" })
    const box = sandbox({
      claude: [
        { id: "s1", title: "First", updatedAt: "2026-12-01T10:00:00Z", transcript: "one\n" },
        { id: "s2", title: "Second", updatedAt: "2026-12-02T10:00:00Z", transcript: "two\n" },
        { id: "s3", title: "Third", updatedAt: "2026-12-03T10:00:00Z", transcript: "three\n" },
      ],
    })
    await plugin.beforeSleep!(box.ctx(), box.instance)
    maxInFlight = 0
    const fresh = sandbox({})
    await plugin.ready!(fresh.ctx({ name: "new", firstBoot: true }), fresh.instance, { pair: false, open: false })
    expect(maxInFlight).toBeGreaterThan(1)
    const handed = fresh.asked.handed as { files: Record<string, string> }
    const ids = handed.files["index.jsonl"]!.trim().split("\n").map((l) => (JSON.parse(l) as { id: string }).id)
    expect(ids).toEqual(["s3", "s2", "s1"])
  })

  const TARGET = { profile: "work", sandbox: "api", person: "ana-gh", repo: "acme/app" }
  const session = (id: string, minute: number, over: object = {}) => ({ harness: "claude", id, title: id, updatedAt: new Date(Date.UTC(2026, 11, 1, 10, minute)).toISOString(), transcript: `text of ${id}\n`, ...over })
  /** Wake a new sandbox on a store: what it was handed (null: nothing was sent to it), and what was said. */
  const handedBy = async (store: ReturnType<typeof localStore>, limits = {}) => {
    const plugin = sessions({ stores: () => [knowledgeSessions(store, limits)], person: async () => "ana-gh" })
    const box = sandbox({})
    await plugin.ready!(box.ctx({ name: "new", firstBoot: true }), box.instance, { pair: false, open: false })
    const files = (box.asked.handed as { files: Record<string, string> } | undefined)?.files
    const rows = files ? files["index.jsonl"]!.split("\n").filter(Boolean).map((l) => JSON.parse(l) as { id: string; sandbox: string; harness: string; file: string }) : null
    return { rows, ids: rows?.map((r) => r.id) ?? null, texts: rows?.map((r) => files![r.file]) ?? null, said: box.said }
  }

  test("handOver reads each transcript once and the indexes twice, however many sessions there are", async () => {
    const base = localStore({ path: dir() })
    const kept = knowledgeSessions(base)
    for (let b = 0; b < 3; b++) await kept.put({ ...TARGET, sandbox: `box${b}` }, Array.from({ length: 20 }, (_, i) => session(`s-${b}-${i}`, b * 20 + i)))
    await kept.put({ ...TARGET, sandbox: "other", repo: "acme/site" }, [session("elsewhere", 0)])
    const calls = { list: 0, index: 0, body: 0 }
    const { ids } = await handedBy({
      ...base,
      list: (prefix) => (calls.list++, base.list(prefix)),
      get: (key) => (calls[key.includes("/_index/") ? "index" : "body"]++, base.get(key)),
    })
    expect(ids).toEqual(Array.from({ length: 60 }, (_, i) => `s-${2 - Math.floor(i / 20)}-${19 - (i % 20)}`))
    expect(calls).toEqual({ list: 2, index: 3 + 4, body: 60 })
  })

  test("handOver hands over what a list and a get of each would: shared ids, starts of ids, lines that can't be read, and what changed in between", async () => {
    const base = localStore({ path: dir() })
    const kept = knowledgeSessions(base)
    const other = { ...TARGET, sandbox: "web", person: "bo" }
    await kept.put(TARGET, [
      session("both", 1, { transcript: "claude's\n" }),
      session("both", 2, { harness: "codex", transcript: "codex's\n" }),
      session("abc", 3),
      session("abc-def", 4),
      session("gone", 5),
      session("start", 6),
      session("start-of-it", 7),
      session("changed", 8),
      session("two-repos", 9),
      session("empty", 10, { transcript: "" }),
    ])
    await kept.put(other, [session("both", 11, { transcript: "bo's\n" })])
    await kept.put({ ...TARGET, repo: "acme/site" }, [session("two-repos", 12)])
    const index = indexKey("acme/app", "ana-gh", "sessions", "api")
    await base.put(index, `not json\n${await base.get(index)}{"v":1,"id":"half\n`)
    /** A store where, after the first listing was read and before any other is, two are deleted and one goes on. */
    const moving = (): ReturnType<typeof localStore> => {
      let lists = 0
      let moved: Promise<void> | undefined
      const move = async () => {
        for (const id of ["gone", "start"]) await kept.deleteSession!({ ...TARGET }, id)
        await kept.put(TARGET, [session("changed", 30, { transcript: "more of it\n" })])
      }
      return {
        ...base,
        list: async (prefix) => {
          if (++lists > 1) await (moved ??= move())
          return base.list(prefix)
        },
      }
    }
    const before = (await base.get(index))!
    // As it was done: one listing, then a get of each.
    const slow = knowledgeSessions(moving())
    const asBefore: Array<[string, string, string, string]> = []
    for (const e of (await slow.list({ profile: "work", repo: "acme/app", limit: 200 })).sessions) {
      const got = await slow.get({ profile: "work", sandbox: e.sandbox, harness: e.harness, person: e.person }, e.id)
      if (got.kind === "found" && got.session.transcript) asBefore.push([e.sandbox, e.harness, e.id, got.session.transcript])
    }
    await base.put(index, before)
    await kept.put(TARGET, [session("changed", 8)])
    await base.put(index, before)
    const { rows, texts, said } = await handedBy(moving())
    expect(rows!.map((r, i) => [r.sandbox, r.harness, r.id, texts![i]!])).toEqual(asBefore)
    expect(asBefore).toEqual([
      ["web", "claude", "both", "bo's\n"],
      ["api", "claude", "changed", "more of it\n"],
      ["api", "claude", "start-of-it", "text of start-of-it\n"],
      ["api", "claude", "start", "text of start-of-it\n"],
      ["api", "claude", "abc-def", "text of abc-def\n"],
      ["api", "claude", "abc", "text of abc\n"],
      ["api", "codex", "both", "codex's\n"],
      ["api", "claude", "both", "claude's\n"],
    ])
    expect(said).toEqual([])
  })

  test("a session whose index can't be read again is left out, not replaced by another repo's with its id", async () => {
    const base = localStore({ path: dir() })
    await knowledgeSessions(base).put(TARGET, [session("twin", 1)])
    await knowledgeSessions(base).put({ ...TARGET, sandbox: "web" }, [session("w1", 2)])
    await knowledgeSessions(base).put({ ...TARGET, repo: "acme/site" }, [session("twin", 3, { transcript: "the other repo's\n" })])
    let reads = 0
    const { ids, texts, said } = await handedBy(
      { ...base, get: async (key) => (key === indexKey("acme/app", "ana-gh", "sessions", "api") && ++reads > 1 ? Promise.reject(new Error("connection reset")) : base.get(key)) },
      { againMs: 1 },
    )
    expect(ids).toEqual(["w1"])
    expect(texts).toEqual(["text of w1\n"])
    expect(said[0]).toContain("api.jsonl: connection reset")
  })

  test("one read that fails or hangs does not keep the other sessions from a sandbox", async () => {
    const base = localStore({ path: dir() })
    await knowledgeSessions(base).put(TARGET, ["s1", "s2", "s3", "s4", "s5"].map((id, i) => session(id, i)))
    await knowledgeSessions(base).put({ ...TARGET, sandbox: "web" }, [session("w1", 9)])
    const tries: Record<string, number> = {}
    const store = (fail: (key: string, nth: number) => Promise<string | null> | undefined) => ({
      ...base,
      get: async (key: string) => fail(key, (tries[key] = (tries[key] ?? 0) + 1)) ?? base.get(key),
    })
    const quick = { ms: 200, againMs: 1 }
    const { ids, said } = await handedBy(
      store((key, nth) => {
        if (key.includes("/s2/")) return Promise.reject(new Error("connection reset"))
        if (key.includes("/s3/")) return new Promise(() => {})
        if (key.includes("/s4/") && nth === 1) return Promise.reject(new Error("SlowDown"))
      }),
      quick,
    )
    expect(ids).toEqual(["w1", "s5", "s4", "s1"])
    expect(said).toHaveLength(1)
    expect(said[0]).toMatch(/handed over without what could not be read: .*\/s2\/transcript\.md: connection reset \(and 1 more\)/)
    // An index: the other sandboxes' sessions.
    const noIndex = await handedBy(store((key) => (key.endsWith("/web.jsonl") ? Promise.reject(new Error("denied")) : undefined)), quick)
    expect(noIndex.ids).toEqual(["s5", "s4", "s3", "s2", "s1"])
    expect(noIndex.said[0]).toContain("web.jsonl: denied")
    // Nothing at all: the sandbox keeps what it was handed before.
    const nothing = await handedBy(store(() => Promise.reject(new Error("signed out"))), quick)
    expect(nothing.ids).toBeNull()
    expect(nothing.said[0]).toMatch(/could not read the stored sessions: .*signed out/)
  })

  test("M3: throwing session source does not drop transcripts from sibling harnesses", async () => {
    const store = localStore({ path: dir() })
    const plugin = sessions({ stores: () => [knowledgeSessions(store)], person: async () => "ana-gh" })
    const box = sandbox({
      claude: "throw",
      codex: [{ id: "c1", title: "Codex work", updatedAt: "2026-12-03T10:00:00Z", transcript: "hello\n" }],
    })
    await plugin.beforeSleep!(box.ctx(), box.instance)
    expect(box.said.some((s) => s.includes("could not read claude's") && s.includes("transport reset"))).toBe(true)
    const saved = await readIndex(store, repoKey(REPO), "ana-gh", "sessions", "api")
    expect(saved.map((e) => e.id)).toEqual(["c1"])
  })
})
