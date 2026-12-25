/**
 * The S3 knowledge store's own requests, against an S3 made here: what a read and a write cost,
 * what is read from the copy, and what happens when S3 is busy, elsewhere, cut off or refuses.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { signAwsRequest } from "../src/core/aws-sigv4.ts"
import { allEntries, copyPerson, indexKey, readIndex, writeIndex, type Entry } from "../src/core/knowledge.ts"
import { s3Store, type S3StoreOptions, type S3StoreOverrides } from "../src/knowledge/s3.ts"
import { needsCli } from "../src/knowledge/s3-requests.ts"
import { knowledgeSessions } from "../src/sessions/stores.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-s3-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
let n = 0
const newDir = () => join(TMP, `d${++n}`)

interface Seen {
  readonly method: string
  readonly url: URL
  readonly headers: Record<string, string>
  readonly key: string
}
interface World {
  /** Answers in S3's place; undefined lets it answer. */
  readonly before?: (seen: Seen, nth: number) => Response | undefined | Promise<Response | undefined>
  readonly region?: string
  readonly bucket?: string
  readonly clock?: () => number
}

const error = (status: number, code: string, more = "", headers: Record<string, string> = {}) =>
  new Response(`<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${code}</Code><Message>it said ${code}</Message>${more}</Error>`, { status, headers })
const escaped = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;")

const world = (objects: Record<string, string> = {}, w: World = {}) => {
  const bucket = w.bucket ?? "team-knowledge"
  const clock = w.clock ?? Date.now
  const at = new Map<string, { body: Buffer; modified: number; type?: string }>(Object.entries(objects).map(([key, body]) => [key, { body: Buffer.from(body), modified: Date.parse("2026-12-01T10:00:00Z") }]))
  const seen: Seen[] = []
  const aws: string[][] = []
  const keys = new Map([["AKID1", "secret-one"], ["AKID2", "secret-two"]])
  const md5 = (body: Buffer) => createHash("md5").update(body).digest("hex")
  const send = async (raw: string, init: RequestInit & { headers?: unknown; body?: unknown }): Promise<Response> => {
    const url = new URL(raw)
    const headers = init.headers as Record<string, string>
    const inPath = bucket.includes(".")
    const path = inPath ? url.pathname.slice(bucket.length + 1) : url.pathname
    const key = decodeURIComponent(path.replace(/^\//, ""))
    const one = { method: init.method!, url, headers, key }
    seen.push(one)
    const instead = await w.before?.(one, seen.length)
    if (instead) return instead
    const region = w.region ?? "us-west-2"
    expect(url.host).toMatch(inPath ? /^s3\.[a-z0-9-]+\.amazonaws\.com$/ : /^team-knowledge\.s3\.[a-z0-9-]+\.amazonaws\.com$/)
    if (!url.host.includes(`.${region}.`)) return error(301, "PermanentRedirect", "", { "x-amz-bucket-region": region })
    const body = init.body ? Buffer.from(init.body as Uint8Array) : undefined
    const id = /Credential=([^/]+)\//.exec(headers.authorization!)![1]!
    const stamp = headers["x-amz-date"]!.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, "$1-$2-$3T$4:$5:$6Z")
    if (Math.abs(Date.parse(stamp) - clock()) > 900_000) return error(403, "RequestTimeTooSkewed", "", { date: new Date(clock()).toUTCString() })
    const token = headers["x-amz-security-token"]
    const again = signAwsRequest({ method: one.method, url: raw, region, service: "s3", credentials: { AccessKeyId: id, SecretAccessKey: keys.get(id) ?? "", ...(token ? { SessionToken: token } : {}) }, headers: body ? { "content-type": headers["content-type"]!, "content-md5": headers["content-md5"]! } : {}, ...(body ? { body: body.toString() } : {}), now: new Date(stamp) })
    if (again.headers.authorization !== headers.authorization) return error(403, "SignatureDoesNotMatch")
    if (one.method === "PUT") {
      expect(headers["content-md5"]).toBe(createHash("md5").update(body!).digest("base64"))
      at.set(key, { body: body!, modified: clock(), type: headers["content-type"] })
      return new Response("", { headers: { etag: `"${md5(body!)}"` } })
    }
    if (!key) {
      const prefix = url.searchParams.get("prefix")!
      const from = url.searchParams.get("continuation-token") ?? ""
      const all = [...at.keys()].filter((k) => k.startsWith(prefix) && k > from).sort()
      const page = all.slice(0, 1000)
      const coded = (k: string) => encodeURIComponent(k).replace(/%2F/g, "/").replace(/%20/g, "+")
      return new Response(
        `<?xml version="1.0"?><ListBucketResult><EncodingType>url</EncodingType><IsTruncated>${all.length > 1000}</IsTruncated>${all.length > 1000 ? `<NextContinuationToken>${escaped(page.at(-1)!)}</NextContinuationToken>` : ""}${page
          .map((k) => `<Contents><Key>${coded(k)}</Key><LastModified>${new Date(at.get(k)!.modified).toISOString()}</LastModified><ETag>&quot;${md5(at.get(k)!.body)}&quot;</ETag><Size>${at.get(k)!.body.length}</Size></Contents>`)
          .join("")}</ListBucketResult>`,
      )
    }
    const there = at.get(key)
    if (!there) return error(404, "NoSuchKey")
    return new Response(new Uint8Array(there.body), { headers: { "last-modified": new Date(there.modified).toUTCString(), "content-length": String(there.body.length), etag: `"${md5(there.body)}"` } })
  }
  /** An `aws` that hands over the next credentials each time one store asks. */
  const cli = () => {
    let hands = 0
    return async (_command: string, args: ReadonlyArray<string>) => {
      aws.push([...args])
      const [id, secret] = [...keys][hands++] ?? [...keys].at(-1)!
      return { code: 0, stdout: JSON.stringify({ Version: 1, AccessKeyId: id, SecretAccessKey: secret, SessionToken: "tok/en+1" }), stderr: "" }
    }
  }
  const store = (overrides: S3StoreOverrides = {}, options: Partial<S3StoreOptions> = {}) => s3Store({ bucket, ...options }, { run: cli() as never, fetch: send as never, dir: newDir(), waitMs: 1, quietMs: 200, ...overrides })
  const took = () => {
    const out = seen.splice(0).reduce<Record<string, number>>((all, one) => ({ ...all, [one.key || one.method !== "GET" ? one.method : "LIST"]: (all[one.key || one.method !== "GET" ? one.method : "LIST"] ?? 0) + 1 }), {})
    return out
  }
  return { store, seen, aws, at, took }
}

const INDEX = "v1/repos/acme/app/people/ana/sessions/_index/api.jsonl"
const entry = (i: number, person = "ana", source = "api"): Entry => ({
  v: 1, folder: "sessions", id: `s${i}`, repo: "acme/app", person, source, title: `title ${i}`,
  updatedAt: new Date(Date.parse("2026-12-01T00:00:00Z") - i * 60_000).toISOString(),
  bodyKey: `v1/repos/acme/app/people/${person}/sessions/items/${source}/claude/s${i}/transcript.md`, extra: { harness: "claude", chars: "9" },
})
const sessionsOf = (count: number) => {
  const entries = Array.from({ length: count }, (_, i) => entry(i))
  return { [INDEX]: entries.map((e) => JSON.stringify(e)).join("\n") + "\n", ...Object.fromEntries(entries.map((e, i) => [e.bodyKey, `needle x${i % 10}x`])) }
}

describe("what it costs", () => {
  test("reading one index is one request, whatever else is in the bucket, and a write is one more", async () => {
    const s3 = world({ [INDEX]: `${JSON.stringify(entry(1))}\n`, ...Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`v1/other/${i}`, "x"])) })
    const store = s3.store()
    expect((await readIndex(store, "acme/app", "ana", "sessions", "api")).map((e) => e.id)).toEqual(["s1"])
    expect(s3.took()).toEqual({ GET: 1 })
    await writeIndex(store, "acme/app", "ana", "sessions", "api", [entry(2)])
    expect(s3.took()).toEqual({ PUT: 1 })
    expect(s3.at.get(INDEX)!.type).toBe("application/json")
    await store.put("v1/a/transcript.md", "hé")
    expect(s3.at.get("v1/a/transcript.md")!.type).toBe("text/markdown; charset=utf-8")
    // The CLI was asked for the credentials, once, and for nothing else.
    expect(s3.aws).toEqual([["configure", "export-credentials", "--format", "process"]])
    expect(await store.get("v1/not/there")).toBeNull()
  })

  test("an index is read as it is now, also after a listing: what another machine wrote is not written over", async () => {
    const s3 = world({ [INDEX]: `${JSON.stringify(entry(1))}\n` })
    const [here, there] = [s3.store(), s3.store()]
    expect((await allEntries(here, "sessions")).length).toBe(1)
    await writeIndex(there, "acme/app", "ana", "sessions", "api", [entry(1), entry(2)])
    expect((await readIndex(here, "acme/app", "ana", "sessions", "api")).map((e) => e.id)).toEqual(["s1", "s2"])
  })

  test("one that lives long (a control plane) sees what others wrote since", async () => {
    let now = 1_800_000_000_000
    const s3 = world({ "v1/repos/a": "1" })
    const store = s3.store({ now: () => now })
    expect(await store.list("v1/repos/")).toEqual(["v1/repos/a"])
    await s3.store().put("v1/repos/b", "2")
    now += 11_000
    expect([...(await store.list("v1/repos/"))].sort()).toEqual(["v1/repos/a", "v1/repos/b"])
  })

  test("a search reads everything, downloads it once, and the next one only what is new", async () => {
    const s3 = world(sessionsOf(100))
    const dir = newDir()
    const search = (words: string) => knowledgeSessions(s3.store({ dir })).search(words, { profile: "p", limit: 100 })
    expect((await search("needle x3x")).total).toBe(10)
    expect(s3.took()).toEqual({ LIST: 1, GET: 101 })
    expect((await search("needle x3x")).total).toBe(10)
    expect(s3.took()).toEqual({ LIST: 1 })
    await s3.store({ dir: newDir() }).put(entry(5).bodyKey, "needle x3x")
    s3.took()
    expect((await search("needle x3x")).total).toBe(11)
    expect(s3.took()).toEqual({ LIST: 1, GET: 1 })
  })

  test("a search reads ahead, so that it doesn't wait for one after the other", async () => {
    let open = 0
    let most = 0
    const s3 = world(sessionsOf(200), {
      before: async (one) => {
        if (!one.key) return undefined
        most = Math.max(most, ++open)
        await Bun.sleep(5)
        open--
        return undefined
      },
    })
    await knowledgeSessions(s3.store()).search("needle", { profile: "p" })
    expect(most).toBeGreaterThan(8)
    expect(most).toBeLessThanOrEqual(16)
    expect(s3.took()).toEqual({ LIST: 1, GET: 201 })
  })

  test("reading one session downloads one transcript; what this machine wrote is not downloaded", async () => {
    const s3 = world(sessionsOf(30))
    const dir = newDir()
    expect((await knowledgeSessions(s3.store({ dir })).get({ profile: "p" }, "s7")).kind).toBe("found")
    expect(s3.took()).toEqual({ LIST: 1, GET: 2 })
    await s3.store({ dir }).put(entry(9).bodyKey, "mine")
    s3.took()
    const got = await knowledgeSessions(s3.store({ dir })).get({ profile: "p" }, "s9")
    expect(got.kind === "found" && got.session.transcript).toBe("mine")
    expect(s3.took()).toEqual({ LIST: 1 })
  })

  test("a session whose index line came after the listing is asked for", async () => {
    const s3 = world(sessionsOf(2), {
      before: (one) => {
        if (one.key === INDEX && !s3.at.has(entry(9).bodyKey)) {
          s3.at.set(entry(9).bodyKey, { body: Buffer.from("late"), modified: Date.now() })
          s3.at.set(INDEX, { body: Buffer.from(`${JSON.stringify(entry(9))}\n`), modified: Date.now() })
        }
        return undefined
      },
    })
    const got = await knowledgeSessions(s3.store()).get({ profile: "p" }, "s9")
    expect(got.kind === "found" && got.session.transcript).toBe("late")
  })

  test("a copy that `aws s3 sync` left is used, and what is gone from the bucket leaves it", async () => {
    const key = "v1/repos/acme/app/x/transcript.md"
    const s3 = world({ [key]: "from s3" })
    const dir = newDir()
    for (const [name, at] of [[key, "2026-12-01T10:00:00Z"], ["v1/repos/acme/app/x/native", "2026-12-01T10:00:00Z"]] as const) {
      mkdirSync(dirname(join(dir, name)), { recursive: true })
      writeFileSync(join(dir, name), "by sync")
      utimesSync(join(dir, name), new Date(at), new Date(at))
    }
    const store = s3.store({ dir })
    expect(await store.list("v1/repos/")).toEqual([key])
    expect(await store.get(key, { listed: true })).toBe("by sync")
    expect(existsSync(join(dir, "v1/repos/acme/app/x/native"))).toBe(false)
    // Without `listed` it is the bucket that is asked, and the copy is only the owner's to read.
    expect(await store.get(key)).toBe("from s3")
    expect(statSync(join(dir, key)).mode & 0o777).toBe(0o600)
    expect(readdirSync(dirname(join(dir, key)))).toEqual(["transcript.md"])
  })

  test("a person's sessions are copied, and a second time nothing is", async () => {
    const s3 = world(sessionsOf(20))
    const store = s3.store()
    expect(await copyPerson(store, ["ana"], "zed")).toEqual({ copied: 20, entries: 20, kept: 0 })
    expect(await copyPerson(s3.store(), ["ana"], "zed")).toEqual({ copied: 0, entries: 0, kept: 0 })
    expect((await readIndex(store, "acme/app", "zed", "sessions", "api")).length).toBe(20)
  })
})

describe("two at once", () => {
  test("of two who write the same key one is kept whole, and each reads that one after", async () => {
    const s3 = world({ "v1/repos/a": "0" })
    const [one, two] = [s3.store(), s3.store()]
    await Promise.all([one.list("v1/"), two.list("v1/")])
    await Promise.all([one.put("v1/repos/a", "1".repeat(1000)), two.put("v1/repos/a", "2".repeat(1000))])
    const won = s3.at.get("v1/repos/a")!.body.toString()
    expect(["1".repeat(1000), "2".repeat(1000)]).toContain(won)
    expect([await one.get("v1/repos/a"), await two.get("v1/repos/a")]).toEqual([won, won])
  })

  test("the credentials kept between commands are one sign-in's: a default profile's and a role's are kept apart", () => {
    const dir = newDir()
    mkdirSync(join(dir, "bin"), { recursive: true })
    writeFileSync(join(dir, "bin/aws"), `#!/bin/sh\necho "{\\"AccessKeyId\\":\\"AKID-$AWS_DEFAULT_PROFILE$AWS_ROLE_ARN\\",\\"SecretAccessKey\\":\\"x\\"}"\n`, { mode: 0o755 })
    const clean = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("AWS_")))
    const as = (env: Record<string, string>) =>
      spawnSync(process.execPath, ["-e", `const { exportAwsCredentials } = await import(${JSON.stringify(join(import.meta.dir, "../src/core/aws-sigv4.ts"))}); console.log((await exportAwsCredentials()).AccessKeyId)`], {
        env: { ...clean, PATH: `${join(dir, "bin")}:${process.env.PATH}`, SBX_STATE_DIR: dir, AWS_CONFIG_FILE: "/dev/null", AWS_SHARED_CREDENTIALS_FILE: "/dev/null", AWS_EC2_METADATA_DISABLED: "true", ...env },
        encoding: "utf8",
      }).stdout.trim()
    expect([as({ AWS_DEFAULT_PROFILE: "a" }), as({ AWS_DEFAULT_PROFILE: "b" })]).toEqual(["AKID-a", "AKID-b"])
    const role = (name: string) => as({ AWS_WEB_IDENTITY_TOKEN_FILE: "/dev/null", AWS_ROLE_ARN: name })
    expect([role("r1"), role("r2")]).toEqual(["AKID-r1", "AKID-r2"])
  })
})

describe("names", () => {
  test("more than a thousand keys, and keys with odd characters", async () => {
    const odd = ["v1/a b+c/ü'()*!~.md", "v1/a&b<c>/100%.md", "v1/=?#/x:@,;$.md", 'v1/"q"/\\back.md']
    const s3 = world(Object.fromEntries(Array.from({ length: 2300 }, (_, i) => [`v1/k${i}`, "x"])))
    const store = s3.store()
    for (const key of odd) await store.put(key, key)
    for (const key of odd) expect(await store.get(key)).toBe(key)
    s3.took()
    const keys = await store.list("v1/")
    expect(keys.length).toBe(2304)
    expect(keys).toEqual(expect.arrayContaining(odd))
    expect(s3.took()).toEqual({ LIST: 3 })
  })

  test("a key that is no path is refused, and one in the bucket is passed over", async () => {
    const s3 = world({ "v1/a//b": "x", "v1/dir/": "", "v1/../../etc": "x", "v1/ok": "x" })
    expect(await s3.store().list("v1/")).toEqual(["v1/ok"])
    for (const key of ["../x", "/etc/passwd", "v1//x", "v1/../../x", ""]) {
      await expect(s3.store().put(key, "x")).rejects.toThrow("not a key")
      await expect(s3.store().get(key)).rejects.toThrow("not a key")
    }
  })

  test("a bucket with a dot in its name is in the path, where a certificate covers it", async () => {
    const s3 = world({ "v1/a b": "x" }, { bucket: "team.knowledge" })
    const store = s3.store()
    expect(await store.list("v1/")).toEqual(["v1/a b"])
    expect(await store.get("v1/a b")).toBe("x")
    expect(s3.seen.map((one) => one.url.host)).toEqual(["s3.us-west-2.amazonaws.com", "s3.us-west-2.amazonaws.com"])
  })
})

describe("when S3 says no", () => {
  test("a bucket of another region is found, and remembered", async () => {
    const s3 = world({ "v1/a": "x" }, { region: "eu-west-1" })
    const store = s3.store()
    expect(await store.get("v1/a")).toBe("x")
    expect(await store.get("v1/a")).toBe("x")
    expect(s3.seen.map((one) => one.url.host.split(".")[2])).toEqual(["us-west-2", "eu-west-1", "eu-west-1"])
  })

  test("307, and 400 with the region in the body; without a region the bucket's head is asked", async () => {
    for (const [answer, requests] of [
      [() => error(307, "TemporaryRedirect", "", { "x-amz-bucket-region": "eu-west-1", location: "https://elsewhere.example.com/" }), 2],
      [() => error(400, "AuthorizationHeaderMalformed", "<Region>eu-west-1</Region>"), 2],
      [(one: Seen) => (one.method === "HEAD" ? new Response(null, { status: 301, headers: { "x-amz-bucket-region": "eu-west-1" } }) : error(301, "PermanentRedirect")), 3],
    ] as const) {
      const s3 = world({ "v1/a": "x" }, { region: "eu-west-1", before: (one) => (one.url.host.includes("us-west-2") ? answer(one) : undefined) })
      expect(await s3.store().get("v1/a")).toBe("x")
      expect(s3.seen.length).toBe(requests)
      expect(s3.seen.every((one) => one.url.host.endsWith(".amazonaws.com"))).toBe(true)
    }
    const lost = world({}, { before: () => error(301, "PermanentRedirect", "", { "x-amz-bucket-region": "evil.example.com/" }) })
    await expect(lost.store().get("v1/a")).rejects.toThrow("PermanentRedirect")
  })

  test("credentials that run out in the middle are asked for again, once for all who wait", async () => {
    const s3 = world(sessionsOf(40), { before: (one, nth) => (nth > 5 && one.headers.authorization!.includes("AKID1") ? error(400, "ExpiredToken") : undefined) })
    expect((await knowledgeSessions(s3.store()).search("needle", { profile: "p" })).total).toBe(40)
    expect(s3.aws.length).toBe(2)
    const store = world({}, { before: () => error(400, "ExpiredToken") }).store({}, { profile: "work" })
    await expect(store.get("v1/a")).rejects.toThrow(/could not read S3 bucket team-knowledge \(us-west-2\): ExpiredToken: .*aws sso login --profile work/)
  })

  test("busy, and a connection cut in the middle of a body or gone quiet: made again, a few times", async () => {
    const cut = () => new Response("needl", { headers: { "content-length": "10" } })
    const broken = () => Promise.reject(new Error("ECONNRESET"))
    const quiet = () => new Response(new ReadableStream({ start: (c) => c.enqueue(new Uint8Array(3)) }))
    for (const answer of [() => error(503, "SlowDown"), () => error(500, "InternalError"), cut, broken, quiet]) {
      const s3 = world({ "v1/a": "needle x1x" }, { before: (_, nth) => (nth < 3 ? answer() : undefined) })
      expect(await s3.store({ quietMs: 50 }).get("v1/a")).toBe("needle x1x")
      expect(s3.seen.length).toBe(3)
    }
    const listing = world({ "v1/a": "x" }, { before: (_, nth) => (nth === 1 ? new Response("<ListBucketResult><Contents><Key>v1/b</Key>") : undefined) })
    expect(await listing.store().list("v1/")).toEqual(["v1/a"])
    const down = world({}, { before: () => error(503, "SlowDown") })
    await expect(down.store().put("v1/a", "x")).rejects.toThrow(/could not write to S3 bucket team-knowledge \(us-west-2\): SlowDown/)
  })

  test("a clock that is wrong is allowed for", async () => {
    const s3 = world({ "v1/a": "x" }, { clock: () => Date.now() + 3 * 3_600_000 })
    expect(await s3.store().get("v1/a")).toBe("x")
    expect(s3.seen.length).toBe(2)
  })

  test("a refusal is said at once and not made again; what isn't there is told from what is denied", async () => {
    const s3 = world({}, { before: (one) => (one.method === "PUT" ? error(403, "AccessDenied") : undefined) })
    await expect(s3.store().put("v1/a", "x")).rejects.toThrow("could not write to S3 bucket team-knowledge (us-west-2): AccessDenied: it said AccessDenied")
    expect(s3.seen.length).toBe(1)
    const strict = world({ "v1/a": "x" }, { before: (one) => (one.key ? error(403, "AccessDenied") : undefined) })
    expect(await strict.store().get("v1/none")).toBeNull()
    await expect(strict.store().get("v1/a")).rejects.toThrow("AccessDenied")
    const whole = world({ "v1/repos/a": "x" }, { before: (one) => (one.url.searchParams.get("prefix") === "v1/repos/" ? error(403, "AccessDenied") : undefined) })
    expect(await whole.store().list("v1/repos/")).toEqual(["v1/repos/a"])
    await expect(world({}, { before: () => error(404, "NoSuchBucket") }).store().get("v1/a")).rejects.toThrow("NoSuchBucket")
  })

  test("with the right to list `v1/` alone, what isn't there is still nothing, and a new sandbox stores its first session", async () => {
    const theirs = "v1/repos/acme/app/people/bo/sessions/_index/web.jsonl"
    let now = 1_800_000_000_000
    let denied = [theirs]
    // As S3 does without the right to list the key itself: "denied" of what isn't there as well.
    const s3 = world({ [theirs]: `${JSON.stringify(entry(1, "bo", "web"))}\n`, ...Object.fromEntries(Array.from({ length: 1500 }, (_, i) => [`v1/other/${i}`, "x"])) }, {
      before: (one) => {
        if (one.method !== "GET") return undefined
        if (one.key) return s3.at.has(one.key) && !denied.includes(one.key) ? undefined : error(403, "AccessDenied")
        return one.url.searchParams.get("prefix") === "v1/" ? undefined : error(403, "AccessDenied")
      },
    })
    const store = s3.store({ now: () => now })
    const target = { profile: "p", sandbox: "api", person: "ana", repo: "acme/app", branch: null, commit: null }
    expect(await knowledgeSessions(store).put(target, [{ harness: "claude", id: "s1", title: "One", updatedAt: "2026-12-01T00:00:00Z", transcript: "x" }])).toEqual({ stored: 1, skipped: 0 })
    expect((await readIndex(store, "acme/app", "ana", "sessions", "api")).map((e) => e.id)).toEqual(["s1"])
    // The listing made a moment ago answers for however many more are not there.
    s3.took()
    expect(await Promise.all([1, 2, 3, 4, 5].map((i) => store.get(`v1/none/${i}`)))).toEqual([null, null, null, null, null])
    expect(s3.took()).toEqual({ GET: 5 })
    // There, but not ours to read: said, not taken for nothing.
    await expect(store.get(theirs)).rejects.toThrow("AccessDenied")
    await expect(s3.store().get(theirs)).rejects.toThrow("AccessDenied")
    // Taken out of the bucket since the last listing: nothing.
    denied = []
    now += 2_000
    s3.at.delete(theirs)
    expect(await store.get(theirs)).toBeNull()
    await expect(s3.store().get("notes/x")).rejects.toThrow("AccessDenied")
  })

  test("no CLI, or one that is signed out, says what to do; no secret is in what is said", async () => {
    const s3 = world({})
    const store = (stderr: string, code: number) => s3.store({ run: (async () => ({ code, stdout: "", stderr })) as never }, { profile: "work" })
    await expect(store("Error: spawn aws ENOENT", -1).get("v1/a")).rejects.toThrow("the aws CLI did not start")
    await expect(store("Error loading SSO Token: Token for work does not exist", 255).get("v1/a")).rejects.toThrow("aws sso login --profile work")
    const refused = world({}, { before: () => error(403, "SignatureDoesNotMatch", "<StringToSign>x</StringToSign>") })
    const said = await refused.store().get("v1/a").catch((cause: Error) => cause.message)
    expect(said).not.toMatch(/secret-one|tok\/en|AKID/)
  })
})

describe("what stays with the aws CLI", () => {
  const given = (env: Record<string, string>, config = "", region = "us-west-2") => {
    const file = `${newDir()}.config`
    writeFileSync(file, config)
    const all: Record<string, string | undefined> = { AWS_ENDPOINT_URL: undefined, AWS_ENDPOINT_URL_S3: undefined, AWS_USE_FIPS_ENDPOINT: undefined, AWS_USE_DUALSTACK_ENDPOINT: undefined, AWS_CA_BUNDLE: undefined, REQUESTS_CA_BUNDLE: undefined, AWS_SHARED_CREDENTIALS_FILE: "/dev/null", AWS_CONFIG_FILE: file, ...env }
    const was = Object.fromEntries(Object.keys(all).map((name) => [name, process.env[name]]))
    const set = (to: Record<string, string | undefined>) => Object.entries(to).forEach(([name, value]) => (value === undefined ? delete process.env[name] : (process.env[name] = value)))
    set(all)
    try {
      return needsCli(region)
    } finally {
      set(was)
    }
  }
  test("an endpoint of one's own, FIPS, a CA only it reads, and partitions with names of their own", () => {
    expect(given({})).toBe(false)
    expect(given({}, "[profile work]\nsso_session = a\nregion = eu-west-1\nrole_arn = arn:aws:iam::1:role/x\n")).toBe(false)
    expect(given({ AWS_ENDPOINT_URL_S3: "http://127.0.0.1:9000" })).toBe(true)
    expect(given({ AWS_ENDPOINT_URL: "http://127.0.0.1:9000" })).toBe(true)
    expect(given({ AWS_CA_BUNDLE: "/not/there.pem" })).toBe(true)
    expect(given({}, "[default]\nendpoint_url = http://127.0.0.1:9000\n")).toBe(true)
    expect(given({}, "[default]\ns3 =\n  use_accelerate_endpoint = true\n")).toBe(true)
    expect(given({}, "", "us-iso-east-1")).toBe(true)
    expect(given({}, "", "cn-north-1")).toBe(false)
  })
})
