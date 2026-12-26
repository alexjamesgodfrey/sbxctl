/**
 * What the S3 knowledge store does by itself (reads one key before anything is listed, writes one), and that
 * everything it is not sure of goes to the `aws` CLI. The CLI's own way is in sessions.test.ts.
 */
import { afterAll, describe, expect, setSystemTime, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { indexKey, readIndex } from "../src/core/knowledge.ts"
import { isPlainKey, needsCli } from "../src/knowledge/s3-requests.ts"
import { s3Store } from "../src/knowledge/s3.ts"
import { knowledgeSessions } from "../src/sessions/stores.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-s3-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
let n = 0
const newDir = () => join(TMP, `d${++n}`)

const KEY = indexKey("acme/app", "ana", "sessions", "api")
const line = `${JSON.stringify({ v: 1, folder: "sessions", id: "s1", repo: "acme/app", person: "ana", source: "api", title: "t", updatedAt: "2026-12-01T00:00:00Z", bodyKey: "v1/x/transcript.md", extra: { harness: "claude" } })}\n`
const md5 = (body: string) => createHash("md5").update(body).digest("hex")
const good = (body: string, more: Record<string, string> = {}) => new Response(body, { headers: { "x-amz-request-id": "R", "content-length": String(Buffer.byteLength(body)), etag: `"${md5(body)}"`, ...more } })
const refuses = (status: number, code: string) => new Response(`<Error><Code>${code}</Code><Message>it said ${code}</Message></Error>`, { status, headers: { "x-amz-request-id": "R" } })

/** The same objects behind both: S3, which `answer` can stand in for, and an `aws` that syncs and copies. */
const world = (objects: Record<string, string>, answer?: (nth: number) => Response | Promise<Response> | undefined, cli?: { code: number; stderr: string }) => {
  const asked: string[] = []
  const aws: string[] = []
  const types: Record<string, string> = {}
  const fetch = async (url: string, init: { method: string; body?: string; headers: Record<string, string> }) => {
    asked.push(url)
    const key = decodeURIComponent(new URL(url).pathname.slice(1))
    if (init.method === "PUT") {
      const instead = await answer?.(asked.length)
      if (instead) return instead
      expect(init.headers["content-md5"]).toBe(createHash("md5").update(init.body!).digest("base64"))
      objects[key] = init.body!
      types[key] = init.headers["content-type"]!
      return new Response("", { headers: { "x-amz-request-id": "R", etag: `"${md5(init.body!)}"` } })
    }
    return (await answer?.(asked.length)) ?? (key in objects ? good(objects[key]!) : refuses(404, "NoSuchKey"))
  }
  const run = async (_command: string, args: ReadonlyArray<string>, options?: { input?: string }) => {
    aws.push(args[1]!)
    if (cli) return { code: cli.code, stdout: "", stderr: cli.stderr }
    if (args[0] === "configure") return { code: 0, stdout: '{"Version":1,"AccessKeyId":"AKID","SecretAccessKey":"very-secret","SessionToken":"tok/en"}', stderr: "" }
    if (args[1] === "sync") {
      for (const [key, body] of Object.entries(objects)) {
        mkdirSync(dirname(join(dirname(args[3]!), key)), { recursive: true })
        writeFileSync(join(dirname(args[3]!), key), body)
      }
    } else objects[args[3]!.replace("s3://team-knowledge/", "")] = options?.input ?? ""
    return { code: 0, stdout: "", stderr: "" }
  }
  return { asked, aws, types, store: (timeoutMs = 1000) => s3Store({ bucket: "team-knowledge", profile: "work" }, { run: run as never, fetch: fetch as never, dir: newDir(), timeoutMs }) }
}

describe("one key is one request", () => {
  test("an index is read by itself; the bucket is copied when something is listed, and then the copy is read", async () => {
    const s3 = world({ [KEY]: line, "v1/other": "x" })
    const store = s3.store()
    expect((await readIndex(store, "acme/app", "ana", "sessions", "api")).map((e) => e.id)).toEqual(["s1"])
    expect(await store.get("v1/not/there")).toBeNull()
    expect(s3.asked.map((url) => new URL(url).host)).toEqual(["team-knowledge.s3.us-west-2.amazonaws.com", "team-knowledge.s3.us-west-2.amazonaws.com"])
    expect(s3.aws).toEqual(["export-credentials", "export-credentials"])
    expect([...(await store.list("v1/"))].sort()).toEqual(["v1/other", KEY].sort())
    expect(await store.get(KEY)).toBe(line)
    expect(s3.asked.length).toBe(2)
    expect(s3.aws.slice(2)).toEqual(["sync"])
  })

  test("a sandbox's sessions are stored without a copy of the bucket", async () => {
    const objects: Record<string, string> = { [KEY]: line }
    const s3 = world(objects)
    const target = { profile: "p", sandbox: "api", person: "ana", repo: "acme/app", branch: null, commit: null }
    expect(await knowledgeSessions(s3.store()).put(target, [{ harness: "claude", id: "s2", title: "Two", updatedAt: "2026-12-01T00:00:00Z", transcript: "x" }])).toEqual({ stored: 1, skipped: 0 })
    expect(s3.aws).toEqual(["export-credentials", "export-credentials", "export-credentials"])
    expect(s3.types).toEqual({ [KEY]: "application/json", "v1/repos/acme/app/people/ana/sessions/items/api/claude/s2/transcript.md": "text/markdown; charset=utf-8" })
    expect(objects[KEY]!.trim().split("\n").length).toBe(2)
  })

  test("a key with a plus or an at sign is spelled out, since S3 takes a bare plus for a space", async () => {
    const s3 = world({ "v1/a+b/c@d:e/x.md": "x" })
    expect(await s3.store().get("v1/a+b/c@d:e/x.md")).toBe("x")
    expect(s3.asked).toEqual(["https://team-knowledge.s3.us-west-2.amazonaws.com/v1/a%2Bb/c%40d%3Ae/x.md"])
  })

  test("503 is asked once more", async () => {
    const s3 = world({ [KEY]: line }, (nth) => (nth === 1 ? refuses(503, "SlowDown") : undefined))
    expect(await s3.store().get(KEY)).toBe(line)
    expect(s3.asked.length).toBe(2)
    expect(s3.aws).not.toContain("sync")
  })
})

describe("whatever is unexpected goes to the aws CLI, for the rest of the command", () => {
  const cases: Record<string, () => Response | Promise<Response>> = {
    "denied, as a missing key is without the right to list": () => refuses(403, "AccessDenied"),
    "a signature S3 doesn't take": () => refuses(403, "SignatureDoesNotMatch"),
    "credentials that ran out": () => refuses(400, "ExpiredToken"),
    "a wrong clock": () => refuses(403, "RequestTimeTooSkewed"),
    "a bucket of another region": () => new Response("", { status: 301, headers: { "x-amz-request-id": "R", "x-amz-bucket-region": "eu-west-1" } }),
    "no such bucket": () => refuses(404, "NoSuchBucket"),
    "busy for long": () => refuses(503, "SlowDown"),
    "a proxy's page": () => new Response("<html>sign in</html>", { headers: { "content-length": "20" } }),
    "a proxy's own 404": () => new Response("<Code>NoSuchKey</Code>", { status: 404 }),
    "a body cut short": () => good("half", { "content-length": "400" }),
    "a body that isn't what was stored": () => good(line, { etag: `"${md5("else")}"` }),
    "no ETag": () => new Response(line, { headers: { "x-amz-request-id": "R", "content-length": String(line.length) } }),
    "no length": () => new Response(line, { headers: { "x-amz-request-id": "R" } }),
    "no connection": () => Promise.reject(new Error("ECONNREFUSED")),
    "no answer": () => new Promise(() => {}),
  }
  for (const [what, answer] of Object.entries(cases))
    test(what, async () => {
      const s3 = world({ [KEY]: line }, answer)
      const store = s3.store(50)
      expect(await store.get(KEY)).toBe(line)
      expect(await store.get("v1/not/there")).toBeNull()
      expect(s3.asked.length).toBe(what === "busy for long" ? 2 : 1)
      expect(s3.aws.filter((one) => one === "sync").length).toBe(1)

      const objects: Record<string, string> = {}
      const writing = world(objects, answer)
      const other = writing.store(50)
      await other.put(KEY, "one")
      await other.put(KEY, "two")
      expect(objects).toEqual({ [KEY]: "two" })
      expect(writing.aws.filter((one) => one === "cp").length).toBe(2)
      expect(writing.asked.length).toBe(what === "busy for long" ? 2 : 1)
    })

  test("but not for good: a control plane keeps its store for weeks", async () => {
    const s3 = world({}, (nth) => (nth === 1 ? refuses(403, "AccessDenied") : undefined))
    const store = s3.store()
    try {
      await store.put(KEY, "one")
      await store.put(KEY, "two")
      expect([s3.asked.length, s3.aws.filter((one) => one === "cp").length]).toEqual([1, 2])
      setSystemTime(new Date(Date.now() + 5 * 60_000 + 1))
      await store.put(KEY, "three")
      expect([s3.asked.length, s3.aws.filter((one) => one === "cp").length]).toEqual([2, 2])
    } finally {
      setSystemTime()
    }
  })

  test("encrypted with a key of KMS, or put in parts, the ETag is no checksum, and the body is taken", async () => {
    const answers: Array<Record<string, string>> = [{ etag: `"${md5("else")}"`, "x-amz-server-side-encryption": "aws:kms" }, { etag: `"${md5("else")}-3"` }]
    for (const more of answers) {
      const s3 = world({ [KEY]: line }, () => good(line, more))
      expect(await s3.store().get(KEY)).toBe(line)
      expect(s3.aws).toEqual(["export-credentials"])
    }
  })

  test("what the CLI says is what people see, and no secret is in it", async () => {
    const out = world({}, undefined, { code: 255, stderr: "Error loading SSO Token: Token for work does not exist" })
    await expect(out.store().get(KEY)).rejects.toThrow("could not read S3 bucket team-knowledge (us-west-2): Error loading SSO Token: Token for work does not exist. Sign in with the AWS profile work")
    expect(out.asked).toEqual([])
  })

  test("a connection that is reset in the middle of a body", async () => {
    const server = createServer((socket) => {
      socket.on("error", () => {})
      socket.once("data", () => {
        socket.write("HTTP/1.1 200 OK\r\nx-amz-request-id: R\r\ncontent-length: 50000\r\n\r\n" + "x".repeat(20_000))
        setTimeout(() => socket.resetAndDestroy(), 10)
      })
    })
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready))
    try {
      const s3 = world({ [KEY]: line }, () => fetch(`http://127.0.0.1:${(server.address() as { port: number }).port}/`))
      expect(await s3.store().get(KEY)).toBe(line)
      expect(s3.aws).toContain("sync")
    } finally {
      server.close()
    }
  })
})

describe("a write", () => {
  test("is read back, from the bucket and from the copy after a listing", async () => {
    const s3 = world({})
    const store = s3.store()
    await store.put(KEY, "hé\n")
    expect(await store.get(KEY)).toBe("hé\n")
    expect(await store.list("v1/")).toEqual([KEY])
    await store.put(KEY, "two")
    expect(await store.get(KEY)).toBe("two")
    expect(s3.aws).not.toContain("cp")
  })

  test("that may have gone through is made again by the CLI, whole and the same", async () => {
    const objects: Record<string, string> = {}
    // Stored, and the answer lost.
    const s3 = world(objects, () => {
      objects[KEY] = "body"
      return Promise.reject(new Error("ECONNRESET"))
    })
    await s3.store().put(KEY, "body")
    expect(objects).toEqual({ [KEY]: "body" })
    expect(s3.aws).toEqual(["export-credentials", "cp"])
  })

  test("a large object, and a key the layout doesn't make, are the CLI's, and the next write isn't", async () => {
    const objects: Record<string, string> = {}
    const s3 = world(objects)
    const store = s3.store()
    await store.put("v1/large", "x".repeat(5_000_001))
    await store.put("v1/a b", "x")
    expect([s3.asked.length, s3.aws]).toEqual([0, ["cp", "cp"]])
    await store.put(KEY, "x")
    expect([s3.asked.length, s3.aws.length]).toEqual([1, 3])
    expect(objects[KEY]).toBe("x")
  })
})

describe("what is never asked for from here", () => {
  test("keys that the layout doesn't make", () => {
    for (const key of [KEY, "v1/repos/_none/_none/people/a@b/x/items/a+b/c:d/transcript.md"]) expect(isPlainKey(key)).toBe(true)
    for (const key of ["", "v1", "v2/a", "v1//a", "v1/../a", "v1/.a", "v1/a b", "v1/é", "v1/a%2Fb", "v1/a?b", "v1/a/", "/v1/a", "v1/a\n"]) expect(isPlainKey(key)).toBe(false)
  })

  test("a bucket at an address only the CLI knows", () => {
    const given = (env: Record<string, string>, config = "", bucket = "team-knowledge", region = "us-west-2") => {
      const file = `${newDir()}.config`
      writeFileSync(file, config)
      const was = { ...process.env }
      for (const name of Object.keys(process.env)) if (name.startsWith("AWS_") || name === "REQUESTS_CA_BUNDLE") delete process.env[name]
      Object.assign(process.env, { AWS_SHARED_CREDENTIALS_FILE: "/dev/null", AWS_CONFIG_FILE: file, ...env })
      try {
        return needsCli(bucket, region)
      } finally {
        for (const name of Object.keys(process.env)) if (!(name in was)) delete process.env[name]
        Object.assign(process.env, was)
      }
    }
    expect(given({}, "[profile work]\nsso_session = a\nregion = eu-west-1\nrole_arn = arn:aws:iam::1:role/x\n")).toBe(false)
    for (const name of ["AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3", "AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT", "AWS_CA_BUNDLE", "REQUESTS_CA_BUNDLE"]) expect(given({ [name]: "/not/there" })).toBe(true)
    expect(given({}, "[default]\nendpoint_url = http://127.0.0.1:9000\n")).toBe(true)
    expect(given({}, "[default]\ns3 =\n  use_accelerate_endpoint = true\n")).toBe(true)
    for (const region of ["us-gov-west-1", "cn-north-1", "us-iso-east-1", "eusc-de-east-1", "nonsense"]) expect(given({}, "", "team-knowledge", region)).toBe(true)
    for (const bucket of ["team.knowledge", "team--usw2-az1--x-s3", "team-s3alias"]) expect(given({}, "", bucket)).toBe(true)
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
