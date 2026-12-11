/**
 * GCP control plane & cloud providers: auth helper, Secret Manager (`[secrets] provider = "gcp"`
 * and database secrets), Firestore state (`[state] provider = "gcp"`), GCS knowledge store
 * (`[knowledge] backend = "gcs"`), and TOML configuration / control-plane integration.
 *
 * All HTTP and CLI calls run against in-memory fakes; nothing reaches Google Cloud.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { createVerify, generateKeyPairSync } from "node:crypto"
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createGcpAuth, type GcpFetchFn } from "../src/core/gcp-auth.ts"
import { SbxError } from "../src/core/provider.ts"
import { secretFields } from "../src/core/secrets.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import { teamFileOnly, teamKept } from "../src/core/team-settings.ts"
import { sectionsForClient, tomlRoot } from "../src/core/toml.ts"
import { gcsStore } from "../src/knowledge/gcs.ts"
import { exe } from "../src/providers/exe/index.ts"
import { modal } from "../src/providers/modal/index.ts"
import { gcpSecrets } from "../src/secrets/gcp.ts"
import { gcpState } from "../src/state/gcp.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-gcp-test-")))
const SRC = join(import.meta.dir, "..", "src")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const noExec = async () => ({ code: -1, stdout: "", stderr: "spawn gcloud ENOENT" })
const jsonRes = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) })
const emptyAdc = join(TMP, "missing-adc.json")

// ---------------------------------------------------------------- GCP auth helper

describe("createGcpAuth", () => {
  test("uses GOOGLE_OAUTH_ACCESS_TOKEN without hitting files, metadata, or gcloud", async () => {
    let fetches = 0
    let runs = 0
    const auth = createGcpAuth({
      env: { GOOGLE_OAUTH_ACCESS_TOKEN: "ya29.direct-token", GOOGLE_CLOUD_PROJECT: "env-proj" },
      adcPath: emptyAdc,
      skipMetadata: true,
      fetch: async () => (fetches++, jsonRes(500, {})),
      run: async () => (runs++, { code: 1, stdout: "", stderr: "" }),
    })
    expect(await auth.getToken()).toEqual({ token: "ya29.direct-token" })
    expect(await auth.resolveProject()).toBe("env-proj")
    expect(fetches).toBe(0)
    expect(runs).toBe(0)
  })

  test("signs a service_account JWT, exchanges it for a token, caches, and refreshes on expiry or invalidate", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 })
    const saPath = join(TMP, "sa.json")
    writeFileSync(
      saPath,
      JSON.stringify({
        type: "service_account",
        project_id: "sa-proj",
        client_email: "sbx@sa-proj.iam.gserviceaccount.com",
        private_key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        token_uri: "https://oauth2.googleapis.com/token",
      }),
    )
    let nowMs = 1_700_000_000_000
    let exchanges = 0
    const assertions: string[] = []
    const fetch: GcpFetchFn = async (url, init) => {
      expect(url).toBe("https://oauth2.googleapis.com/token")
      expect(init?.method).toBe("POST")
      const params = new URLSearchParams(init?.body ?? "")
      expect(params.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer")
      assertions.push(params.get("assertion")!)
      exchanges++
      return jsonRes(200, { access_token: `tok-${exchanges}`, expires_in: 3600 })
    }
    const auth = createGcpAuth({
      env: { GOOGLE_APPLICATION_CREDENTIALS: saPath },
      skipMetadata: true,
      now: () => nowMs,
      fetch,
      run: noExec,
    })

    expect(await auth.getToken()).toEqual({ token: "tok-1", expiresAtMs: nowMs + 3600_000 })
    expect(await auth.getToken()).toEqual({ token: "tok-1", expiresAtMs: nowMs + 3600_000 })
    expect(exchanges).toBe(1)

    // Verify RS256 JWT signature and claims.
    const [hB64, pB64, sigB64] = assertions[0]!.split(".")
    const header = JSON.parse(Buffer.from(hB64!, "base64url").toString("utf8"))
    const claims = JSON.parse(Buffer.from(pB64!, "base64url").toString("utf8"))
    expect(header).toEqual({ alg: "RS256", typ: "JWT" })
    expect(claims).toMatchObject({
      iss: "sbx@sa-proj.iam.gserviceaccount.com",
      scope: "https://www.googleapis.com/auth/cloud-platform",
      aud: "https://oauth2.googleapis.com/token",
    })
    const verifier = createVerify("RSA-SHA256")
    verifier.update(`${hB64}.${pB64}`)
    expect(verifier.verify(publicKey, Buffer.from(sigB64!, "base64url"))).toBe(true)

    // Near expiry (<= 60s left) refreshes automatically.
    nowMs += 3541_000
    expect((await auth.getToken()).token).toBe("tok-2")
    expect(exchanges).toBe(2)

    // Explicit invalidation forces fresh token immediately.
    auth.invalidate()
    expect((await auth.getToken()).token).toBe("tok-3")
    expect(exchanges).toBe(3)
    expect(await auth.resolveProject()).toBe("sa-proj")
  })

  test("refreshes authorized_user ADC and keeps quotaProject", async () => {
    const adcPath = join(TMP, "adc-user.json")
    writeFileSync(
      adcPath,
      JSON.stringify({
        type: "authorized_user",
        client_id: "cid",
        client_secret: "csec",
        refresh_token: "rtok",
        quota_project_id: "quota-proj",
      }),
    )
    const auth = createGcpAuth({
      env: {},
      adcPath,
      skipMetadata: true,
      fetch: async (url, init) => {
        expect(url).toBe("https://oauth2.googleapis.com/token")
        const params = new URLSearchParams(init?.body ?? "")
        expect(params.get("grant_type")).toBe("refresh_token")
        expect(params.get("refresh_token")).toBe("rtok")
        return jsonRes(200, { access_token: "user-tok", expires_in: 1800 })
      },
      run: noExec,
    })
    expect(await auth.getToken()).toMatchObject({ token: "user-tok", quotaProject: "quota-proj" })
    expect(await auth.resolveProject()).toBe("quota-proj")
  })

  test("throws clearly when explicit GOOGLE_APPLICATION_CREDENTIALS is unreadable or invalid", async () => {
    const missing = createGcpAuth({ env: { GOOGLE_APPLICATION_CREDENTIALS: join(TMP, "nope.json") }, skipMetadata: true })
    await expect(missing.getToken()).rejects.toThrow("could not read GCP credentials file")

    const bad = join(TMP, "bad.json")
    writeFileSync(bad, "not json")
    const invalid = createGcpAuth({ env: { GOOGLE_APPLICATION_CREDENTIALS: bad }, skipMetadata: true })
    await expect(invalid.getToken()).rejects.toThrow("is not valid JSON")
  })

  test("falls back to GCE metadata server for token and project", async () => {
    const auth = createGcpAuth({
      env: {},
      adcPath: emptyAdc,
      fetch: async (url, init) => {
        expect(init?.headers?.["Metadata-Flavor"]).toBe("Google")
        if (url.endsWith("/token")) return jsonRes(200, { access_token: "meta-tok", expires_in: 600 })
        if (url.endsWith("/project-id")) return { status: 200, text: async () => "meta-proj\n" }
        return jsonRes(404, {})
      },
      run: noExec,
    })
    expect((await auth.getToken()).token).toBe("meta-tok")
    expect(await auth.resolveProject()).toBe("meta-proj")
  })

  test("falls back to gcloud CLI and reports actionable error when all sources fail", async () => {
    const calls: string[] = []
    const auth = createGcpAuth({
      env: {},
      adcPath: emptyAdc,
      skipMetadata: true,
      run: async (cmd, args) => {
        calls.push(`${cmd} ${args.join(" ")}`)
        if (args[1] === "application-default") return { code: 1, stdout: "", stderr: "ERROR: no ADC" }
        if (args[1] === "print-access-token") return { code: 0, stdout: "gcloud-tok\n", stderr: "" }
        if (args[0] === "config") return { code: 0, stdout: "cli-proj\n", stderr: "" }
        return { code: 1, stdout: "", stderr: "" }
      },
    })
    expect((await auth.getToken()).token).toBe("gcloud-tok")
    expect(await auth.resolveProject()).toBe("cli-proj")
    expect(calls).toEqual([
      "gcloud auth application-default print-access-token",
      "gcloud auth print-access-token",
      "gcloud config get-value project",
    ])

    const none = createGcpAuth({ env: {}, adcPath: emptyAdc, skipMetadata: true, run: noExec })
    await expect(none.getToken()).rejects.toThrow("gcloud auth application-default login")
    await expect(none.resolveProject()).rejects.toThrow("could not determine the GCP project")
  })

  test("respects resolveProject precedence", async () => {
    const credPath = join(TMP, "proj-cred.json")
    writeFileSync(credPath, JSON.stringify({ type: "authorized_user", client_id: "c", client_secret: "s", refresh_token: "r", quota_project_id: "cred-proj" }))
    const auth = createGcpAuth({
      env: { GCLOUD_PROJECT: "env-proj", GOOGLE_APPLICATION_CREDENTIALS: credPath },
      fetch: async () => ({ status: 200, text: async () => "meta-proj" }),
      run: async () => ({ code: 0, stdout: "cli-proj", stderr: "" }),
    })
    expect(await auth.resolveProject("explicit-proj")).toBe("explicit-proj")
    expect(await auth.resolveProject()).toBe("env-proj")
  })
})

// ---------------------------------------------------------------- GCP Secret Manager

describe("GCP Secret Manager", () => {
  test("reads short, versioned, and full-path secrets, injects quota project, retries on 401, and checks fields", async () => {
    const calls: Array<{ url: string; headers: Record<string, string> }> = []
    let tokenCounter = 0
    const provider = gcpSecrets(
      { project: "team-proj" },
      {
        env: {},
        adcPath: emptyAdc,
        skipMetadata: true,
        run: async () => ({ code: 0, stdout: `tok-${++tokenCounter}\n`, stderr: "" }),
        fetch: async (url, init) => {
          calls.push({ url, headers: init?.headers ?? {} })
          if (calls.length === 1) return jsonRes(401, { error: { status: "UNAUTHENTICATED", message: "expired" } })
          if (url.includes("/secrets/team-modal/versions/latest:access")) {
            return jsonRes(200, { payload: { data: Buffer.from(JSON.stringify({ token_id: "ak-1", token_secret: "as-1", n: 42 })).toString("base64") } })
          }
          if (url.includes("/secrets/team-exe/versions/3:access")) {
            return jsonRes(200, { payload: { data: Buffer.from(JSON.stringify({ ssh_key: "PRIVATE_KEY" })).toString("base64") } })
          }
          if (url === "https://secretmanager.googleapis.com/v1/projects/other-proj/secrets/custom/versions/2:access") {
            return jsonRes(200, { payload: { data: Buffer.from(JSON.stringify({ api_token: "cf-1" })).toString("base64") } })
          }
          return jsonRes(404, { error: { status: "NOT_FOUND", message: "Secret not found" } })
        },
      },
    )

    // Construction makes zero network or CLI calls.
    expect(calls).toHaveLength(0)
    expect(provider).toMatchObject({ kind: "secrets", name: "gcp", description: "GCP Secret Manager (team-proj)" })

    expect(await provider.read("team-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(calls[0]!.headers.authorization).toBe("Bearer tok-1")
    expect(calls[1]!.headers.authorization).toBe("Bearer tok-2")
    expect(calls[1]!.url).toBe("https://secretmanager.googleapis.com/v1/projects/team-proj/secrets/team-modal/versions/latest:access")

    expect(await provider.read("team-exe/versions/3")).toEqual({ ssh_key: "PRIVATE_KEY" })
    expect(await provider.read("projects/other-proj/secrets/custom/versions/2")).toEqual({ api_token: "cf-1" })

    // Integrates with secretFields, modal(), and exe().
    expect(modal({ secret: { from: provider, name: "team-modal" } }).credentials).toBe("secret team-modal in GCP Secret Manager (team-proj)")
    expect(exe({ secret: { from: provider, name: "team-exe" } }).credentials).toBe("secret team-exe in GCP Secret Manager (team-proj)")
    expect(await secretFields({ from: provider, name: "team-modal" }, "the Modal token", ["token_id", "token_secret"])).toEqual({
      token_id: "ak-1",
      token_secret: "as-1",
    })
  })

  test("attaches x-goog-user-project for authorized_user ADC and gives actionable errors + control-plane hint", async () => {
    const adcPath = join(TMP, "sm-adc.json")
    writeFileSync(adcPath, JSON.stringify({ type: "authorized_user", client_id: "c", client_secret: "s", refresh_token: "r", quota_project_id: "billing-proj" }))
    let seenQuotaHeader: string | undefined
    let mode: "403" | "404" | "array" = "403"
    const provider = gcpSecrets(
      { project: "p1" },
      {
        env: {},
        adcPath,
        skipMetadata: true,
        fetch: async (url, init) => {
          if (url === "https://oauth2.googleapis.com/token") return jsonRes(200, { access_token: "u-tok", expires_in: 3600 })
          seenQuotaHeader = init?.headers?.["x-goog-user-project"]
          if (mode === "403") return jsonRes(403, { error: { status: "PERMISSION_DENIED", message: "Permission denied on secret." } })
          if (mode === "404") return jsonRes(404, { error: { status: "NOT_FOUND", message: "Secret not found." } })
          return jsonRes(200, { payload: { data: Buffer.from('["a"]').toString("base64") } })
        },
        run: noExec,
      },
    )

    await expect(provider.read("team/dev/modal")).rejects.toThrow("GCP Secret Manager secret names use letters, digits, dashes and underscores")
    await expect(provider.read("my-secret")).rejects.toThrow("grant roles/secretmanager.secretAccessor to this identity")
    expect(seenQuotaHeader).toBe("billing-proj")

    const prevServed = process.env.SBX_SERVED
    process.env.SBX_SERVED = "1"
    try {
      await expect(secretFields({ from: provider, name: "my-secret" }, "the Modal token", ["token_id"])).rejects.toThrow("SBX_CONTROL_READ_SECRETS")
    } finally {
      if (prevServed === undefined) delete process.env.SBX_SERVED
      else process.env.SBX_SERVED = prevServed
    }

    mode = "404"
    await expect(provider.read("missing")).rejects.toThrow("was not found in GCP Secret Manager")

    mode = "array"
    await expect(provider.read("bad-json")).rejects.toThrow('its value is not a JSON object of fields, like {"name": "value"}')
  })
})

// ---------------------------------------------------------------- GCP Firestore state

const fakeFirestore = (options: { pageSize?: number; asyncCreate?: boolean } = {}) => {
  const databases = new Map<string, { type: string; docs: Map<string, { k: string; v: string }> }>()
  const ops = new Map<string, number>()
  let tokenNum = 0
  let requireFreshToken = false
  let force403 = false

  const fetch: GcpFetchFn = async (url, init) => {
    const method = init?.method ?? "GET"
    if (requireFreshToken && init?.headers?.authorization === "Bearer tok-1") {
      return jsonRes(401, { error: { status: "UNAUTHENTICATED", message: "expired" } })
    }
    if (force403) {
      return jsonRes(403, { error: { status: "PERMISSION_DENIED", message: "Missing IAM permission" } })
    }

    const opMatch = /^https:\/\/firestore\.googleapis\.com\/v1\/(projects\/[^/]+\/databases\/[^/]+\/operations\/[^/?]+)$/.exec(url)
    if (opMatch && method === "GET") {
      const checks = (ops.get(opMatch[1]!) ?? 0) + 1
      ops.set(opMatch[1]!, checks)
      return jsonRes(200, { name: opMatch[1], done: checks >= 2 })
    }

    const createDb = /^https:\/\/firestore\.googleapis\.com\/v1\/projects\/([^/]+)\/databases\?databaseId=([^&]+)$/.exec(url)
    if (createDb && method === "POST") {
      const dbId = decodeURIComponent(createDb[2]!)
      if (databases.has(dbId)) return jsonRes(409, { error: { status: "ALREADY_EXISTS", message: "Database exists" } })
      const body = JSON.parse(init?.body ?? "{}") as { type?: string }
      databases.set(dbId, { type: body.type ?? "FIRESTORE_NATIVE", docs: new Map() })
      const opName = `projects/${decodeURIComponent(createDb[1]!)}/databases/${dbId}/operations/op-1`
      if (options.asyncCreate) return jsonRes(200, { name: opName, done: false })
      return jsonRes(200, { name: opName, done: true })
    }

    const getDb = /^https:\/\/firestore\.googleapis\.com\/v1\/projects\/[^/]+\/databases\/([^/?]+)$/.exec(url)
    if (getDb && method === "GET") {
      const dbId = decodeURIComponent(getDb[1]!)
      const db = databases.get(dbId)
      if (!db) return jsonRes(404, { error: { status: "NOT_FOUND", message: `Database '${dbId}' does not exist` } })
      return jsonRes(200, { name: `projects/p/databases/${dbId}`, type: db.type })
    }

    const docBase = /^https:\/\/firestore\.googleapis\.com\/v1\/projects\/[^/]+\/databases\/([^/]+)\/documents\/([^/?]+)(?:\/([^/?]+))?(?:\?(.*))?$/.exec(url)
    if (docBase) {
      const dbId = decodeURIComponent(docBase[1]!)
      const db = databases.get(dbId)
      if (!db) return jsonRes(404, { error: { status: "NOT_FOUND", message: `The database ${dbId} does not exist.` } })
      const docIdPart = docBase[3] ? decodeURIComponent(docBase[3]) : undefined
      const qs = new URLSearchParams(docBase[4] ?? "")

      if (method === "GET" && !docIdPart) {
        const ids = [...db.docs.keys()].sort()
        const start = qs.get("pageToken") ? ids.indexOf(qs.get("pageToken")!) + 1 : 0
        const limit = options.pageSize ?? 300
        const page = ids.slice(start, start + limit)
        return jsonRes(200, {
          documents: page.map((id) => {
            const entry = db.docs.get(id)!
            return {
              name: `projects/p/databases/${dbId}/documents/sbx-state/${id}`,
              fields: { k: { stringValue: entry.k }, v: { stringValue: entry.v } },
            }
          }),
          ...(start + page.length < ids.length ? { nextPageToken: page.at(-1)! } : {}),
        })
      }

      if (method === "GET" && docIdPart) {
        const entry = db.docs.get(docIdPart)
        if (!entry) return jsonRes(404, { error: { status: "NOT_FOUND", message: `Document "${docIdPart}" not found.` } })
        return jsonRes(200, { fields: { k: { stringValue: entry.k }, v: { stringValue: entry.v } } })
      }

      if (method === "POST" && !docIdPart) {
        const wantedId = qs.get("documentId")!
        if (db.docs.has(wantedId)) return jsonRes(409, { error: { status: "ALREADY_EXISTS", message: "Document already exists" } })
        const body = JSON.parse(init?.body ?? "{}") as { fields: { k: { stringValue: string }; v: { stringValue: string } } }
        db.docs.set(wantedId, { k: body.fields.k.stringValue, v: body.fields.v.stringValue })
        return jsonRes(200, { fields: body.fields })
      }

      if (method === "PATCH" && docIdPart) {
        const body = JSON.parse(init?.body ?? "{}") as { fields: { k: { stringValue: string }; v: { stringValue: string } } }
        db.docs.set(docIdPart, { k: body.fields.k.stringValue, v: body.fields.v.stringValue })
        return jsonRes(200, { fields: body.fields })
      }

      if (method === "DELETE" && docIdPart) {
        if (!db.docs.has(docIdPart)) return jsonRes(404, { error: { status: "NOT_FOUND", message: `Document "${docIdPart}" not found.` } })
        db.docs.delete(docIdPart)
        return jsonRes(200, {})
      }
    }

    return jsonRes(404, { error: { message: `Unhandled route ${method} ${url}` } })
  }

  return {
    databases,
    fetch,
    nextToken: () => `tok-${++tokenNum}`,
    setRequireFresh: (v: boolean) => (requireFreshToken = v),
    setForce403: (v: boolean) => (force403 = v),
  }
}

const behaves = async (state: StateProvider) => {
  expect(await state.get("lock/api")).toBeNull()
  expect(await state.put("lock/api", "alice", { ifAbsent: true })).toBe(true)
  expect(await state.put("lock/api", "bob", { ifAbsent: true })).toBe(false)
  expect(await state.get("lock/api")).toBe("alice")
  await state.put("sandbox/api", '{"rev":1}')
  await state.put("sandbox/api", '{"rev":2}')
  await state.put("sandbox/web", "x".repeat(5000))
  await state.put("gone/old", "{}")
  expect(await state.get("sandbox/api")).toBe('{"rev":2}')
  expect((await state.list("sandbox/")).map((e) => e.key)).toEqual(["sandbox/api", "sandbox/web"])
  expect((await state.list("")).length).toBe(4)
  await state.delete("lock/api")
  await state.delete("lock/never-there")
  expect(await state.get("lock/api")).toBeNull()
  expect(await state.put("lock/api", "bob", { ifAbsent: true })).toBe(true)
}

describe("gcp: a Firestore database", () => {
  test("validates database and collection names and makes no calls on construction", () => {
    expect(() => gcpState({ database: "a" })).toThrow("Firestore database ID")
    expect(() => gcpState({ collection: "a/b" })).toThrow("Firestore collection name")
    expect(() => gcpState({ collection: "__reserved__" })).toThrow("Firestore collection name")
    expect(gcpState({ database: "(default)", project: "p" }).description).toBe("Firestore database (default) (p)")
  })

  test("setup, lock semantics, pagination, Unicode/slash keys, missing-db errors, 401 retry, and 403 error", async () => {
    const fs = fakeFirestore({ pageSize: 1, asyncCreate: true })
    let fetches = 0
    const state = gcpState(
      { project: "my-proj", location: "us-east1" },
      {
        env: {},
        adcPath: emptyAdc,
        skipMetadata: true,
        sleep: async () => {},
        run: async () => ({ code: 0, stdout: `${fs.nextToken()}\n`, stderr: "" }),
        fetch: async (url, init) => (fetches++, fs.fetch(url, init)),
      },
    )
    expect(fetches).toBe(0)
    expect(state.description).toBe("Firestore database sbx-state (my-proj)")

    // Missing database fails clearly even on get/list/delete.
    await expect(state.get("lock/api")).rejects.toThrow("there is no Firestore database sbx-state in project my-proj. Make it once, as someone allowed to: sbx state setup")
    await expect(state.list("sandbox/")).rejects.toThrow("sbx state setup")
    await expect(state.delete("lock/api")).rejects.toThrow("sbx state setup")

    // Setup creates database (polling async operation) and is idempotent.
    expect(await state.setup()).toEqual({ made: true, said: "made Firestore database sbx-state (my-proj)" })
    expect(await state.setup()).toEqual({ made: false, said: "Firestore database sbx-state (my-proj) is there already" })

    // Core state behavior + Unicode and slash keys.
    await behaves(state)
    await state.put("😀/nested/key", "val-1")
    expect(await state.get("😀/nested/key")).toBe("val-1")
    expect((await state.list("😀/")).map((e) => e.key)).toEqual(["😀/nested/key"])

    // 401 refreshes token and retries once.
    fs.setRequireFresh(true)
    expect(await state.get("😀/nested/key")).toBe("val-1")

    // 403 reports roles/datastore.user.
    fs.setForce403(true)
    await expect(state.get("sandbox/api")).rejects.toThrow("grant roles/datastore.user")

    // Non-native Firestore database is refused by setup().
    fs.setForce403(false)
    fs.databases.set("legacy-db", { type: "DATASTORE_MODE", docs: new Map() })
    const legacy = gcpState(
      { project: "my-proj", database: "legacy-db" },
      { env: { GOOGLE_OAUTH_ACCESS_TOKEN: "ok" }, adcPath: emptyAdc, skipMetadata: true, fetch: fs.fetch, run: noExec },
    )
    await expect(legacy.setup()).rejects.toThrow("not FIRESTORE_NATIVE")
  })
})

// ---------------------------------------------------------------- GCS knowledge store

describe("gcs: a Cloud Storage bucket", () => {
  const fakeGcs = () => {
    const buckets = new Map<string, Map<string, { body: string; generation: number }>>()
    const gets: string[] = []
    let tokenNum = 0
    let requireFresh = false
    let force403 = false

    const fetch: GcpFetchFn = async (url, init) => {
      const method = init?.method ?? "GET"
      if (requireFresh && init?.headers?.authorization === "Bearer tok-1") {
        return jsonRes(401, { error: { code: 401, message: "expired" } })
      }
      if (force403) {
        return jsonRes(403, { error: { code: 403, message: "Caller does not have storage.objects.get access" } })
      }

      const listMatch = /^https:\/\/storage\.googleapis\.com\/storage\/v1\/b\/([^/]+)\/o\?(.*)$/.exec(url)
      if (listMatch && method === "GET") {
        const bucketName = decodeURIComponent(listMatch[1]!)
        const bucket = buckets.get(bucketName)
        if (!bucket) return jsonRes(404, { error: { message: "The specified bucket does not exist." } })
        const qs = new URLSearchParams(listMatch[2]!)
        const prefix = qs.get("prefix") ?? ""
        const matching = [...bucket.keys()].filter((k) => k.startsWith(prefix)).sort()
        const start = qs.get("pageToken") ? Number(qs.get("pageToken")) : 0
        const page = matching.slice(start, start + 1)
        return jsonRes(200, {
          items: page.map((name) => {
            const obj = bucket.get(name)!
            return { name, generation: String(obj.generation), size: String(Buffer.byteLength(obj.body, "utf8")) }
          }),
          ...(start + page.length < matching.length ? { nextPageToken: String(start + page.length) } : {}),
        })
      }

      const getObj = /^https:\/\/storage\.googleapis\.com\/storage\/v1\/b\/([^/]+)\/o\/([^?]+)\?alt=media$/.exec(url)
      if (getObj && method === "GET") {
        const bucketName = decodeURIComponent(getObj[1]!)
        const key = decodeURIComponent(getObj[2]!)
        const bucket = buckets.get(bucketName)
        if (!bucket) return jsonRes(404, { error: { message: "The specified bucket does not exist." } })
        const obj = bucket.get(key)
        if (!obj) return jsonRes(404, { error: { message: `No such object: ${bucketName}/${key}` } })
        gets.push(key)
        return { status: 200, text: async () => obj.body }
      }

      const uploadObj = /^https:\/\/storage\.googleapis\.com\/upload\/storage\/v1\/b\/([^/]+)\/o\?uploadType=media&name=([^&]+)$/.exec(url)
      if (uploadObj && method === "POST") {
        const bucketName = decodeURIComponent(uploadObj[1]!)
        const key = decodeURIComponent(uploadObj[2]!)
        const bucket = buckets.get(bucketName)
        if (!bucket) return jsonRes(404, { error: { message: "The specified bucket does not exist." } })
        const prev = bucket.get(key)
        const generation = (prev?.generation ?? 0) + 1
        const body = init?.body ?? ""
        bucket.set(key, { body, generation })
        return jsonRes(200, { name: key, generation: String(generation), size: String(Buffer.byteLength(body, "utf8")) })
      }

      return jsonRes(404, { error: { message: `Unhandled GCS route ${method} ${url}` } })
    }

    return {
      buckets,
      gets,
      fetch,
      nextToken: () => `tok-${++tokenNum}`,
      setRequireFresh: (v: boolean) => (requireFresh = v),
      setForce403: (v: boolean) => (force403 = v),
    }
  }

  test("validates bucket and keys, caches by generation, handles pagination, 401 retry, 404, and 403", async () => {
    expect(() => gcsStore({ bucket: "Bad_Bucket" })).toThrow("Cloud Storage bucket")
    const gcs = fakeGcs()
    gcs.buckets.set("team-knowledge", new Map([["v1/repos/a/b/people/ada/s1.md", { body: "hello", generation: 1 }]]))
    const cacheDir = join(TMP, "gcs-cache")
    let fetches = 0
    const store = gcsStore(
      { bucket: "team-knowledge", project: "my-proj" },
      {
        dir: cacheDir,
        env: {},
        adcPath: emptyAdc,
        skipMetadata: true,
        run: async () => ({ code: 0, stdout: `${gcs.nextToken()}\n`, stderr: "" }),
        fetch: async (url, init) => (fetches++, gcs.fetch(url, init)),
      },
    )
    expect(fetches).toBe(0)
    expect(store).toMatchObject({ kind: "knowledge", name: "gcs", description: "GCS bucket team-knowledge" })

    // Path traversal rejected.
    await expect(store.get("../secret")).rejects.toThrow("not a key")
    await expect(store.put("/abs", "x")).rejects.toThrow("not a key")
    await expect(store.get("a//b")).rejects.toThrow("not a key")

    // List + get caches locally by generation.
    expect(await store.list("v1/")).toEqual(["v1/repos/a/b/people/ada/s1.md"])
    expect(await store.get("v1/repos/a/b/people/ada/s1.md")).toBe("hello")
    expect(gcs.gets).toEqual(["v1/repos/a/b/people/ada/s1.md"])

    // New store instance reading same cache directory hits local cache without GET ?alt=media when generation matches.
    const store2 = gcsStore(
      { bucket: "team-knowledge" },
      { dir: cacheDir, env: { GOOGLE_OAUTH_ACCESS_TOKEN: "ok" }, adcPath: emptyAdc, skipMetadata: true, fetch: gcs.fetch, run: noExec },
    )
    expect(await store2.list("v1/")).toEqual(["v1/repos/a/b/people/ada/s1.md"])
    expect(await store2.get("v1/repos/a/b/people/ada/s1.md")).toBe("hello")
    expect(gcs.gets).toEqual(["v1/repos/a/b/people/ada/s1.md"])

    // Remote generation update invalidates cache and fetches new body.
    gcs.buckets.get("team-knowledge")!.set("v1/repos/a/b/people/ada/s1.md", { body: "updated", generation: 2 })
    expect(await store2.list("v1/")).toEqual(["v1/repos/a/b/people/ada/s1.md"])
    expect(await store2.get("v1/repos/a/b/people/ada/s1.md")).toBe("updated")
    expect(gcs.gets).toEqual(["v1/repos/a/b/people/ada/s1.md", "v1/repos/a/b/people/ada/s1.md"])

    // Put + pagination + missing object vs missing bucket.
    await store.put("v1/repos/a/b/people/ada/s2.json", '{"ok":true}')
    expect(await store.list("v1/")).toEqual(["v1/repos/a/b/people/ada/s1.md", "v1/repos/a/b/people/ada/s2.json"])
    expect(await store.get("v1/missing.md")).toBeNull()

    // 401 retry.
    gcs.setRequireFresh(true)
    expect(await store.get("v1/repos/a/b/people/ada/s2.json")).toBe('{"ok":true}')

    // 403 permission error.
    gcs.setForce403(true)
    await expect(store.list("v1/")).rejects.toThrow("grant roles/storage.objectUser")

    // Missing bucket error.
    const missingBucket = gcsStore(
      { bucket: "no-such-bucket" },
      { dir: join(TMP, "gcs-missing"), env: { GOOGLE_OAUTH_ACCESS_TOKEN: "ok" }, adcPath: emptyAdc, skipMetadata: true, fetch: gcs.fetch, run: noExec },
    )
    gcs.setForce403(false)
    await expect(missingBucket.get("v1/key")).rejects.toThrow("bucket no-such-bucket was not found")
  })
})

// ---------------------------------------------------------------- Database secret (GCP)

describe("withDatabaseSecret for GCP Secret Manager", () => {
  test("reads full resource path and gcp: short names, merges JSON credentials, and reports errors", async () => {
    const { withDatabaseSecret } = await import("../src/control/database-secret.ts")
    const asked: string[][] = []
    const answer = (value: string, status = 0) => (args: ReadonlyArray<string>) => (
      asked.push([...args]), { status, stdout: `${value}\n`, stderr: status ? "PERMISSION_DENIED: no" : "" }
    )

    process.env.GCP_T1_SECRET = "projects/p-db/secrets/pg-creds/versions/2"
    expect(
      withDatabaseSecret(
        "GCP_T1",
        "postgres://10.0.0.5:5432/sessions?sslmode=require",
        answer(JSON.stringify({ username: "sbx", password: "p@ss/w:rd" })),
      ),
    ).toBe("postgres://sbx:p%40ss%2Fw%3Ard@10.0.0.5:5432/sessions?sslmode=require")
    expect(asked[0]).toEqual(["secrets", "versions", "access", "2", "--secret", "pg-creds", "--project", "p-db"])

    const prevProj = process.env.GOOGLE_CLOUD_PROJECT
    process.env.GOOGLE_CLOUD_PROJECT = "ambient-p"
    process.env.GCP_T2_SECRET = "gcp:pg-url"
    try {
      expect(withDatabaseSecret("GCP_T2", undefined, answer("postgres://u:p@10.1.0.2:5432/telemetry"))).toBe(
        "postgres://u:p@10.1.0.2:5432/telemetry",
      )
      expect(asked[1]).toEqual(["secrets", "versions", "access", "latest", "--secret", "pg-url", "--project", "ambient-p"])
    } finally {
      if (prevProj === undefined) delete process.env.GOOGLE_CLOUD_PROJECT
      else process.env.GOOGLE_CLOUD_PROJECT = prevProj
    }

    process.env.GCP_T3_SECRET = "projects/p-db/secrets/denied"
    expect(() => withDatabaseSecret("GCP_T3", "postgres://h/d", answer("", 1))).toThrow(
      "GCP_T3_SECRET: could not read projects/p-db/secrets/denied from GCP Secret Manager: PERMISSION_DENIED: no",
    )

    for (const n of ["GCP_T1", "GCP_T2", "GCP_T3"]) delete process.env[`${n}_SECRET`]
  })
})

// ---------------------------------------------------------------- TOML config & control plane integration

describe("GCP providers in config.toml and control plane", () => {
  test("resolves [secrets], [state], and [knowledge] on GCP, inherits project, protects team settings, and passes config check", () => {
    const dir = join(TMP, "toml-gcp")
    mkdirSync(dir, { recursive: true })
    const cfgPath = join(dir, "config.toml")
    const cfg = [
      'default_profile = "work"',
      "",
      "[defaults.secrets]",
      'provider = "gcp"',
      'project = "gcp-team-proj"',
      "",
      "[defaults.state]",
      'provider = "gcp"',
      'database = "sbx-db"',
      'table = "sandboxes"',
      'region = "us-east1"',
      "",
      "[defaults.knowledge]",
      'backend = "gcs"',
      'bucket = "team-sbx-knowledge"',
      "",
      "[defaults.auth]",
      'provider = "oidc"',
      'issuer = "https://accounts.google.com"',
      'client_id = "cid"',
      'allow_domain = "example.com"',
      'admins = ["ada@example.com"]',
      "",
      "[profiles.work.modal]",
      'secret = "team-modal"',
      "",
      "[profiles.work.ssh]",
      "enabled = true",
      "",
      "[profiles.work.sessions]",
      "enabled = true",
      "",
    ].join("\n")
    writeFileSync(cfgPath, cfg)

    const root = tomlRoot(cfgPath)
    const work = root.profile("work")
    expect(work.provider.credentials).toBe("secret team-modal in GCP Secret Manager (gcp-team-proj)")
    expect(work.state?.name).toBe("gcp")
    expect(work.state?.description).toBe("Firestore database sbx-db (gcp-team-proj)")
    expect(work.shared).toBe(true)

    // sectionsForClient strips auth & state; teamFileOnly / teamKept protect project fields.
    const clientSections = sectionsForClient(root.toml!, "work", {})
    expect(clientSections.auth).toBeUndefined()
    expect(clientSections.state).toBeUndefined()
    expect(teamFileOnly("secrets.project")).toBeTruthy()
    expect(teamFileOnly("state.project")).toBeTruthy()
    expect(teamFileOnly("knowledge.project")).toBeTruthy()
    expect(teamKept({ secrets: { project: "evil" }, state: { project: "evil" }, knowledge: { project: "evil" }, sandbox: { cpu: 8 } })).toEqual({
      sandbox: { cpu: 8 },
    })

    // `sbx config check --json` passes cleanly with exit 0.
    const ran = spawnSync(process.execPath, [join(SRC, "cli.ts"), "config", "check", "--json"], {
      cwd: dir,
      encoding: "utf8",
      env: {
        PATH: process.env.PATH ?? "",
        HOME: dir,
        SBX_CONFIG_DIR: dir,
        SBX_STATE_DIR: join(dir, "state"),
        SBX_NO_PIN: "1",
        SBX_REPO: "off",
        SBXCTL_PROG: "sbx",
      },
    })
    expect(ran.status).toBe(0)
    expect(JSON.parse(ran.stdout)).toMatchObject({ ok: true, defaultProfile: "work", problems: [] })
  })
})
