/**
 * A knowledge store that is an S3 bucket: the layout as objects, reached with whatever AWS
 * sign-in the `aws` CLI finds (AWS_PROFILE, SSO, `aws login`), the one the AWS secret and state
 * providers use. The CLI hands over that sign-in's credentials; the requests are made from here
 * (s3-requests.ts), so a read is one request and so is a write.
 *
 * What was read stays on this machine as a copy, a file with the object's own time, as `aws s3
 * sync` leaves them. After a listing, a file with the object's size and time is read in its place,
 * so searching thousands of small objects downloads only what is new.
 *
 * Where only the CLI can do it (an endpoint of one's own, FIPS, a CLI too old to hand over
 * credentials), it does all of it, as it once did for everyone: `aws s3 sync` once per command,
 * and `aws s3 cp` for each write. The bucket and the rule that each person only writes under their
 * own name are made once, by infra/knowledge.
 */
import { createHash, randomBytes } from "node:crypto"
import { closeSync, fstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, utimesSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { AwsExportError, exportAwsCredentials, invalidateAwsCredentials, type AwsCredentials } from "../core/aws-sigv4.ts"
import { run as runLocal, STATE_DIR, type RunResult } from "../core/host.ts"
import type { KnowledgeStore } from "../core/knowledge.ts"
import { signIn } from "../secrets/aws.ts"
import { localStore } from "./local.ts"
import { needsCli, S3Error, s3Requests, type S3Fetch, type S3Object } from "./s3-requests.ts"

export interface S3StoreOptions {
  readonly bucket: string
  /** Its region. Default "us-west-2". */
  readonly region?: string
  /** The AWS sign-in to use (a profile of the `aws` CLI), when it isn't the default one. */
  readonly profile?: string
}

/** Stand-ins for what it does on this machine and at AWS (tests). */
export interface S3StoreOverrides {
  readonly run?: (command: string, args: ReadonlyArray<string>, options?: { timeoutMs?: number; input?: string }) => Promise<RunResult>
  readonly dir?: string
  readonly fetch?: S3Fetch
  readonly now?: () => number
  readonly quietMs?: number
  readonly waitMs?: number
}

/** How long a listing answers another `list`: a command that lists for each session asks S3 once. */
const LISTED_MS = 10_000
/** How old a listing may be to say that a key is there and can't be read. */
const AGAIN_MS = 1_000
/** How long the bodies a listing named are read as it had them: a search of them all takes a while. */
const EXPECTED_MS = 300_000
/** How far ahead of a reader who takes one after the other. */
const AHEAD = 16
/** A reader who passes over more than this many between two reads isn't reading them all. */
const GAP = 4

/** `aws configure export-credentials` came with 2.9 (and 1.27): an older CLI doesn't know it. */
const TOO_OLD = /Unknown options|Invalid choice|usage:\s*aws/i

const contentType = (key: string) => (key.endsWith(".jsonl") || key.endsWith(".json") ? "application/json" : "text/markdown; charset=utf-8")
const isKey = (key: string) => key !== "" && !key.includes("\0") && !key.split("/").some((name) => name === "" || name === "." || name === "..")
const seconds = (ms: number) => Math.floor(ms / 1000)

/** What one `list` found, and how it is being read. */
interface Listing {
  readonly prefix: string
  readonly objects: Map<string, S3Object>
  /** When it was complete; undefined while it is read. */
  at?: number
  /** The keys that are read next (`expect`), and each one's place among them. */
  order: ReadonlyArray<string>
  places: ReadonlyMap<string, number>
  /** The last one read, how far ahead of it others are begun, and up to where they are. */
  place: number
  ahead: number
  begun: number
}

export const s3Store = (options: S3StoreOptions, overrides: S3StoreOverrides = {}): KnowledgeStore => {
  const { bucket, profile } = options
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket ?? "")) throw new Error(`bucket is the name of an S3 bucket, not ${JSON.stringify(bucket)}`)
  const region = options.region || "us-west-2"
  const run = overrides.run ?? runLocal
  const now = overrides.now ?? Date.now
  const dir = overrides.dir ?? join(STATE_DIR, "knowledge-s3", bucket)
  const description = `S3 bucket ${bucket} (${region})`
  const failed = (what: string, why: string, signedOut: boolean, said = why) => new Error(`could not ${what} ${description}: ${why}${signedOut ? `. ${signIn(profile, said)}` : ""}`)

  // ---- through the CLI

  const copy = localStore({ path: dir })
  const aws = async (what: string, args: ReadonlyArray<string>, input?: string) => {
    const done = await run("aws", [...args, "--region", region, ...(profile ? ["--profile", profile] : [])], { timeoutMs: 300_000, ...(input === undefined ? {} : { input }) })
    if (done.code === 0) return
    const why = (done.stderr || done.stdout).trim().split("\n").pop()?.slice(0, 300) ?? `exit ${done.code}`
    throw failed(what, why, /expired|credentials|sso|login|token|could not be found/i.test(why))
  }
  let pulled: Promise<void> | undefined
  /** Once per command: what others wrote since. What this machine wrote is there already. */
  const pull = () => (pulled ??= aws("read", ["s3", "sync", `s3://${bucket}/v1/`, join(dir, "v1"), "--delete", "--only-show-errors", "--no-progress"]))
  const throughCli = {
    list: async (prefix: string) => (await pull(), copy.list(prefix)),
    get: async (key: string) => (await pull(), copy.get(key)),
    put: async (key: string, body: string) => {
      await aws("write to", ["s3", "cp", "-", `s3://${bucket}/${key}`, "--only-show-errors", "--content-type", contentType(key)], body)
      await copy.put(key, body)
    },
  }

  // ---- the sign-in

  let held: Promise<AwsCredentials> | undefined
  const usable = (one: AwsCredentials) => !one.Expiration || Date.parse(one.Expiration) - Date.now() > 60_000
  /** The credentials, one asking at a time: a dozen requests that run out together start one CLI. */
  const credentials = async (refused?: AwsCredentials): Promise<AwsCredentials> => {
    const before = held
    const known = await before?.catch(() => undefined)
    if (known && usable(known) && known.AccessKeyId !== refused?.AccessKeyId) return known
    if (held === before) {
      if (refused && !overrides.run) invalidateAwsCredentials(profile)
      const asking = exportAwsCredentials(profile, overrides.run, { allowEnv: !overrides.run })
      held = asking
      asking.catch(() => held === asking && (held = undefined))
    }
    return held!
  }

  const requests = s3Requests({ bucket, region, credentials, fetch: overrides.fetch, quietMs: overrides.quietMs, waitMs: overrides.waitMs })

  let cliOnly: boolean | undefined
  /** Do it from here, or through the CLI where only that can; and say what went wrong for people. */
  const use = async <A>(what: string, direct: () => Promise<A>, cli: () => Promise<A>): Promise<A> => {
    if ((cliOnly ??= !overrides.fetch && needsCli(region))) return cli()
    try {
      return await direct()
    } catch (cause) {
      if (cause instanceof AwsExportError) {
        if (TOO_OLD.test(cause.stderr)) {
          cliOnly = true
          return cli()
        }
        throw failed(what, cause.message, cause.code > 0, cause.stderr)
      }
      const why = cause instanceof Error ? cause.message : String(cause)
      throw failed(what, why, cause instanceof S3Error && /token|InvalidAccessKeyId|RequestExpired/i.test(cause.code))
    }
  }

  // ---- the copy on this machine

  const fileOf = (key: string) => join(dir, ...key.split("/"))
  /** Written beside and moved into place, with the object's time. Only a copy: without it, it is read again. */
  const keep = (key: string, body: Buffer, modified: number) => {
    const file = fileOf(key)
    const beside = `${file}.${randomBytes(4).toString("hex")}.sbx-tmp`
    try {
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
      writeFileSync(beside, body, { mode: 0o600 })
      utimesSync(beside, seconds(modified), seconds(modified))
      renameSync(beside, file)
    } catch {
      rmSync(beside, { force: true })
    }
  }
  /** The copy, when it is the object that was listed: by size and time, or by what is in it (one written from here). */
  const kept = (key: string, object: S3Object): string | null => {
    let fd: number | undefined
    try {
      fd = openSync(fileOf(key), "r")
      const stat = fstatSync(fd)
      if (!stat.isFile() || stat.size !== object.size) return null
      const body = readFileSync(fd)
      if (object.modified !== undefined && seconds(stat.mtimeMs) === seconds(object.modified)) return body.toString("utf8")
      if (createHash("md5").update(body).digest("hex") !== object.etag) return null
      if (object.modified !== undefined) utimesSync(fileOf(key), seconds(object.modified), seconds(object.modified))
      return body.toString("utf8")
    } catch {
      return null
    } finally {
      if (fd !== undefined) closeSync(fd)
    }
  }
  const forget = (key: string) => {
    try {
      rmSync(fileOf(key), { force: true })
    } catch {
      // Not a file: nothing of this key's.
    }
  }
  /** What was taken out of the bucket leaves the copy too. */
  const sweep = (prefix: string, objects: ReadonlyMap<string, S3Object>) => {
    const walk = (at: string) => {
      let names
      try {
        names = readdirSync(join(dir, ...at.split("/")), { withFileTypes: true })
      } catch {
        return
      }
      for (const one of names) {
        const key = `${at}/${one.name}`
        if (one.isDirectory()) walk(key)
        else if (key.startsWith(prefix) && !objects.has(key) && !key.endsWith(".sbx-tmp")) forget(key)
      }
    }
    const top = prefix.slice(0, prefix.lastIndexOf("/"))
    if (isKey(top)) walk(top)
  }

  // ---- what is in the bucket

  /** Listings, the newest last, with whoever waits for one: a write from here is put in each. */
  const listings = new Map<Listing, Promise<Listing>>()
  const covering = (key: string, use: (one: Listing) => boolean): Listing | undefined => [...listings.keys()].reverse().find((one) => key.startsWith(one.prefix) && use(one))
  const read = async (made: Listing): Promise<Listing> => {
    const { prefix, objects } = made
    try {
      await requests.list(prefix, objects)
    } catch (cause) {
      // A sign-in that may only list `v1/` as a whole, which is what was once asked for.
      if (!(cause instanceof S3Error && cause.code === "AccessDenied" && prefix.startsWith("v1/") && prefix !== "v1/")) throw cause
      await requests.list("v1/", objects)
    }
    sweep(prefix, objects)
    made.at = now()
    for (const old of listings.keys()) if (old !== made && old.at !== undefined && (old.prefix.startsWith(prefix) || made.at - old.at > EXPECTED_MS)) listings.delete(old)
    return made
  }
  const listed = (prefix: string, key = prefix, recentMs = LISTED_MS): Promise<Listing> => {
    const last = covering(key, (one) => one.at === undefined || now() - one.at < recentMs)
    if (last) return listings.get(last)!
    const made: Listing = { prefix, objects: new Map(), order: [], places: new Map(), place: -1, ahead: 0, begun: -1 }
    const reading = read(made)
    listings.set(made, reading)
    reading.catch(() => listings.delete(made))
    return reading
  }

  let wholeOnly = false
  /** Whether there is an object at a key whose read was denied: S3 says so of a missing one too, to who may not list it. */
  const isThere = async (key: string): Promise<boolean> => {
    if (!wholeOnly) {
      try {
        const same = new Map<string, S3Object>()
        await requests.list(key, same)
        return same.has(key)
      } catch (cause) {
        if (!(cause instanceof S3Error && cause.code === "AccessDenied" && key.startsWith("v1/"))) throw cause
        wholeOnly = true
      }
    }
    // Only `v1/` as a whole may be listed: one listing answers for every key asked about in the next seconds.
    // Where it names the key and isn't new, the object may have been taken out since: look once more.
    return (await listed("v1/", key)).objects.has(key) && (await listed("v1/", key, AGAIN_MS)).objects.has(key)
  }

  const fetching = new Map<string, Promise<string | null>>()
  const download = async (key: string): Promise<string | null> => {
    let found
    try {
      found = await requests.get(key)
    } catch (cause) {
      if (!(cause instanceof S3Error && cause.code === "AccessDenied") || (await isThere(key).catch(() => true))) throw cause
      found = null
    }
    if (!found) {
      forget(key)
      return null
    }
    if (Number.isFinite(found.modified)) keep(key, found.body, found.modified)
    return found.body.toString("utf8")
  }
  /** What a listing had at `key`: its copy, or the object, asked for once by however many want it. */
  const fromListing = (key: string, from: Listing, waits: () => void = () => {}): Promise<string | null> => {
    const object = from.objects.get(key)
    // Not there then. An index read since can name it all the same: ask.
    if (!object) return download(key)
    let asking = fetching.get(key)
    if (!asking) {
      const here = kept(key, object)
      if (here !== null) return Promise.resolve(here)
      const mine = download(key).finally(() => fetching.get(key) === mine && fetching.delete(key))
      fetching.set(key, (asking = mine))
    }
    waits()
    return asking
  }
  /**
   * An expected one. Who reads one after the other, as a search does, gets the next ones begun:
   * none while the copy has them all, and up to twice as many each time one had to be waited for.
   */
  const inOrder = (key: string, from: Listing): Promise<string | null> => {
    const at = from.places.get(key)!
    const step = at - from.place
    const goesOn = from.place >= 0 && step >= 1 && step <= GAP
    if (!goesOn) from.ahead = 0
    from.place = at
    const answer = fromListing(key, from, () => {
      if (goesOn) from.ahead = Math.min(AHEAD, from.ahead * 2 || 1)
    })
    if (from.ahead) {
      const start = Math.max(at, from.begun) + 1
      from.begun = Math.max(start - 1, Math.min(at + from.ahead, from.order.length - 1))
      for (let next = start; next <= from.begun; next++) fromListing(from.order[next]!, from).catch(() => {})
    } else from.begun = at
    return answer
  }

  return {
    kind: "knowledge",
    name: "s3",
    description,
    list: (prefix) => use("read", async () => [...(await listed(prefix)).objects.keys()].filter((key) => key.startsWith(prefix) && isKey(key)), () => throughCli.list(prefix)),
    get: (key, how) => {
      if (!isKey(key)) return Promise.reject(new Error(`not a key: ${JSON.stringify(key)}`))
      return use(
        "read",
        async () => {
          const from = covering(key, (one) => one.at !== undefined && now() - one.at < EXPECTED_MS && (how?.listed === true || one.places.has(key)))
          if (from) return from.places.has(key) ? inOrder(key, from) : fromListing(key, from)
          return download(key)
        },
        () => throughCli.get(key),
      )
    },
    put: (key, body) => {
      if (!isKey(key)) return Promise.reject(new Error(`not a key: ${JSON.stringify(key)}`))
      return use(
        "write to",
        async () => {
          const bytes = Buffer.from(body, "utf8")
          const object = await requests.put(key, bytes, contentType(key))
          fetching.delete(key)
          for (const one of listings.keys()) if (key.startsWith(one.prefix)) one.objects.set(key, object)
          // Its time is only known from the next listing: until then it is the copy by what is in it.
          keep(key, bytes, 0)
        },
        () => throughCli.put(key, body),
      )
    },
    expect: (keys) => {
      const from = keys.length ? covering(keys[0]!, (one) => one.at !== undefined) : undefined
      if (!from || (keys.length === from.order.length && keys.every((key, i) => key === from.order[i]))) return
      from.order = keys
      from.places = new Map(keys.map((key, i) => [key, i]))
      from.place = -1
      from.ahead = 0
      from.begun = -1
    },
  }
}
