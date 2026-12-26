/**
 * A knowledge store that is an S3 bucket: the layout as objects, reached with whatever AWS
 * sign-in the `aws` CLI finds (AWS_PROFILE, SSO, `aws login`), the one the AWS secret and state
 * providers use.
 *
 * Listing and searching go through a copy on this machine, brought up to date once per command
 * (`aws s3 sync`), so that searching thousands of small objects is reading files. One key that is
 * read before anything is listed (a sandbox's index) is one request, and so is a write
 * (s3-requests.ts). At the first answer that isn't clear, the CLI does it, and what comes in the
 * minutes after it. The bucket and the rule that each person only writes under their own name are made
 * once, by infra/knowledge.
 */
import { join } from "node:path"
import { run as runLocal, STATE_DIR, type RunResult } from "../core/host.ts"
import type { KnowledgeStore } from "../core/knowledge.ts"
import { signIn } from "../secrets/aws.ts"
import { localStore } from "./local.ts"
import { isPlainKey, LARGEST, needsCli, s3Requests, type S3Fetch } from "./s3-requests.ts"

export interface S3StoreOptions {
  readonly bucket: string
  /** Its region. Default "us-west-2". */
  readonly region?: string
  /** The AWS sign-in to use (a profile of the `aws` CLI), when it isn't the default one. */
  readonly profile?: string
}

/** Stand-ins for what it does on this machine (tests). */
export interface S3StoreOverrides {
  readonly run?: (command: string, args: ReadonlyArray<string>, options?: { timeoutMs?: number; input?: string }) => Promise<RunResult>
  readonly dir?: string
  /** S3 itself. With `run` and without this, all goes through `run`. */
  readonly fetch?: S3Fetch
  readonly timeoutMs?: number
}

/** How long the CLI does everything after an answer that wasn't clear: longer than a command stores or reads. */
const CLI_FOR_MS = 5 * 60_000

export const s3Store = (options: S3StoreOptions, overrides: S3StoreOverrides = {}): KnowledgeStore => {
  const { bucket } = options
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket ?? "")) throw new Error(`bucket is the name of an S3 bucket, not ${JSON.stringify(bucket)}`)
  const region = options.region || "us-west-2"
  const run = overrides.run ?? runLocal
  const dir = overrides.dir ?? join(STATE_DIR, "knowledge-s3", bucket)
  const copy = localStore({ path: dir })
  const description = `S3 bucket ${bucket} (${region})`
  const aws = async (what: string, args: ReadonlyArray<string>, input?: string) => {
    const done = await run("aws", [...args, "--region", region, ...(options.profile ? ["--profile", options.profile] : [])], { timeoutMs: 300_000, ...(input === undefined ? {} : { input }) })
    if (done.code === 0) return
    const why = (done.stderr || done.stdout).trim().split("\n").pop()?.slice(0, 300) ?? `exit ${done.code}`
    const signedOut = /expired|credentials|sso|login|token|could not be found/i.test(why)
    throw new Error(`could not ${what} ${description}: ${why}${signedOut ? `. ${signIn(options.profile, why)}` : ""}`)
  }
  let pulled: Promise<void> | undefined
  /** Once per command: what others wrote since. What this machine wrote is there already. */
  const pull = () => (pulled ??= aws("read", ["s3", "sync", `s3://${bucket}/v1/`, join(dir, "v1"), "--delete", "--only-show-errors", "--no-progress"]))
  const requests = s3Requests({ bucket, region, profile: options.profile, run: overrides.run, fetch: overrides.fetch, timeoutMs: overrides.timeoutMs })
  let cliOnly: boolean | undefined
  let cliUntil = 0
  /** Whether everything goes through the CLI: always, or for a while after something unexpected. A control plane keeps one store for weeks, so not for good. */
  const throughCli = () => (cliOnly ??= overrides.fetch ? false : overrides.run !== undefined || needsCli(bucket, region)) || Date.now() < cliUntil
  return {
    kind: "knowledge",
    name: "s3",
    description,
    list: async (prefix) => (await pull(), copy.list(prefix)),
    get: async (key) => {
      if (!pulled && !throughCli() && isPlainKey(key)) {
        const found = await requests.get(key)
        if (found !== undefined) return found
        cliUntil = Date.now() + CLI_FOR_MS
      }
      await pull()
      return copy.get(key)
    },
    put: async (key, body) => {
      const type = key.endsWith(".jsonl") || key.endsWith(".json") ? "application/json" : "text/markdown; charset=utf-8"
      let stored = false
      if (!throughCli() && isPlainKey(key) && Buffer.byteLength(body) <= LARGEST) {
        stored = await requests.put(key, body, type)
        if (!stored) cliUntil = Date.now() + CLI_FOR_MS
      }
      if (!stored) {
        await aws("write to", ["s3", "cp", "-", `s3://${bucket}/${key}`, "--only-show-errors", "--content-type", type], body)
      }
      await copy.put(key, body)
    },
  }
}
