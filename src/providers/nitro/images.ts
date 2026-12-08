/**
 * Sandbox images: built with Docker on this machine and pushed to the setup's ECR repository,
 * once per image. The nodes pull them from there.
 */
import { createHash } from "node:crypto"
import { join } from "node:path"
import { awsStateDir, readDiskCache, writeDiskCache } from "../../core/aws-sigv4.ts"
import { orderedSteps } from "../../core/image.ts"
import type { ImageSpec } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import type { AwsServices } from "./aws.ts"
import { defaultNitroTransport, type NitroConfig, type NitroTransport } from "./types.ts"

export interface ImageBuilder {
  /** The image's URI in the registry for `platform` ("linux/arm64"), building and pushing it first if it isn't there. */
  readonly ensure: (spec: ImageSpec, platform: string, announce: (message: string) => void) => Promise<string>
  /** Read-only check: returns the image URI if already cached in-process or present in ECR, else null. Never runs docker build. */
  readonly find?: (spec: ImageSpec, platform: string) => Promise<string | null>
  /** Forget a cached image URI (e.g., if EKS reports an image pull failure for an immutable tag). */
  readonly invalidate?: (uri: string) => void
}

const ECR_CACHE_TTL_MS = 1_800_000
type EcrCacheMap = Record<string, { readonly uri?: string; readonly cachedAt?: number }>

export const dockerfileOf = (spec: ImageSpec): string => [`FROM ${spec.prebuilt || spec.base}`, ...orderedSteps(spec).flatMap((s) => s.commands)].join("\n") + "\n"

/** What an image is tagged with: the same steps for the same platform are the same image. */
export const imageHash = (spec: ImageSpec, platform: string): string => createHash("sha256").update(`${platform}\n${dockerfileOf(spec)}`).digest("hex").slice(0, 16)

export const createImageBuilder = (config: NitroConfig, aws: AwsServices, transport: NitroTransport): ImageBuilder => {
  const building = new Map<string, Promise<string>>()
  const resolved = new Map<string, string>()
  const loggedIn = new Map<string, Promise<void>>()
  const lastLines = (text: string, count: number) => text.trim().split("\n").slice(-count).join(" | ")

  const docker = async (what: string, args: ReadonlyArray<string>, options: { input?: string; timeoutMs: number }) => {
    const done = await transport.exec("docker", args, options)
    if (done.code === -1 && done.stderr.includes("ENOENT")) {
      throw new SbxError({ message: "docker is not installed (or not on PATH): sandbox images are built on this machine" })
    }
    if (done.code !== 0) throw new SbxError({ message: `docker ${what} failed: ${lastLines(done.stderr, 5) || `exit ${done.code}`}` })
  }

  const dockerLogin = (registry: string): Promise<void> => {
    const existing = loggedIn.get(registry)
    if (existing) return existing
    const work = (async () => {
      const password = await aws.ecrLoginPassword()
      await docker("login", ["login", "--username", "AWS", "--password-stdin", registry], { input: `${password}\n`, timeoutMs: 60_000 })
    })().catch((cause) => {
      if (loggedIn.get(registry) === work) loggedIn.delete(registry)
      throw cause
    })
    loggedIn.set(registry, work)
    return work
  }

  const isDefaultExec = transport.exec === defaultNitroTransport.exec
  const ecrCachePath = () => join(awsStateDir(), "ecr-images.json")
  const ecrCacheKey = (account: string, tag: string) => `${account}:${config.region}:${config.ecrRepo}:${tag}`

  const readEcrDisk = (key: string, nowMs = Date.now()): string | null => {
    if (!isDefaultExec) return null
    const map = readDiskCache<EcrCacheMap>(ecrCachePath())
    const entry = map?.[key]
    if (entry?.uri && typeof entry.cachedAt === "number" && nowMs - entry.cachedAt < ECR_CACHE_TTL_MS) {
      return entry.uri
    }
    return null
  }

  const writeEcrDisk = (key: string, uri: string, nowMs = Date.now()): void => {
    if (!isDefaultExec) return
    const existing = readDiskCache<EcrCacheMap>(ecrCachePath()) ?? {}
    const next: Record<string, { readonly uri: string; readonly cachedAt: number }> = {}
    for (const [k, v] of Object.entries(existing)) {
      if (v?.uri && typeof v.cachedAt === "number" && nowMs - v.cachedAt < ECR_CACHE_TTL_MS) {
        next[k] = { uri: v.uri, cachedAt: v.cachedAt }
      }
    }
    next[key] = { uri, cachedAt: nowMs }
    writeDiskCache(ecrCachePath(), next)
  }

  const invalidate = (uri: string): void => {
    for (const [k, v] of resolved.entries()) {
      if (v === uri) resolved.delete(k)
    }
    if (!isDefaultExec) return
    const existing = readDiskCache<EcrCacheMap>(ecrCachePath())
    if (!existing) return
    let changed = false
    const next: Record<string, { readonly uri: string; readonly cachedAt: number }> = {}
    for (const [k, v] of Object.entries(existing)) {
      if (v?.uri === uri) {
        changed = true
      } else if (v?.uri && typeof v.cachedAt === "number") {
        next[k] = { uri: v.uri, cachedAt: v.cachedAt }
      }
    }
    if (changed) writeDiskCache(ecrCachePath(), next)
  }

  const resolveExisting = async (hash: string, tag: string): Promise<{ readonly account: string; readonly uri: string; readonly exists: boolean }> => {
    const { account } = await aws.accountId()
    const uri = `${account}.dkr.ecr.${config.region}.amazonaws.com/${config.ecrRepo}:${tag}`
    const cacheKey = ecrCacheKey(account, tag)
    if (readEcrDisk(cacheKey) === uri) {
      resolved.set(hash, uri)
      return { account, uri, exists: true }
    }
    const there = await aws.hasEcrImage(config.ecrRepo, tag)
    if (there) {
      writeEcrDisk(cacheKey, uri)
      resolved.set(hash, uri)
    }
    return { account, uri, exists: there }
  }

  const find = async (spec: ImageSpec, platform: string): Promise<string | null> => {
    if (spec.prebuilt && spec.steps.length === 0) return spec.prebuilt
    const hash = imageHash(spec, platform)
    const cached = resolved.get(hash)
    if (cached) return cached
    const tag = `sbx-${hash}`
    const { uri, exists } = await resolveExisting(hash, tag)
    return exists ? uri : null
  }

  const build = async (spec: ImageSpec, platform: string, announce: (message: string) => void) => {
    const hash = imageHash(spec, platform)
    const cached = resolved.get(hash)
    if (cached) return cached
    const tag = `sbx-${hash}`
    const { account, uri, exists } = await resolveExisting(hash, tag)
    const registry = `${account}.dkr.ecr.${config.region}.amazonaws.com`
    if (exists) return uri
    announce(`building the sandbox image on this machine and pushing it to ECR (${tag}; once per image)`)
    if (spec.prebuilt?.includes(".dkr.ecr.")) await dockerLogin(registry)
    await docker("build", ["build", "--platform", platform, "-t", uri, "-"], { input: dockerfileOf(spec), timeoutMs: 3_600_000 })
    await dockerLogin(registry)
    await docker("push", ["push", uri], { timeoutMs: 3_600_000 })
    writeEcrDisk(ecrCacheKey(account, tag), uri)
    resolved.set(hash, uri)
    return uri
  }

  return {
    find,
    invalidate,
    ensure: (spec, platform, announce) => {
      if (spec.prebuilt && spec.steps.length === 0) return Promise.resolve(spec.prebuilt)
      const hash = `${platform}:${imageHash(spec, platform)}`
      const running = building.get(hash)
      if (running) return running
      const work = build(spec, platform, announce).catch((cause) => {
        building.delete(hash)
        throw cause
      })
      building.set(hash, work)
      return work
    },
  }
}
