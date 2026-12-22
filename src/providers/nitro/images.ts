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
import { SBX_NFS_ABI, SBX_NFS_IMAGE_STEP } from "./nfs-image.ts"
import { defaultNitroTransport, type NitroConfig, type NitroTransport } from "./types.ts"

export interface ImageBuilder {
  readonly ensure: (spec: ImageSpec, platform: string, announce: (message: string) => void) => Promise<string>
  readonly find?: (spec: ImageSpec, platform: string) => Promise<string | null>
  readonly invalidate?: (uri: string) => void
}

const ECR_CACHE_TTL_MS = 1_800_000
type EcrCacheMap = Record<string, { readonly uri?: string; readonly cachedAt?: number }>

export const dockerfileOf = (spec: ImageSpec): string => [`FROM ${spec.prebuilt || spec.base}`, ...orderedSteps(spec).flatMap((s) => s.commands)].join("\n") + "\n"

/** What an image is tagged with: the same steps for the same platform are the same image. */
export const imageHash = (spec: ImageSpec, platform: string): string => createHash("sha256").update(`${platform}\n${dockerfileOf(spec)}`).digest("hex").slice(0, 16)

/** ECR tag for an image spec, encoding `SBX_NFS_ABI` when `SBX_NFS_IMAGE_STEP` is present. */
export const imageTagFor = (spec: ImageSpec, platform: string): string => {
  const hash = imageHash(spec, platform)
  return spec.steps.some((s) => s.id === SBX_NFS_IMAGE_STEP.id) || (Boolean(spec.prebuilt) && imageHasCurrentNfsAbi(spec.prebuilt!)) || imageHasCurrentNfsAbi(spec.base)
    ? `sbx-${SBX_NFS_ABI}-${hash}`
    : `sbx-${hash}`
}

/** True when an ECR image URI's tag encodes the current `SBX_NFS_ABI` contract. */
export const imageHasCurrentNfsAbi = (imageUri: string): boolean => {
  const withoutDigest = imageUri.split("@")[0] ?? imageUri
  const slash = withoutDigest.lastIndexOf("/")
  const colon = withoutDigest.lastIndexOf(":")
  if (colon <= slash) return false
  const tag = withoutDigest.slice(colon + 1)
  return tag.startsWith(`sbx-${SBX_NFS_ABI}-`)
}

export const createImageBuilder = (config: NitroConfig, aws: AwsServices, transport: NitroTransport): ImageBuilder => {
  const building = new Map<string, Promise<string>>()
  const resolved = new Map<string, string>()
  const loggedIn = new Map<string, Promise<void>>()

  const docker = async (what: string, args: ReadonlyArray<string>, options: { input?: string; timeoutMs: number }) => {
    const done = await transport.exec("docker", args, options)
    if (done.code === -1 && done.stderr.includes("ENOENT")) {
      throw new SbxError({ message: "docker is not installed (or not on PATH): sandbox images are built on this machine" })
    }
    if (done.code !== 0) throw new SbxError({ message: `docker ${what} failed: ${done.stderr.trim().split("\n").slice(-5).join(" | ") || `exit ${done.code}`}` })
  }

  const dockerLogin = (registry: string): Promise<void> => {
    const existing = loggedIn.get(registry)
    if (existing) return existing
    const work = (async () => {
      await docker("login", ["login", "--username", "AWS", "--password-stdin", registry], { input: `${await aws.ecrLoginPassword()}\n`, timeoutMs: 60_000 })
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
  const liveDiskEntries = (nowMs = Date.now()): Record<string, { readonly uri: string; readonly cachedAt: number }> => {
    if (!isDefaultExec) return {}
    const out: Record<string, { readonly uri: string; readonly cachedAt: number }> = {}
    for (const [k, v] of Object.entries(readDiskCache<EcrCacheMap>(ecrCachePath()) ?? {})) {
      if (v?.uri && typeof v.cachedAt === "number" && nowMs - v.cachedAt < ECR_CACHE_TTL_MS) out[k] = { uri: v.uri, cachedAt: v.cachedAt }
    }
    return out
  }

  const resolveExisting = async (hash: string, tag: string) => {
    const { account } = await aws.accountId()
    const uri = `${account}.dkr.ecr.${config.region}.amazonaws.com/${config.ecrRepo}:${tag}`
    const key = ecrCacheKey(account, tag)
    if (liveDiskEntries()[key]?.uri === uri) {
      resolved.set(hash, uri)
      return { account, uri, exists: true }
    }
    const exists = await aws.hasEcrImage(config.ecrRepo, tag)
    if (exists) {
      if (isDefaultExec) writeDiskCache(ecrCachePath(), { ...liveDiskEntries(), [key]: { uri, cachedAt: Date.now() } })
      resolved.set(hash, uri)
    }
    return { account, uri, exists }
  }

  const buildOrFind = async (spec: ImageSpec, platform: string, announce?: (message: string) => void): Promise<string | null> => {
    if (spec.prebuilt && spec.steps.length === 0) return spec.prebuilt
    const hash = imageHash(spec, platform)
    const hit = resolved.get(hash)
    if (hit) return hit
    const tag = imageTagFor(spec, platform)
    const { account, uri, exists } = await resolveExisting(hash, tag)
    if (exists) return uri
    if (!announce) return null
    announce(`building the sandbox image on this machine and pushing it to ECR (${tag}; once per image)`)
    const registry = `${account}.dkr.ecr.${config.region}.amazonaws.com`
    if (spec.prebuilt?.includes(".dkr.ecr.")) await dockerLogin(registry)
    await docker("build", ["build", "--platform", platform, "-t", uri, "-"], { input: dockerfileOf(spec), timeoutMs: 3_600_000 })
    await dockerLogin(registry)
    await docker("push", ["push", uri], { timeoutMs: 3_600_000 })
    if (isDefaultExec) writeDiskCache(ecrCachePath(), { ...liveDiskEntries(), [ecrCacheKey(account, tag)]: { uri, cachedAt: Date.now() } })
    resolved.set(hash, uri)
    return uri
  }

  return {
    find: (spec, platform) => buildOrFind(spec, platform),
    invalidate: (uri) => {
      for (const [k, v] of resolved) if (v === uri) resolved.delete(k)
      if (!isDefaultExec) return
      const entries = liveDiskEntries()
      let changed = false
      for (const [k, v] of Object.entries(entries)) {
        if (v.uri === uri) { delete entries[k]; changed = true }
      }
      if (changed) writeDiskCache(ecrCachePath(), entries)
    },
    ensure: async (spec, platform, announce) => {
      const hash = imageHash(spec, platform)
      const hit = resolved.get(hash)
      if (hit) return hit
      const existing = building.get(hash)
      if (existing) return existing
      const work = (buildOrFind(spec, platform, announce) as Promise<string>).finally(() => {
        if (building.get(hash) === work) building.delete(hash)
      })
      building.set(hash, work)
      return work
    },
  }
}
