/**
 * Parsing, validation, and allowlist enforcement for per-sandbox named volume and S3/dataset mounts.
 */
import { createHash } from "node:crypto"
import { existsSync, statSync } from "node:fs"
import { basename, resolve } from "node:path"
import { parse as parseToml } from "smol-toml"
import { modalProfiles } from "./found.ts"
import { CONFIG_DIR, run } from "./host.ts"
import { VOLUME_NAME_RE, type S3MountSpec, type VolumeMountSpec } from "./plugin.ts"
import { SbxError } from "./provider.ts"

const S3_BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/

/** Parse an `s3://bucket[/prefix-or-key]` URI into `{ bucket, prefix?, key? }`. */
export const parseS3Uri = (raw: string): { readonly bucket: string; readonly prefix?: string; readonly key?: string } => {
  const trimmed = raw.trim()
  if (!trimmed.startsWith("s3://")) {
    throw new SbxError({ message: `S3 mount URI must start with s3://, not ${JSON.stringify(raw)}` })
  }
  const rest = trimmed.slice("s3://".length)
  const slash = rest.indexOf("/")
  const bucket = (slash < 0 ? rest : rest.slice(0, slash)).trim()
  const path = slash < 0 ? "" : rest.slice(slash + 1).replace(/^\/+/, "")
  if (!S3_BUCKET_RE.test(bucket)) {
    throw new SbxError({ message: `invalid S3 bucket name ${JSON.stringify(bucket)} in ${JSON.stringify(raw)}` })
  }
  if (path.split("/").includes("..")) {
    throw new SbxError({ message: `S3 URI must not contain "..": ${JSON.stringify(raw)}` })
  }
  if (!path) return { bucket }
  if (path.endsWith(".rafs")) return { bucket, key: path, prefix: path }
  return { bucket, prefix: path.replace(/\/+$/, "") }
}

/** Validate a sandbox mount path (absolute, no `..`, no whitespace/colons/commas/NUL). */
export const validateMountPath = (raw: string, label = "mountPath"): string => {
  const at = raw.trim().replace(/\/+$/, "")
  if (!at || !/^\/[^\s:,]+$/.test(at) || at.includes("\0") || at.split("/").includes("..")) {
    throw new SbxError({
      message: `${label} must be an absolute path without "..", whitespace, colons, or commas, not ${JSON.stringify(raw)}`,
    })
  }
  return at
}

/** Parse `--volume NAME:MOUNT_PATH[:ro|rw][:subPath=DIR]`. */
export const parseVolumeFlag = (raw: string): VolumeMountSpec => {
  const parts = raw.split(":")
  if (parts.length < 2 || parts.length > 4) {
    throw new SbxError({
      message: `--volume is NAME:MOUNT_PATH[:ro|rw][:subPath=DIR], not ${JSON.stringify(raw)}`,
    })
  }
  const name = parts[0]!.trim()
  if (!VOLUME_NAME_RE.test(name)) {
    throw new SbxError({ message: `invalid volume name ${JSON.stringify(name)}: letters, digits, dots, dashes and underscores (max 64)` })
  }
  const mountPath = validateMountPath(parts[1]!, "volume mountPath")
  let readOnly = false
  let subPath: string | undefined
  for (const extra of parts.slice(2)) {
    if (extra === "ro") readOnly = true
    else if (extra === "rw") readOnly = false
    else if (extra.startsWith("subPath=")) {
      const sub = extra.slice("subPath=".length).trim()
      if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(sub) || sub.split("/").some((p) => p === "." || p === "..")) {
        throw new SbxError({ message: `invalid volume subPath ${JSON.stringify(sub)}` })
      }
      subPath = sub
    } else {
      throw new SbxError({ message: `unknown --volume option ${JSON.stringify(extra)} (expected ro, rw, or subPath=DIR)` })
    }
  }
  return { name, mountPath, ...(readOnly ? { readOnly: true } : {}), ...(subPath ? { subPath } : {}) }
}

/** Parse `--s3-mount s3://BUCKET[/PREFIX]:MOUNT_PATH[:ro|rw][:format=auto|rafs|raw][:secret=NAME]`. */
export const parseS3MountFlag = (raw: string): S3MountSpec => {
  if (!raw.startsWith("s3://")) {
    throw new SbxError({
      message: `--s3-mount is s3://BUCKET[/PREFIX]:MOUNT_PATH[:ro|rw][:format=auto|rafs|raw][:secret=NAME], not ${JSON.stringify(raw)}`,
    })
  }
  const afterScheme = raw.slice("s3://".length)
  const parts = afterScheme.split(":")
  if (parts.length < 2) {
    throw new SbxError({
      message: `--s3-mount is s3://BUCKET[/PREFIX]:MOUNT_PATH[:ro|rw], not ${JSON.stringify(raw)}`,
    })
  }
  const uri = parseS3Uri(`s3://${parts[0]!}`)
  const mountPath = validateMountPath(parts[1]!, "S3 mountPath")
  let readOnly = true
  let format: "auto" | "rafs" | "raw" | undefined
  let secret: string | undefined
  for (const extra of parts.slice(2)) {
    if (extra === "ro") readOnly = true
    else if (extra === "rw") readOnly = false
    else if (extra.startsWith("format=")) {
      const f = extra.slice("format=".length).trim()
      if (f !== "auto" && f !== "rafs" && f !== "raw") {
        throw new SbxError({ message: `invalid S3 mount format ${JSON.stringify(f)} (expected auto, rafs, or raw)` })
      }
      format = f
    } else if (extra.startsWith("secret=")) {
      secret = extra.slice("secret=".length).trim()
      if (!secret) throw new SbxError({ message: `--s3-mount secret= must not be empty` })
    } else {
      throw new SbxError({ message: `unknown --s3-mount option ${JSON.stringify(extra)}` })
    }
  }
  return {
    bucket: uri.bucket,
    ...(uri.prefix ? { prefix: uri.prefix } : {}),
    ...(uri.key ? { key: uri.key } : {}),
    mountPath,
    readOnly,
    ...(secret ? { secret } : {}),
    ...(format ? { format } : {}),
  }
}

/** Normalize and validate an `S3MountSpec` object. */
export const normalizeS3Mount = (m: S3MountSpec): S3MountSpec => {
  const bucket = m.bucket.trim()
  if (!S3_BUCKET_RE.test(bucket)) {
    throw new SbxError({ message: `invalid S3 bucket name ${JSON.stringify(m.bucket)}` })
  }
  const mountPath = validateMountPath(m.mountPath, "S3 mountPath")
  const prefix = m.prefix?.trim().replace(/^\/+|\/+$/g, "") || undefined
  const key = m.key?.trim().replace(/^\/+/, "") || undefined
  if (prefix?.split("/").includes("..") || key?.split("/").includes("..")) {
    throw new SbxError({ message: `S3 mount prefix/key must not contain ".."` })
  }
  if (m.format !== undefined && m.format !== "auto" && m.format !== "rafs" && m.format !== "raw") {
    throw new SbxError({ message: `invalid S3 mount format ${JSON.stringify(m.format)} (expected auto, rafs, or raw)` })
  }
  return {
    bucket,
    ...(prefix ? { prefix } : {}),
    ...(key ? { key } : {}),
    mountPath,
    readOnly: m.readOnly !== false,
    ...(m.secret?.trim() ? { secret: m.secret.trim() } : {}),
    ...(m.format ? { format: m.format } : {}),
  }
}

/**
 * Check whether an S3 mount is permitted by `[mounts] s3_allow`.
 * When `isServed` is true and `allow` is empty, all S3 mounts are refused.
 */
export const checkS3Allow = (
  mount: S3MountSpec,
  allow: ReadonlyArray<string> | undefined,
  isServed: boolean,
  profileName: string,
): void => {
  const list = allow ?? []
  if (!list.length) {
    if (isServed) {
      throw new SbxError({
        message: `profile ${profileName} has no [mounts] s3_allow configured; S3 mounts are refused through a control plane until buckets/prefixes are allowlisted`,
      })
    }
    return
  }
  const target = (mount.key ?? mount.prefix ?? "").replace(/^\/+|\/+$/g, "")
  const candidate = target ? `${mount.bucket}/${target}` : mount.bucket
  const permitted = list.some((raw) => {
    const entry = raw.trim().replace(/^s3:\/\//, "").replace(/^\/+|\/+$/g, "")
    if (!entry) return false
    if (entry === "*") return true
    if (!entry.includes("/")) return mount.bucket === entry
    return candidate === entry || candidate.startsWith(`${entry}/`)
  })
  if (!permitted) {
    throw new SbxError({
      message: `S3 mount s3://${candidate} is not permitted by profile ${profileName} ([mounts] s3_allow = ${JSON.stringify(list)})`,
    })
  }
}

/** Compute a stable content-addressed hash for a custom image spec (including base steps/prebuilt). */
export const customImageHash = (
  base: string,
  commands: ReadonlyArray<string>,
  provider: string,
  baseSteps?: ReadonlyArray<{ readonly id: string; readonly order: number; readonly commands: ReadonlyArray<string> }>,
  prebuilt?: string | null,
  hasCustom = true,
): string =>
  createHash("sha256")
    .update(JSON.stringify({ provider, base, commands, hasCustom, prebuilt: prebuilt ?? null, baseSteps: baseSteps ?? [] }))
    .digest("hex")
    .slice(0, 16)

/** Build CLI arguments for packing a local directory into a `sbx-nfs`-compatible `.rafs` file. */
export const resolveRafsPackCommand = (packerPath: string, absDir: string, outFile: string): string[] => {
  const name = basename(packerPath)
  if (name === "sbx-nfs" || name.startsWith("sbx-nfs-")) {
    return ["pack", "--src", absDir, "-o", outFile, "--compressor", "zstd"]
  }
  if (name === "mkfs.rafs") {
    return ["-o", outFile, absDir]
  }
  return ["create", "--type", "tar-rafs", "--fs-version", "6", "--compressor", "zstd", "--blob-inline-meta", "--blob", outFile, absDir]
}

/** Resolve Modal credentials options for `modal-volume://` dataset uploads from config, env, or `~/.modal.toml`. */
export const resolveModalDatasetOptions = (
  profileName?: string,
): { readonly profile?: string; readonly environment?: string; readonly token?: () => Promise<{ readonly tokenId: string; readonly tokenSecret: string }> } | undefined => {
  const envId = process.env.MODAL_TOKEN_ID?.trim()
  const envSecret = process.env.MODAL_TOKEN_SECRET?.trim()
  if (envId && envSecret) {
    return { token: async () => ({ tokenId: envId, tokenSecret: envSecret }) }
  }
  try {
    const { readFileSync } = require("node:fs") as typeof import("node:fs")
    const { join } = require("node:path") as typeof import("node:path")
    const cfgPath = join(CONFIG_DIR, "config.toml")
    if (existsSync(cfgPath)) {
      const parsed = parseToml(readFileSync(cfgPath, "utf8")) as { default_profile?: string; profiles?: Record<string, { modal?: { profile?: string; environment?: string } }> }
      const chosen = profileName || parsed.default_profile
      const m = chosen ? parsed.profiles?.[chosen]?.modal : undefined
      if (m?.profile) {
        return { profile: m.profile, ...(m.environment ? { environment: m.environment } : {}) }
      }
    }
  } catch {
    // Fall back to ~/.modal.toml active profile below.
  }
  const active = modalProfiles()[0]
  return active ? { profile: active } : undefined
}

export interface DatasetPushResult {
  readonly localDir: string
  readonly target: string
  readonly format: "rafs" | "raw"
  readonly uri: string
  readonly fileCount?: number
}

/**
 * Push a local directory to `s3://bucket/prefix` (`raw` via `aws s3 sync`, `rafs` via `nydus-image`/`mkfs.rafs` + `aws s3 cp`)
 * or `modal-volume://name[/prefix]`.
 */
export const pushDatasetLocal = async (
  localDir: string,
  target: string,
  options: {
    readonly format?: "rafs" | "raw"
    readonly modal?: {
      readonly profile?: string
      readonly environment?: string
      readonly token?: () => Promise<{ readonly tokenId: string; readonly tokenSecret: string }>
    }
  } = {},
): Promise<DatasetPushResult> => {
  const absDir = resolve(localDir)
  if (!existsSync(absDir) || !statSync(absDir).isDirectory()) {
    throw new SbxError({ message: `local dataset directory does not exist: ${localDir}` })
  }
  const trimmed = target.trim()
  if (trimmed.startsWith("s3://")) {
    const parsed = parseS3Uri(trimmed)
    const fmt: "rafs" | "raw" = options.format ?? (parsed.key ? "rafs" : "raw")
    if (fmt === "rafs") {
      const key = parsed.key ?? `${parsed.prefix ? `${parsed.prefix}/` : ""}dataset.rafs`
      const outUri = `s3://${parsed.bucket}/${key}`
      // Prefer sbx-nfs (produces exact rafs.blob.toc format), then nydus-image or mkfs.rafs on PATH.
      const envBin = process.env.SBX_NFS_BIN?.trim()
      let packer = envBin && existsSync(envBin) ? envBin : ""
      if (!packer) {
        const whichPacker = await run("sh", ["-c", "command -v sbx-nfs || command -v nydus-image || command -v mkfs.rafs || true"])
        packer = whichPacker.stdout.trim().split("\n")[0]?.trim() ?? ""
      }
      if (!packer) {
        throw new SbxError({
          message: `packing .rafs images requires sbx-nfs, nydus-image, or mkfs.rafs on PATH (or push raw files with --format raw for Modal/Docker)`,
        })
      }
      const { mkdtempSync, readFileSync, rmSync } = await import("node:fs")
      const { tmpdir } = await import("node:os")
      const { join } = await import("node:path")
      const td = mkdtempSync(join(tmpdir(), "sbx-rafs-"))
      const outFile = join(td, "dataset.rafs")
      try {
        const packArgs = resolveRafsPackCommand(packer, absDir, outFile)
        const pack = await run(packer, packArgs, { timeoutMs: 600_000 })
        if (pack.code !== 0) {
          throw new SbxError({ message: `${packer} failed: ${pack.stderr.trim() || `exit ${pack.code}`}` })
        }
        if (!existsSync(outFile)) {
          throw new SbxError({ message: `${packer} completed without producing ${outFile}` })
        }
        const buf = readFileSync(outFile)
        const tail = buf.subarray(Math.max(0, buf.byteLength - 4096)).toString("latin1")
        if (!tail.includes("rafs.blob.toc")) {
          throw new SbxError({
            message: `${packer} output is missing the rafs.blob.toc trailer required by sbx-nfs; use sbx-nfs pack or nydus-image --type tar-rafs --blob-inline-meta`,
          })
        }
        const up = await run("aws", ["s3", "cp", outFile, outUri], { timeoutMs: 600_000 })
        if (up.code !== 0) {
          throw new SbxError({ message: `aws s3 cp failed for ${outUri}: ${up.stderr.trim() || `exit ${up.code}`}` })
        }
      } finally {
        rmSync(td, { recursive: true, force: true })
      }
      return { localDir: absDir, target: trimmed, format: "rafs", uri: outUri }
    }
    const outUri = `s3://${parsed.bucket}${parsed.prefix ? `/${parsed.prefix}` : ""}`
    const sync = await run("aws", ["s3", "sync", absDir, outUri], { timeoutMs: 600_000 })
    if (sync.code !== 0) {
      throw new SbxError({ message: `aws s3 sync failed for ${outUri}: ${sync.stderr.trim() || `exit ${sync.code}`}` })
    }
    return { localDir: absDir, target: trimmed, format: "raw", uri: outUri }
  }
  if (trimmed.startsWith("modal-volume://")) {
    if (options.format === "rafs") {
      throw new SbxError({ message: `modal-volume:// targets do not use --format rafs; omit --format or use --format raw` })
    }
    const rest = trimmed.slice("modal-volume://".length)
    const slash = rest.indexOf("/")
    const volName = (slash < 0 ? rest : rest.slice(0, slash)).trim()
    const prefix = slash < 0 ? "" : rest.slice(slash + 1).replace(/^\/+|\/+$/g, "")
    if (!VOLUME_NAME_RE.test(volName)) {
      throw new SbxError({ message: `invalid Modal volume name ${JSON.stringify(volName)}` })
    }
    const { readdirSync, readFileSync } = await import("node:fs")
    const { join, relative } = await import("node:path")
    const { modalVolumePutBytes } = await import("../knowledge/modal.ts")
    const files: Array<{ key: string; bytes: Uint8Array }> = []
    const walk = (dir: string) => {
      for (const ent of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, ent.name)
        if (ent.isDirectory()) walk(full)
        else if (ent.isFile()) {
          const rel = relative(absDir, full).replaceAll("\\", "/")
          const key = prefix ? `${prefix}/${rel}` : rel
          files.push({ key, bytes: new Uint8Array(readFileSync(full)) })
        }
      }
    }
    walk(absDir)
    await modalVolumePutBytes(
      {
        volume: volName,
        ...(options.modal?.profile ? { profile: options.modal.profile } : {}),
        ...(options.modal?.environment ? { environment: options.modal.environment } : {}),
        ...(options.modal?.token ? { token: options.modal.token } : {}),
      },
      files,
    )
    return { localDir: absDir, target: trimmed, format: "raw", uri: `modal-volume://${volName}${prefix ? `/${prefix}` : ""}`, fileCount: files.length }
  }
  throw new SbxError({
    message: `dataset push target must start with s3:// or modal-volume://, not ${JSON.stringify(target)}`,
  })
}
