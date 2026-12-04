/**
 * Image building and caching for the AWS Nitro Sandboxes provider.
 *
 * Uses a clean `ImageBuilder` interface so v1 builds locally with Docker and pushes to ECR (or
 * imports onto an EC2 host), while leaving the door open for future in-AWS builders (e.g.
 * AWS CodeBuild or in-cluster BuildKit) without changing the backends.
 */
import { createHash } from "node:crypto"
import { orderedSteps } from "../../core/image.ts"
import { sq } from "../../core/host.ts"
import type { ImageSpec } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import type { AwsServices } from "./aws.ts"
import type { NitroImageBuilder, NitroTransport, ResolvedNitroConfig } from "./types.ts"

export interface ImageBuilder {
  readonly kind: NitroImageBuilder
  readonly ensure: (spec: ImageSpec, announce: (message: string) => void) => Promise<string>
}

/** Deterministic Dockerfile text from an ImageSpec. */
export const dockerfileOf = (spec: ImageSpec): string =>
  [`FROM ${spec.base}`, ...orderedSteps(spec).flatMap((s) => s.commands)].join("\n") + "\n"

/** Content hash of an ImageSpec + target platform, used as the immutable image tag. */
export const imageHash = (spec: ImageSpec, platform: string): string =>
  createHash("sha256").update(`${platform}\n${dockerfileOf(spec)}`).digest("hex").slice(0, 16)

/** Local `docker` build + push to Amazon ECR (used by EKS and ECS). */
export const createEcrImageBuilder = (
  config: ResolvedNitroConfig,
  aws: AwsServices,
  transport: NitroTransport,
): ImageBuilder => {
  const cachedUris = new Map<string, string>()
  const inflight = new Map<string, Promise<string>>()
  let repoReady: Promise<string> | undefined

  const ensureRepo = () =>
    (repoReady ??= (async () => {
      const { account } = await aws.accountId()
      const registry = `${account}.dkr.ecr.${config.region}.amazonaws.com`
      try {
        await aws.awsJson(["ecr", "describe-repositories", "--repository-names", config.ecrRepo])
      } catch (cause) {
        const msg = cause instanceof Error ? cause.message : String(cause)
        if (!/RepositoryNotFoundException|not found/i.test(msg)) throw cause
        await aws.awsJson([
          "ecr", "create-repository",
          "--repository-name", config.ecrRepo,
          "--image-scanning-configuration", "scanOnPush=false",
          "--tags", `Key=sbxctl:app,Value=${config.app}`,
        ])
      }
      return registry
    })().catch((cause) => {
      repoReady = undefined
      throw cause
    }))

  const ensure = async (spec: ImageSpec, announce: (message: string) => void): Promise<string> => {
    const hash = imageHash(spec, config.platform)
    const hit = cachedUris.get(hash)
    if (hit) return hit
    const active = inflight.get(hash)
    if (active) return active

    const work = (async () => {
      const registry = await ensureRepo()
      const tag = `sbx-${hash}`
      const uri = `${registry}/${config.ecrRepo}:${tag}`

      const found = await transport.exec("aws", [
        "ecr", "describe-images",
        "--repository-name", config.ecrRepo,
        "--image-ids", `imageTag=${tag}`,
        "--region", config.region,
        ...(config.awsProfile ? ["--profile", config.awsProfile] : []),
        "--output", "json",
      ])
      if (found.code === 0) {
        cachedUris.set(hash, uri)
        return uri
      }

      announce(`building the sandbox image locally and pushing to ECR (${uri}; once per image)`)
      const dockerfile = dockerfileOf(spec)
      const built = await transport.exec(
        "docker",
        ["build", "--platform", config.platform, "-t", uri, "-"],
        { input: dockerfile, timeoutMs: 3_600_000 },
      )
      if (built.code !== 0) {
        throw new SbxError({
          message: `docker build failed: ${built.stderr.trim().split("\n").slice(-5).join(" | ") || `exit ${built.code}`}`,
        })
      }

      const password = await aws.awsText(["ecr", "get-login-password"])
      const login = await transport.exec(
        "docker",
        ["login", "--username", "AWS", "--password-stdin", registry],
        { input: `${password}\n`, timeoutMs: 60_000 },
      )
      if (login.code !== 0) {
        throw new SbxError({
          message: `docker login to ECR (${registry}) failed: ${login.stderr.trim().split("\n").pop() || `exit ${login.code}`}`,
        })
      }

      const pushed = await transport.exec("docker", ["push", uri], { timeoutMs: 3_600_000 })
      if (pushed.code !== 0) {
        throw new SbxError({
          message: `docker push to ECR (${uri}) failed: ${pushed.stderr.trim().split("\n").slice(-5).join(" | ") || `exit ${pushed.code}`}`,
        })
      }

      cachedUris.set(hash, uri)
      return uri
    })().finally(() => inflight.delete(hash))

    inflight.set(hash, work)
    return work
  }

  return { kind: "local", ensure }
}

/**
 * Local `docker` build + transfer onto the EC2 Nitro host (containerd OCI import or Firecracker
 * ext4 rootfs image).
 */
export const createEc2ImageBuilder = (
  config: ResolvedNitroConfig,
  hostExec: (command: string, options?: { input?: string; timeoutMs?: number }) => Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }>,
  transport: NitroTransport,
): ImageBuilder => {
  const ec2 = config.ec2!
  const cachedRefs = new Map<string, string>()
  const inflight = new Map<string, Promise<string>>()

  const ensure = async (spec: ImageSpec, announce: (message: string) => void): Promise<string> => {
    const hash = imageHash(spec, config.platform)
    const hit = cachedRefs.get(hash)
    if (hit) return hit
    const active = inflight.get(hash)
    if (active) return active

    const work = (async () => {
      const tag = `sbx-${hash}`
      if (ec2.runtime === "containerd") {
        const ref = `docker.io/library/sbx-nitro:${tag}`
        const check = await hostExec(`sudo ctr -n sbx images ls -q | grep -Fx ${sq(ref)} || true`)
        if (check.code === 0 && check.stdout.trim() === ref) {
          cachedRefs.set(hash, ref)
          return ref
        }

        announce(`building the sandbox image locally and importing to ${ec2.host} (${ref}; once per image)`)
        const built = await transport.exec(
          "docker",
          ["build", "--platform", config.platform, "-t", ref, "-"],
          { input: dockerfileOf(spec), timeoutMs: 3_600_000 },
        )
        if (built.code !== 0) {
          throw new SbxError({
            message: `docker build failed: ${built.stderr.trim().split("\n").slice(-5).join(" | ") || `exit ${built.code}`}`,
          })
        }

        const saved = await transport.exec("docker", ["save", ref], { timeoutMs: 1_800_000 })
        if (saved.code !== 0) {
          throw new SbxError({ message: `docker save failed: ${saved.stderr.trim().split("\n").pop() || `exit ${saved.code}`}` })
        }
        const imported = await hostExec("sudo ctr -n sbx images import -", { input: saved.stdout, timeoutMs: 1_800_000 })
        if (imported.code !== 0) {
          throw new SbxError({
            message: `importing image into containerd on ${ec2.host} failed: ${imported.stderr.trim().split("\n").pop() || `exit ${imported.code}`}`,
          })
        }
        cachedRefs.set(hash, ref)
        return ref
      }

      // Firecracker ext4 rootfs image stored at ${dataDir}/images/sbx-${hash}.ext4
      const rootfsPath = `${ec2.dataDir}/images/${tag}.ext4`
      const exists = await hostExec(`test -f ${sq(rootfsPath)} && echo ok || true`)
      if (exists.code === 0 && exists.stdout.trim() === "ok") {
        cachedRefs.set(hash, rootfsPath)
        return rootfsPath
      }

      announce(`building the sandbox rootfs locally and uploading to ${ec2.host} (${rootfsPath}; once per image)`)
      const localTag = `sbx-nitro-fc:${tag}`
      const built = await transport.exec(
        "docker",
        ["build", "--platform", config.platform, "-t", localTag, "-"],
        { input: dockerfileOf(spec), timeoutMs: 3_600_000 },
      )
      if (built.code !== 0) {
        throw new SbxError({
          message: `docker build failed: ${built.stderr.trim().split("\n").slice(-5).join(" | ") || `exit ${built.code}`}`,
        })
      }

      const exported = await transport.exec(
        "sh",
        ["-c", `cid=$(docker create ${sq(localTag)}) && trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT && docker export "$cid" | base64`],
        { timeoutMs: 1_800_000 },
      )
      if (exported.code !== 0) {
        throw new SbxError({ message: `exporting Firecracker rootfs failed: ${exported.stderr.trim().split("\n").pop() || `exit ${exported.code}`}` })
      }

      const makeRootfs = [
        `set -euo pipefail`,
        `mkdir -p ${sq(`${ec2.dataDir}/images`)}`,
        `tmp=${sq(`${rootfsPath}.tmp`)}`,
        `mnt=$(mktemp -d)`,
        `trap 'umount "$mnt" 2>/dev/null || true; rm -rf "$mnt" "$tmp"' EXIT`,
        `truncate -s ${config.diskGiB}G "$tmp"`,
        `mkfs.ext4 -q -F "$tmp"`,
        `sudo mount -o loop "$tmp" "$mnt"`,
        `base64 -d | sudo tar -xf - -C "$mnt"`,
        `sudo umount "$mnt"`,
        `mv "$tmp" ${sq(rootfsPath)}`,
      ].join("\n")
      const uploaded = await hostExec(makeRootfs, { input: exported.stdout, timeoutMs: 1_800_000 })
      if (uploaded.code !== 0) {
        throw new SbxError({
          message: `creating Firecracker rootfs on ${ec2.host} failed: ${uploaded.stderr.trim().split("\n").pop() || `exit ${uploaded.code}`}`,
        })
      }

      cachedRefs.set(hash, rootfsPath)
      return rootfsPath
    })().finally(() => inflight.delete(hash))

    inflight.set(hash, work)
    return work
  }

  return { kind: "local", ensure }
}

export const createImageBuilder = (
  config: ResolvedNitroConfig,
  deps: {
    readonly aws: AwsServices
    readonly transport: NitroTransport
    readonly ec2HostExec?: (command: string, options?: { input?: string; timeoutMs?: number }) => Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }>
  },
): ImageBuilder => {
  if (config.imageBuilder !== "local") {
    throw new SbxError({ message: `nitro: unsupported imageBuilder ${JSON.stringify(config.imageBuilder)}` })
  }
  if (config.backend === "ec2") {
    if (!deps.ec2HostExec) throw new SbxError({ message: "nitro (ec2): internal error: ec2HostExec missing for image builder" })
    return createEc2ImageBuilder(config, deps.ec2HostExec, deps.transport)
  }
  return createEcrImageBuilder(config, deps.aws, deps.transport)
}
