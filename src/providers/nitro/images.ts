/**
 * Sandbox images: built with Docker on this machine and pushed to the setup's ECR repository,
 * once per image. The nodes pull them from there.
 */
import { createHash } from "node:crypto"
import { orderedSteps } from "../../core/image.ts"
import type { ImageSpec } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import type { AwsServices } from "./aws.ts"
import type { NitroConfig, NitroTransport } from "./types.ts"

export interface ImageBuilder {
  /** The image's URI in the registry for `platform` ("linux/arm64"), building and pushing it first if it isn't there. */
  readonly ensure: (spec: ImageSpec, platform: string, announce: (message: string) => void) => Promise<string>
}

export const dockerfileOf = (spec: ImageSpec): string => [`FROM ${spec.prebuilt || spec.base}`, ...orderedSteps(spec).flatMap((s) => s.commands)].join("\n") + "\n"

/** What an image is tagged with: the same steps for the same platform are the same image. */
export const imageHash = (spec: ImageSpec, platform: string): string => createHash("sha256").update(`${platform}\n${dockerfileOf(spec)}`).digest("hex").slice(0, 16)

export const createImageBuilder = (config: NitroConfig, aws: AwsServices, transport: NitroTransport): ImageBuilder => {
  const building = new Map<string, Promise<string>>()
  const lastLines = (text: string, count: number) => text.trim().split("\n").slice(-count).join(" | ")

  const docker = async (what: string, args: ReadonlyArray<string>, options: { input?: string; timeoutMs: number }) => {
    const done = await transport.exec("docker", args, options)
    if (done.code === -1 && done.stderr.includes("ENOENT")) {
      throw new SbxError({ message: "docker is not installed (or not on PATH): sandbox images are built on this machine" })
    }
    if (done.code !== 0) throw new SbxError({ message: `docker ${what} failed: ${lastLines(done.stderr, 5) || `exit ${done.code}`}` })
  }

  const build = async (spec: ImageSpec, platform: string, announce: (message: string) => void) => {
    const { account } = await aws.accountId()
    const registry = `${account}.dkr.ecr.${config.region}.amazonaws.com`
    const tag = `sbx-${imageHash(spec, platform)}`
    const uri = `${registry}/${config.ecrRepo}:${tag}`
    const there = await aws.awsJson(["ecr", "describe-images", "--repository-name", config.ecrRepo, "--image-ids", `imageTag=${tag}`]).then(
      () => true,
      (cause: unknown) => {
        const message = cause instanceof Error ? cause.message : String(cause)
        if (/ImageNotFoundException/.test(message)) return false
        if (/RepositoryNotFoundException/.test(message)) {
          throw new SbxError({ message: `${config.description} has no ECR repository ${config.ecrRepo}: it is part of the setup (\`sbx doctor\`)` })
        }
        throw cause
      },
    )
    if (there) return uri
    announce(`building the sandbox image on this machine and pushing it to ECR (${tag}; once per image)`)
    let loggedIn = false
    const login = async () => {
      if (loggedIn) return
      const password = await aws.awsText(["ecr", "get-login-password"])
      await docker("login", ["login", "--username", "AWS", "--password-stdin", registry], { input: `${password}\n`, timeoutMs: 60_000 })
      loggedIn = true
    }
    if (spec.prebuilt?.includes(".dkr.ecr.")) await login()
    await docker("build", ["build", "--platform", platform, "-t", uri, "-"], { input: dockerfileOf(spec), timeoutMs: 3_600_000 })
    await login()
    await docker("push", ["push", uri], { timeoutMs: 3_600_000 })
    return uri
  }

  return {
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
