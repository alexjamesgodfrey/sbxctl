/**
 * Run a matrix tier in Linux, with no network: in a container on a Mac (Docker), as it is on Linux.
 *
 * The lifecycle and boot tiers run plugins' own code and the sandbox's boot scripts. On a Mac some
 * of that would reach the person's own apps (Rex, T3 Code, the Codex app, `open`, `defaults`), so
 * there it runs in a container: this checkout copied in, its packages installed once in an image of
 * their own (kept until bun.lock changes), and nothing reached outside the container.
 */
import { createHash } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

export const ROOT = resolve(import.meta.dir, "../..")

/** Set inside the container, so that a tier knows not to go in again. */
export const IN_CONTAINER = "SBX_MATRIX_CONTAINER"

/** Where this runs a tier: here (Linux, or inside the container) or in a container. */
export const placeOf = (): "here" | "container" => (process.platform === "linux" || process.env[IN_CONTAINER] ? "here" : "container")

const docker = (args: string[], options: { input?: string; quiet?: boolean } = {}) => {
  const done = Bun.spawnSync(["docker", ...args], { stdin: options.input ? Buffer.from(options.input) : "ignore", stdout: options.quiet ? "pipe" : "inherit", stderr: options.quiet ? "pipe" : "inherit" })
  return { code: done.exitCode, stdout: done.stdout?.toString() ?? "", stderr: done.stderr?.toString() ?? "" }
}

const DOCKERFILE = [
  `FROM oven/bun:${Bun.version}`,
  // What plugins run on a person's machine (ssh-keygen, openssl for the edge CA, git).
  "RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 git ca-certificates procps openssh-client openssl >/dev/null && rm -rf /var/lib/apt/lists/*",
  "WORKDIR /w",
  "COPY package.json bun.lock ./",
  "RUN bun install --frozen-lockfile",
]

/** The image with this checkout's packages installed: made once for each bun.lock. */
export const ensureImage = (say: (line: string) => void = () => {}): string => {
  if (docker(["version", "--format", "{{.Server.Version}}"], { quiet: true }).code !== 0) {
    throw new Error("this tier runs in a Linux container on a Mac, and Docker isn't running here: start Docker Desktop (or run it on Linux)")
  }
  const lock = readFileSync(join(ROOT, "bun.lock"))
  const tag = `sbx-matrix:${Bun.version}-${createHash("sha256").update(lock).update(DOCKERFILE.join("\n")).digest("hex").slice(0, 12)}`
  if (docker(["image", "inspect", tag], { quiet: true }).code === 0) return tag
  say(`making the image ${tag} (once for each bun.lock)`)
  const context = mkdtempSync(join(tmpdir(), "sbx-matrix-image-"))
  try {
    writeFileSync(join(context, "bun.lock"), lock)
    writeFileSync(join(context, "package.json"), readFileSync(join(ROOT, "package.json")))
    writeFileSync(join(context, "Dockerfile"), DOCKERFILE.join("\n"))
    const built = docker(["build", "-q", "-t", tag, context], { quiet: true })
    if (built.code !== 0) throw new Error(`docker build failed:\n${built.stderr || built.stdout}`)
  } finally {
    rmSync(context, { recursive: true, force: true })
  }
  return tag
}

/**
 * Run `bun <args>` in the container, on a copy of this checkout, with no network. Its stdout and
 * stderr are this process's. Returns its exit code.
 */
export const inContainer = (args: ReadonlyArray<string>, options: { say?: (line: string) => void; env?: Readonly<Record<string, string>> } = {}): number => {
  const image = ensureImage(options.say)
  const copy = "cd /src && tar cf - --exclude=./node_modules --exclude=./.git . | (cd /w && tar xf -) && cd /w && exec bun \"$@\""
  const env = Object.entries({ [IN_CONTAINER]: "1", ...options.env }).flatMap(([k, v]) => ["-e", `${k}=${v}`])
  const done = Bun.spawnSync(["docker", "run", "--rm", "--network", "none", "-v", `${ROOT}:/src:ro`, ...env, image, "sh", "-c", copy, "sh", ...args], {
    stdin: "ignore",
    stdout: "inherit",
    stderr: "inherit",
  })
  return done.exitCode ?? 1
}
