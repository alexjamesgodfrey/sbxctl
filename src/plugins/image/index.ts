/**
 * Images a profile builds once, in place of one built or set up again for every sandbox.
 *
 * - `base`: the registry image the sandbox image is built on, in place of sbxctl's own. The
 *   plugins' layers still go on top.
 * - `sbx image build`: build the profile's image now and print an id for it.
 * - `sbx image bake`: an image with the repo cloned and the setup scripts already run.
 * - `prebuilt`: the id of such an image, which new sandboxes then start from. Layers the profile
 *   has gained since are added on top.
 *
 * No other plugin knows of this one. A bake happens in a throwaway sandbox in which only the
 * repos step, the setup scripts and the credential plugins ran (`CommandContext.scratch`), so
 * there is no account, sign-in or app state in it to take out again: the image is the profile's
 * image plus what a clone and the setup scripts wrote. A sandbox made from it boots as any new
 * sandbox does, with one step of this plugin's that brings the repos to their heads.
 */
import { orderedSteps } from "../../core/image.ts"
import { parseCron } from "../../core/wake.ts"
import { isGitCloneMode, type CommandContext, type Finding, type GitCloneMode, type ImageSpec, type ImageStep, type ProfileContext, type SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import clean from "./guest/clean.sh" with { type: "text" }
import prefetch from "./guest/prefetch.sh" with { type: "text" }
import updateRepos from "./guest/update-repos.sh" with { type: "text" }
import { lacking, prebuiltId, readPrebuilt } from "./id.ts"

const DIR_NAME_RE = /^[A-Za-z0-9._-]+$/
const BRANCH_NAME_RE = /^[A-Za-z0-9._/@+-]+$/
const SHA40_RE = /^[0-9a-f]{40}$/

/** Parse a Git smart-HTTP `/info/refs?service=git-upload-pack` pkt-line response. */
export const parseGitInfoRefs = (
  body: string,
): { readonly headSha?: string; readonly defaultBranch?: string; readonly branches: ReadonlyMap<string, string> } => {
  const branches = new Map<string, string>()
  let headSha: string | undefined
  let defaultBranch: string | undefined
  let i = 0
  while (i + 4 <= body.length) {
    const hex = body.slice(i, i + 4)
    if (hex === "0000") {
      i += 4
      continue
    }
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) break
    const len = parseInt(hex, 16)
    if (Number.isNaN(len) || len < 4 || i + len > body.length) break
    const line = body.slice(i + 4, i + len).replace(/\r?\n$/, "")
    i += len
    if (!line || line.startsWith("#")) continue
    const nul = line.indexOf("\0")
    const refPart = nul >= 0 ? line.slice(0, nul) : line
    const caps = nul >= 0 ? line.slice(nul + 1) : ""
    const match = /^([0-9a-f]{40}) (\S+)$/.exec(refPart)
    if (!match) continue
    const [, sha, ref] = match
    if (ref === "HEAD") {
      headSha = sha
      const sym = /(?:^|\s)symref=HEAD:refs\/heads\/([^\s\0]+)/.exec(caps)
      if (sym?.[1]) defaultBranch = sym[1]
    } else if (ref!.startsWith("refs/heads/")) {
      branches.set(ref!.slice("refs/heads/".length), sha!)
    }
  }
  return { ...(headSha ? { headSha } : {}), ...(defaultBranch ? { defaultBranch } : {}), branches }
}

/** Query GitHub HTTPS smart-HTTP refs in parallel to seed `SBX_REPO_HEADS` ("dir:branch=sha ..."). */
export const resolveGithubHeads = async (
  repos: ReadonlyArray<{ readonly dir: string; readonly url: string; readonly branch?: string }>,
  token: string | null,
  fetchFn: typeof fetch = fetch,
): Promise<string> => {
  const entries = await Promise.all(
    repos.map(async (entry): Promise<string | null> => {
      try {
        if (!DIR_NAME_RE.test(entry.dir)) return null
        const parsed = new URL(entry.url)
        if (parsed.protocol !== "https:" || parsed.hostname !== "github.com") return null
        const segments = parsed.pathname.replace(/^\/+|\/+$/g, "").replace(/\.git$/, "").split("/")
        if (segments.length !== 2 || !segments[0] || !segments[1]) return null
        const refsUrl = `https://github.com/${segments[0]}/${segments[1]}.git/info/refs?service=git-upload-pack`
        const headers: Record<string, string> = { "User-Agent": "git/2.45.0" }
        if (token) headers.Authorization = `Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`
        const res = await fetchFn(refsUrl, { headers, signal: AbortSignal.timeout(700) })
        if (!res.ok) return null
        const refs = parseGitInfoRefs(await res.text())
        const targetBranch = entry.branch || refs.defaultBranch
        if (!targetBranch || !BRANCH_NAME_RE.test(targetBranch)) return null
        const sha = refs.branches.get(targetBranch) ?? (!entry.branch ? refs.headSha : undefined)
        if (!sha || !SHA40_RE.test(sha)) return null
        return `${entry.dir}:${targetBranch}=${sha}`
      } catch {
        return null
      }
    }),
  )
  return entries.filter((v): v is string => Boolean(v)).join(" ")
}

const repoDirName = (url: string): string => {
  const clean = url.split("#", 1)[0]!.replace(/\/+$/, "").replace(/\.git$/, "")
  const last = clean.lastIndexOf("/")
  return last >= 0 ? clean.slice(last + 1) : clean
}

export interface ImageOptions {
  /** A registry reference the sandbox image is built on, such as "ubuntu:24.04". Debian or Ubuntu
   * underneath: the plugins' layers install with apt. */
  readonly base?: string
  /** The id `sbx image build` or `sbx image bake` printed: new sandboxes start from that image. */
  readonly prebuilt?: string
  /** When the control plane bakes the image anew and makes it `prebuilt`: a cron line, in UTC. */
  readonly rebake?: string
}

/** What `sbx image build` and `sbx image bake` made. */
export interface BuiltImage {
  /** What to give `[image] prebuilt`. */
  readonly image: string
  readonly provider: string
  /** What it was built on, and the layers it contains, in order. */
  readonly base: string
  readonly layers: ReadonlyArray<string>
  /** For a baked image: the repo cloned in it, and the branch, and the repos next to it. */
  readonly repo?: string | null
  readonly branch?: string | null
  readonly repos?: ReadonlyArray<string>
  readonly seconds: number
}

/**
 * The same image with a first layer that is another each day, so that every layer after it is
 * built anew then: most install the latest of something, and are otherwise kept as first built.
 * A RUN, though it does nothing: Docker keeps the layers after a LABEL or the like that changed.
 * The id does not count it as a layer of the profile's, so nothing takes the image for incomplete.
 */
export const todays = (spec: ImageSpec, now: number = Date.now()): ImageSpec => ({
  ...spec,
  steps: [{ id: "day", order: 0, commands: [`RUN : day ${Math.floor(now / (24 * 3600_000))}`] }, ...spec.steps],
})

/** How long `sbx image bake` lets the setup scripts run. */
const SETUP_SECONDS = 2 * 3600
const CLEAN = "/run/sbx/image/clean.sh"
const SETUP_DONE = "/run/sbx/image/setup-done"

/**
 * For a base of the profile's own, before every other layer. sbxctl's base has a Python that pip
 * installs into; a distribution's may be missing, and when it is there it refuses pip
 * (PEP 668). The boot and the plugins' layers need both, so this layer brings Python and lets
 * pip install into it, as it does on sbxctl's base.
 */
const ownBaseLayer: ImageStep = {
  id: "image-base",
  order: 1,
  commands: [
    "ENV PIP_BREAK_SYSTEM_PACKAGES=1",
    "RUN python3 -m pip --version >/dev/null 2>&1 || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends python3 python3-pip python3-venv && rm -rf /var/lib/apt/lists/*)",
  ],
}

const BUILD_OUTPUT = {
  type: "object",
  properties: {
    image: { type: "string", description: "the image's id, whole, as `[image] prebuilt` takes it" },
    provider: { type: "string", description: "the provider that built and holds the image" },
    base: { type: "string", description: "the base image it was built on" },
    layers: { type: "array", items: { type: "string" }, description: "the layers in the image, in order" },
    seconds: { type: "integer", description: "how long the build took, in seconds" },
  },
  required: ["image", "provider", "base", "layers", "seconds"],
} as const

const BAKE_OUTPUT = {
  type: "object",
  properties: {
    ...BUILD_OUTPUT.properties,
    repo: { anyOf: [{ type: "string" }, { type: "null" }], description: "the main repo cloned into the image, or null without one" },
    branch: { anyOf: [{ type: "string" }, { type: "null" }], description: "the branch the main repo was baked at, or null for its default" },
    repos: { type: "array", items: { type: "string" }, description: "other repos cloned next to the main one in /work" },
    seconds: { type: "integer", description: "how long the bake took, in seconds" },
  },
  required: ["image", "provider", "base", "layers", "seconds"],
} as const

export const image = (options: ImageOptions = {}): SandboxPlugin => {
  const base = options.base || undefined
  // What a Dockerfile's FROM takes, and nothing that could carry on past it.
  if (base !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._/:@-]*$/.test(base)) throw new Error(`base is a registry reference such as "ubuntu:24.04", not ${JSON.stringify(base)}`)
  const prebuilt = options.prebuilt ? readPrebuilt(options.prebuilt) : undefined
  if (options.rebake) parseCron(options.rebake)

  /** The profile's whole image: on its own base when it has one. */
  const whole = (spec: ImageSpec): ImageSpec => (base ? { ...spec, base } : spec)
  const layers = (spec: ImageSpec) => orderedSteps(spec).map((step) => step.id)
  const bakeAgain = (ctx: ProfileContext) => `\`sbx image bake ${ctx.profile.flags}\``

  const report = (ctx: CommandContext, made: BuiltImage, json: boolean) => {
    // A profile defined in code has no `profile set`: its author gives the plugin the id there.
    const inCode = /\.[cm]?[jt]s$/.test(ctx.profile.source ?? "")
    ctx.say(
      inCode
        ? `new sandboxes of ${ctx.profile.name} start from it once its image plugin is given the id, in ${ctx.profile.source}: image({ prebuilt: "${made.image}" })`
        : `new sandboxes of ${ctx.profile.name} start from it with: sbx profile set ${ctx.profile.name} image.prebuilt '${made.image}'`,
    )
    console.log(json ? JSON.stringify(made, null, 2) : made.image)
  }

  return {
    id: "image",
    kind: "tool",

    ...(options.rebake
      ? {
          upkeep: {
            cron: options.rebake,
            run: async ({ kept, sbx, set, say }) => {
              const { image: made } = (await sbx(["image", "bake", "--fresh", "--json"])) as BuiltImage
              await set("image.prebuilt", made)
              // Not the one it takes the place of: a sandbox may be starting from that right now.
              if (typeof kept.replaced === "string" && kept.replaced !== made) {
                await sbx(["image", "rm", kept.replaced, "--json"]).catch((cause: unknown) => say(`the image before the last was not deleted: ${cause instanceof Error ? cause.message : String(cause)}`))
              }
              return prebuilt ? { replaced: prebuilt.text } : {}
            },
          },
        }
      : {}),

    image: () => (base ? [ownBaseLayer] : []),

    startFrom: (ctx, spec) => {
      const full = whole(spec)
      // An image is used where it was made: a sandbox on another provider builds its own.
      if (!prebuilt || prebuilt.provider !== ctx.provider.name) return full
      const { otherBase, missing } = lacking(prebuilt, full)
      if (otherBase) {
        throw new Error(
          `the image ${prebuilt.text} was built on another base image than this profile's (${full.base}), so its layers can't be told from the profile's. ` +
            `Make it again with ${bakeAgain(ctx)} or \`sbx image build ${ctx.profile.flags}\`, or take it out: \`sbx profile set ${ctx.profile.name} image.prebuilt ''\``,
        )
      }
      return { base: full.base, prebuilt: prebuilt.id, steps: missing }
    },

    doctor: (ctx) => {
      const findings: Finding[] = []
      if (base) findings.push({ level: "info", label: `image: built on ${base} in place of sbxctl's own base (new sandboxes only)` })
      if (!ctx.provider.capabilities.has("images")) {
        findings.push({ level: "info", label: `image: the ${ctx.provider.name} provider builds no image ahead of a sandbox, so \`sbx image build\` and \`sbx image bake\` are refused here${prebuilt ? ", and sandboxes are built from the base" : ""}` })
      } else if (!prebuilt) {
        findings.push({ level: "info", label: `image: new sandboxes are built from the base. ${bakeAgain(ctx)} makes an image with the repo cloned and its setup run, for them to start from` })
      } else if (prebuilt.provider !== ctx.provider.name) {
        findings.push({ level: "info", label: `image: the prebuilt image is the ${prebuilt.provider} provider's, so sandboxes on ${ctx.provider.name} are built from the base` })
      } else {
        findings.push({ level: "info", label: `image: new sandboxes start from the prebuilt image ${prebuilt.text}. \`sbx plan NAME ${ctx.profile.flags}\` names the layers it lacks, which are added on top` })
      }
      return findings
    },

    guest: async (ctx) => {
      if (ctx.sandbox.scratch) {
        return {
          files: [{ path: CLEAN, content: clean, mode: "700" }],
          // After the setup scripts (post 10): what `sbx image bake` waits for.
          steps: [{ kind: "post", order: 99, name: "image", script: `mkdir -p ${SETUP_DONE.slice(0, SETUP_DONE.lastIndexOf("/"))} && touch ${SETUP_DONE}\n` }],
        }
      }
      let heads = ""
      if (!ctx.planning && ctx.sandbox.firstBoot && prebuilt && prebuilt.provider === ctx.provider.name && ctx.provider.name !== "fake") {
        const seen = new Set<string>()
        const repoList: Array<{ dir: string; url: string; branch?: string }> = []
        if (ctx.sandbox.repo) {
          const dir = repoDirName(ctx.sandbox.repo)
          if (dir) {
            seen.add(dir)
            repoList.push({ dir, url: ctx.sandbox.repo, ...(ctx.sandbox.branch ? { branch: ctx.sandbox.branch } : {}) })
          }
        }
        for (const spec of ctx.sandbox.extraRepos) {
          const hashIdx = spec.indexOf("#")
          const url = hashIdx >= 0 ? spec.slice(0, hashIdx) : spec
          const branch = hashIdx >= 0 ? spec.slice(hashIdx + 1) : undefined
          const dir = repoDirName(url)
          if (!dir || seen.has(dir)) continue
          seen.add(dir)
          repoList.push({ dir, url, ...(branch ? { branch } : {}) })
        }
        if (repoList.length) {
          const token = ctx.registry.githubToken ? await ctx.registry.githubToken(ctx.sandbox).catch(() => null) : null
          heads = await resolveGithubHeads(repoList, token).catch(() => "")
        }
      }
      return {
        ...(heads ? { env: { SBX_REPO_HEADS: heads } } : {}),
        files: [{ path: "/run/sbx/image/update-repos.sh", content: updateRepos, mode: "644" }],
        steps: [
          { kind: "boot", order: 15, name: "image-prefetch", script: prefetch },
          { kind: "boot", order: 61, name: "image", script: boot },
        ],
      }
    },

    commands: [
      {
        name: "image build",
        summary: "build the profile's sandbox image now, and print its id",
        remote: true,
        long: true,
        takesProvider: true,
        output: BUILD_OUTPUT,
        options: { json: { type: "boolean", description: "print what was built as JSON" } },
        run: async (ctx, { values, positionals }) => {
          if (positionals.length) throw new Error("usage: sbx image build [--json]")
          const t0 = Date.now()
          const spec = whole(ctx.imageSpec())
          ctx.say(`building the image of profile ${ctx.profile.name}: ${spec.base} + ${layers(spec).join(", ")}`)
          const id = await ctx.buildImage(spec)
          const made: BuiltImage = { image: prebuiltId(ctx.provider.name, id, spec), provider: ctx.provider.name, base: spec.base, layers: layers(spec), seconds: Math.round((Date.now() - t0) / 1000) }
          ctx.say(`built in ${made.seconds}s: ${made.base} + ${made.layers.join(", ")}`)
          report(ctx, made, values.json === true)
        },
      },
      {
        name: "image bake",
        summary: "an image with the repo cloned and its setup run, for new sandboxes to start from; it makes a sandbox of its own for that, and removes it. Prints the image's id",
        remote: true,
        long: true,
        takesProvider: true,
        output: BAKE_OUTPUT,
        options: {
          repo: { type: "string", multiple: true, description: "the repo to clone in it, in place of the profile's own; with neither, the image has no repo. Given again: more repos cloned next to it, as `sbx up` takes them (REPO#BRANCH for a branch of its own)" },
          branch: { type: "string", description: "the branch to bake it at" },
          fresh: { type: "boolean", description: "install the tools in it anew (the agents, T3, apt's packages) if that was not done today (UTC), and not as they were when the image's layers were first built" },
          clone: { type: "string", description: 'how repos are cloned into the baked image: "full", "thin", or "blobless" (default: the profile\'s git.clone)' },
          json: { type: "boolean", description: "print what was baked as JSON" },
        },
        run: async (ctx, { values, positionals }) => {
          if (positionals.length) throw new Error("usage: sbx image bake [--repo URL]... [--branch B] [--clone full|thin|blobless] [--fresh] [--json]")
          let clone: GitCloneMode | undefined
          if (values.clone !== undefined) {
            if (!isGitCloneMode(values.clone)) throw new Error(`--clone is "full", "thin" or "blobless", not ${JSON.stringify(values.clone)}`)
            clone = values.clone
          }
          const given = Array.isArray(values.repo) ? (values.repo as string[]) : typeof values.repo === "string" ? [values.repo] : []
          const t0 = Date.now()
          const spec = values.fresh === true ? todays(whole(ctx.imageSpec())) : whole(ctx.imageSpec())
          ctx.say(`baking an image of profile ${ctx.profile.name} in a sandbox of its own, which is removed afterwards`)
          let setupRan = false
          const taken = await ctx.scratch(
            { image: spec, ...(given.length ? { repo: given[0]! } : {}), ...(given.length > 1 ? { repos: given.slice(1) } : {}), ...(typeof values.branch === "string" ? { branch: values.branch } : {}), ...(clone ? { clone } : {}) },
            async (_sandbox, instance) => {
              // Ready is before the setup scripts, which are the point of baking: wait for them.
              ctx.say("  waiting for the setup scripts")
              const deadline = Date.now() + SETUP_SECONDS * 1000
              for (;;) {
                const waited = await instance.exec(`for _ in $(seq 1 100); do [ -e ${SETUP_DONE} ] && { echo done; cat /var/lib/sbx/setup-status 2>/dev/null; exit 0; }; sleep 0.2; done`, { timeoutSeconds: 60 })
                if (waited.stdout.startsWith("done")) {
                  const code = waited.stdout.trim().split("\n")[1]?.split(" ")[0]
                  if (code !== undefined && code !== "0") {
                    const log = await instance.exec("tail -n 40 /var/log/sbx-setup.log")
                    for (const line of log.stdout.trimEnd().split("\n")) ctx.say(`  ${line}`)
                    throw new Error(`no image was made: a setup script failed (exit ${code}), and an image would start every sandbox from that. The end of its log is above`)
                  }
                  setupRan = code === "0"
                  ctx.say(setupRan ? "  the setup scripts succeeded" : "  no setup script applies: the image has the repo and nothing run in it")
                  break
                }
                if (waited.code !== 0) throw new Error(`no image was made: the sandbox stopped while its setup ran${waited.stderr.trim() ? ` (${waited.stderr.trim().split("\n").pop()})` : ""}`)
                if (Date.now() > deadline) throw new Error(`no image was made: the setup scripts were still running after ${SETUP_SECONDS / 3600} hours`)
              }
              ctx.say("  stopping it, and taking out what is one sandbox's own")
              // Unlike a sleep, this may not half-work: what was not taken out would be in every
              // sandbox made from the image.
              const cleaned = await instance.exec(`[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh >/dev/null 2>&1; ${CLEAN} && rm -rf /run/sbx/*`, { timeoutSeconds: 1500 })
              if (cleaned.code !== 0 || !cleaned.stdout.trimEnd().endsWith("baked")) {
                throw new Error(`no image was made: the sandbox could not be cleaned for it (${(cleaned.stdout + cleaned.stderr).trim().split("\n").slice(-3).join("; ") || `exit ${cleaned.code}`})`)
              }
            },
          )
          const made: BuiltImage = {
            image: prebuiltId(ctx.provider.name, taken.snapshot, spec),
            provider: ctx.provider.name,
            base: spec.base,
            layers: layers(spec),
            repo: taken.repo,
            branch: taken.branch,
            repos: taken.repos,
            seconds: Math.round((Date.now() - t0) / 1000),
          }
          ctx.say(`baked in ${made.seconds}s: ${made.base} + ${made.layers.join(", ")}${made.repo ? `, with ${made.repo}${made.branch ? ` (${made.branch})` : ""}` : ""}${made.repos?.length ? ` and ${made.repos.join(", ")} next to it` : ""}${setupRan ? `${made.repo ? " and" : ", with"} what the setup scripts made` : ""}`)
          if (given.length) ctx.say(`it is made for ${given.length === 1 ? "that repo" : "those repos"}: a sandbox that should start with ${given.length === 1 ? "it" : "them"} there is made with \`sbx up NAME ${given.map((r) => `--repo ${r}`).join(" ")} ${ctx.profile.flags}\``)
          report(ctx, made, values.json === true)
        },
      },
      {
        name: "image rm",
        summary: "delete an image `sbx image bake` made; sandboxes made from it keep working",
        positionals: "ID",
        positionalsAbout: { ID: "the image's id, whole, as `sbx image bake` printed it" },
        remote: true,
        takesProvider: true,
        output: { type: "object", properties: { image: { type: "string", description: "the image's id, as given" }, removed: { type: "boolean", description: "true" } }, required: ["image", "removed"] },
        options: { json: { type: "boolean", description: "print what was deleted as JSON" } },
        run: async (ctx, { values, positionals }) => {
          if (positionals.length !== 1) throw new Error("usage: sbx image rm ID [--json]")
          const gone = readPrebuilt(positionals[0]!)
          if (gone.provider !== ctx.provider.name) throw new Error(`that image is the ${gone.provider} provider's, not ${ctx.provider.name}'s: add --provider ${gone.provider}`)
          if (gone.text === prebuilt?.text) throw new Error(`new sandboxes of ${ctx.profile.name} start from that image: give image.prebuilt another first, or \`sbx profile set ${ctx.profile.name} image.prebuilt ''\``)
          await ctx.deleteImage(gone.id)
          ctx.say(`deleted ${gone.text}`)
          if (values.json === true) console.log(JSON.stringify({ image: gone.text, removed: true }, null, 2))
        },
      },
    ],
  }
}
