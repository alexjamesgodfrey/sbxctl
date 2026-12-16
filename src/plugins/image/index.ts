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
import type { CommandContext, Finding, ImageSpec, ImageStep, ProfileContext, SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import clean from "./guest/clean.sh" with { type: "text" }
import prefetch from "./guest/prefetch.sh" with { type: "text" }
import updateRepos from "./guest/update-repos.sh" with { type: "text" }
import { lacking, prebuiltId, readPrebuilt } from "./id.ts"

export interface ImageOptions {
  /** A registry reference the sandbox image is built on, such as "ubuntu:24.04". Debian or Ubuntu
   * underneath: the plugins' layers install with apt. */
  readonly base?: string
  /** The id `sbx image build` or `sbx image bake` printed: new sandboxes start from that image. */
  readonly prebuilt?: string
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

    guest: (ctx) =>
      ctx.sandbox.scratch
        ? {
            files: [{ path: CLEAN, content: clean, mode: "700" }],
            // After the setup scripts (post 10): what `sbx image bake` waits for.
            steps: [{ kind: "post", order: 99, name: "image", script: `mkdir -p ${SETUP_DONE.slice(0, SETUP_DONE.lastIndexOf("/"))} && touch ${SETUP_DONE}\n` }],
          }
        : {
            files: [{ path: "/run/sbx/image/update-repos.sh", content: updateRepos, mode: "644" }],
            steps: [
              { kind: "boot", order: 15, name: "image-prefetch", script: prefetch },
              { kind: "boot", order: 61, name: "image", script: boot },
            ],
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
          json: { type: "boolean", description: "print what was baked as JSON" },
        },
        run: async (ctx, { values, positionals }) => {
          if (positionals.length) throw new Error("usage: sbx image bake [--repo URL]... [--branch B] [--json]")
          const given = Array.isArray(values.repo) ? (values.repo as string[]) : typeof values.repo === "string" ? [values.repo] : []
          const t0 = Date.now()
          const spec = whole(ctx.imageSpec())
          ctx.say(`baking an image of profile ${ctx.profile.name} in a sandbox of its own, which is removed afterwards`)
          let setupRan = false
          const taken = await ctx.scratch(
            { image: spec, ...(given.length ? { repo: given[0]! } : {}), ...(given.length > 1 ? { repos: given.slice(1) } : {}), ...(typeof values.branch === "string" ? { branch: values.branch } : {}) },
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
    ],
  }
}
