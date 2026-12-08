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
import { repoDirname, repoUrl } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { CommandContext, Finding, ImageSpec, ImageStep, ProfileContext, SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import clean from "./guest/clean.sh" with { type: "text" }
import { lacking, overlayId, prebuiltId, readOverlay, readPrebuilt, type Overlay } from "./id.ts"

export interface ImageOptions {
  /** A registry reference the sandbox image is built on, such as "ubuntu:24.04". Debian or Ubuntu
   * underneath: the plugins' layers install with apt. */
  readonly base?: string
  /** The id `sbx image build` or `sbx image bake` printed: new sandboxes start from that image. */
  readonly prebuilt?: string
  /** Default async overlay id (`sbx image bake --overlay`) extracted onto new sandboxes during boot. */
  readonly overlay?: string
  /** Per-repo async overlay ids (`[image.overlays] "owner/repo" = "nitro/overlay/..."`), overriding `overlay`. */
  readonly overlays?: Readonly<Record<string, string>>
}

/** What `sbx image build` and `sbx image bake` made. */
export interface BuiltImage {
  /** What to give `[image] prebuilt`. */
  readonly image: string
  readonly provider: string
  /** What it was built on, and the layers it contains, in order. */
  readonly base: string
  readonly layers: ReadonlyArray<string>
  /** For a baked image: the repo cloned in it, and the branch. */
  readonly repo?: string | null
  readonly branch?: string | null
  readonly seconds: number
}

/** What `sbx image bake --overlay` made. */
export interface BuiltOverlay {
  /** What to give `[image] overlay`, `[image.overlays]`, or `sbx up --overlay`. */
  readonly overlay: string
  readonly provider: string
  readonly repo: string | null
  readonly branch: string | null
  readonly paths?: ReadonlyArray<string>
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

const validateOverlayPath = (raw: string): string => {
  const clean = raw.trim().replace(/\/+$/, "")
  if (!/^\/[A-Za-z0-9._/@:+-]+(?:\/[A-Za-z0-9._/@:+-]+)*$/.test(clean) || clean.split("/").some((p) => p === "." || p === "..")) {
    throw new Error(`--path takes an absolute path in the sandbox (such as "/work"), not ${JSON.stringify(raw)}`)
  }
  return clean
}

export const image = (options: ImageOptions = {}): SandboxPlugin => {
  const base = options.base || undefined
  // What a Dockerfile's FROM takes, and nothing that could carry on past it.
  if (base !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._/:@-]*$/.test(base)) throw new Error(`base is a registry reference such as "ubuntu:24.04", not ${JSON.stringify(base)}`)
  const prebuilt = options.prebuilt ? readPrebuilt(options.prebuilt) : undefined
  const defaultOverlay = options.overlay ? readOverlay(options.overlay) : undefined
  const repoOverlays: Array<readonly [string, Overlay]> = Object.entries(options.overlays ?? {}).map(([repo, id]) => [repo, readOverlay(id)])

  const pickOverlay = (providerName: string, target?: { readonly repo?: string | null; readonly overlay?: string }): Overlay | undefined => {
    if (target?.overlay) {
      const explicit = readOverlay(target.overlay)
      if (explicit.provider !== providerName) {
        throw new Error(`the overlay ${explicit.text} is the ${explicit.provider} provider's, not ${providerName}`)
      }
      return explicit
    }
    if (target?.repo) {
      const normRepo = (raw: string) => repoUrl(raw).replace(/\/+$/, "").replace(/\.git$/i, "")
      const targetNorm = normRepo(target.repo)
      const targetDir = repoDirname(targetNorm)
      for (const [key, ov] of repoOverlays) {
        if (ov.provider !== providerName) continue
        if (key === target.repo || normRepo(key) === targetNorm || key === targetDir) return ov
      }
    }
    if (defaultOverlay && defaultOverlay.provider === providerName) return defaultOverlay
    return undefined
  }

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

  const reportOverlay = (ctx: CommandContext, made: BuiltOverlay, json: boolean) => {
    const inCode = /\.[cm]?[jt]s$/.test(ctx.profile.source ?? "")
    ctx.say(
      inCode
        ? `new sandboxes of ${ctx.profile.name} layer it on during boot once image() is given: image({ overlay: "${made.overlay}" })`
        : `new sandboxes layer it on during boot with \`sbx up NAME --overlay '${made.overlay}' ${ctx.profile.flags}\`, or set default: \`sbx profile set ${ctx.profile.name} image.overlay '${made.overlay}'\``,
    )
    console.log(json ? JSON.stringify(made, null, 2) : made.overlay)
  }

  return {
    id: "image",
    kind: "tool",

    image: () => (base ? [ownBaseLayer] : []),

    startFrom: (ctx, spec, target) => {
      const full = whole(spec)
      const chosenOverlay = pickOverlay(ctx.provider.name, target)
      // An image is used where it was made: a sandbox on another provider builds its own.
      if (!prebuilt || prebuilt.provider !== ctx.provider.name) {
        return chosenOverlay ? { ...full, overlay: chosenOverlay.id } : full
      }
      const { otherBase, missing } = lacking(prebuilt, full)
      if (otherBase) {
        throw new Error(
          `the image ${prebuilt.text} was built on another base image than this profile's (${full.base}), so its layers can't be told from the profile's. ` +
            `Make it again with ${bakeAgain(ctx)} or \`sbx image build ${ctx.profile.flags}\`, or take it out: \`sbx profile set ${ctx.profile.name} image.prebuilt ''\``,
        )
      }
      return { base: full.base, prebuilt: prebuilt.id, steps: missing, ...(chosenOverlay ? { overlay: chosenOverlay.id } : {}) }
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
      if (defaultOverlay || repoOverlays.length) {
        if (!ctx.provider.capabilities.has("overlays")) {
          findings.push({ level: "info", label: `image: the ${ctx.provider.name} provider does not support async overlays ("overlays")` })
        } else {
          if (defaultOverlay) {
            findings.push({
              level: "info",
              label:
                defaultOverlay.provider === ctx.provider.name
                  ? `image: default async overlay ${defaultOverlay.text}`
                  : `image: default overlay ${defaultOverlay.text} is for ${defaultOverlay.provider}, skipped on ${ctx.provider.name}`,
            })
          }
          for (const [repo, ov] of repoOverlays) {
            findings.push({
              level: "info",
              label:
                ov.provider === ctx.provider.name
                  ? `image: async overlay for ${repo}: ${ov.text}`
                  : `image: overlay ${ov.text} for ${repo} is for ${ov.provider}, skipped on ${ctx.provider.name}`,
            })
          }
        }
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
        : { steps: [{ kind: "boot", order: 61, name: "image", script: boot }] },

    commands: [
      {
        name: "image build",
        summary: "build the profile's sandbox image now, and print its id",
        remote: true,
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
        summary: "an image (or async overlay with --overlay) with the repo cloned and its setup run, for new sandboxes to start from; it makes a sandbox of its own for that, and removes it. Prints its id",
        remote: true,
        options: {
          repo: { type: "string", description: "the repo to clone in it, in place of the profile's own; with neither, the image has no repo" },
          branch: { type: "string", description: "the branch to bake it at" },
          overlay: { type: "boolean", description: "archive only the writable layer as an async overlay instead of a full image snapshot" },
          path: { type: "string", multiple: true, description: "with --overlay: only include these absolute paths in the overlay (repeatable, e.g. --path /work)" },
          json: { type: "boolean", description: "print what was baked as JSON" },
        },
        run: async (ctx, { values, positionals }) => {
          if (positionals.length) throw new Error("usage: sbx image bake [--repo URL] [--branch B] [--overlay [--path DIR]] [--json]")
          const asOverlay = values.overlay === true
          const rawPaths = Array.isArray(values.path) ? values.path.map(String) : []
          if (rawPaths.length && !asOverlay) throw new Error("--path can only be used with --overlay")
          const paths = rawPaths.map(validateOverlayPath)
          if (asOverlay && !ctx.provider.capabilities.has("overlays")) {
            throw new Error(`the ${ctx.provider.name} provider does not support async overlays ("overlays")`)
          }
          const t0 = Date.now()
          const spec = whole(ctx.imageSpec())
          ctx.say(`baking ${asOverlay ? "an async overlay" : "an image"} of profile ${ctx.profile.name} in a sandbox of its own, which is removed afterwards`)
          let setupRan = false
          const taken = await ctx.scratch(
            {
              image: spec,
              ...(typeof values.repo === "string" ? { repo: values.repo } : {}),
              ...(typeof values.branch === "string" ? { branch: values.branch } : {}),
              ...(asOverlay ? { overlay: true } : {}),
              ...(paths.length ? { overlayPaths: paths } : {}),
            },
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
                    throw new Error(`no ${asOverlay ? "overlay" : "image"} was made: a setup script failed (exit ${code}), and every sandbox made from it would start from that. The end of its log is above`)
                  }
                  setupRan = code === "0"
                  ctx.say(setupRan ? `  the setup scripts succeeded` : `  no setup script applies: the ${asOverlay ? "overlay" : "image"} has the repo and nothing run in it`)
                  break
                }
                if (waited.code !== 0) throw new Error(`no ${asOverlay ? "overlay" : "image"} was made: the sandbox stopped while its setup ran${waited.stderr.trim() ? ` (${waited.stderr.trim().split("\n").pop()})` : ""}`)
                if (Date.now() > deadline) throw new Error(`no ${asOverlay ? "overlay" : "image"} was made: the setup scripts were still running after ${SETUP_SECONDS / 3600} hours`)
              }
              ctx.say("  stopping it, and taking out what is one sandbox's own")
              // Unlike a sleep, this may not half-work: what was not taken out would be in every
              // sandbox made from it.
              const cleaned = await instance.exec(`[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh >/dev/null 2>&1; ${CLEAN} && rm -rf /run/sbx/*`, { timeoutSeconds: 1500 })
              if (cleaned.code !== 0 || !cleaned.stdout.trimEnd().endsWith("baked")) {
                throw new Error(`no ${asOverlay ? "overlay" : "image"} was made: the sandbox could not be cleaned for it (${(cleaned.stdout + cleaned.stderr).trim().split("\n").slice(-3).join("; ") || `exit ${cleaned.code}`})`)
              }
            },
          )
          if (asOverlay) {
            const made: BuiltOverlay = {
              overlay: overlayId(ctx.provider.name, taken.snapshot),
              provider: ctx.provider.name,
              repo: taken.repo,
              branch: taken.branch,
              ...(paths.length ? { paths } : {}),
              seconds: Math.round((Date.now() - t0) / 1000),
            }
            ctx.say(`baked overlay in ${made.seconds}s${made.repo ? `: ${made.repo}${made.branch ? ` (${made.branch})` : ""}` : ""}${paths.length ? ` (${paths.join(", ")})` : ""}${setupRan ? " + setup artifacts" : ""}`)
            reportOverlay(ctx, made, values.json === true)
            return
          }
          const made: BuiltImage = {
            image: prebuiltId(ctx.provider.name, taken.snapshot, spec),
            provider: ctx.provider.name,
            base: spec.base,
            layers: layers(spec),
            repo: taken.repo,
            branch: taken.branch,
            seconds: Math.round((Date.now() - t0) / 1000),
          }
          ctx.say(`baked in ${made.seconds}s: ${made.base} + ${made.layers.join(", ")}${made.repo ? `, with ${made.repo}${made.branch ? ` (${made.branch})` : ""}` : ""}${setupRan ? `${made.repo ? " and" : ", with"} what the setup scripts made` : ""}`)
          if (typeof values.repo === "string") ctx.say(`it is made for that repo: a sandbox that should start with it there is made with \`sbx up NAME --repo ${values.repo} ${ctx.profile.flags}\``)
          report(ctx, made, values.json === true)
        },
      },
    ],
  }
}
