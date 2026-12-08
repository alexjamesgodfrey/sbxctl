/**
 * The id of an image built ahead of time, as `sbx image build` and `sbx image bake` print it and
 * `[image] prebuilt` holds it. It says three things: the provider that holds the image, what the
 * image contains, and what that provider calls it:
 *
 *   modal/9c1f0a.4be2d1.77aa03/im-01JXYZ
 *
 * What it contains is a short hash of the base image and one of each layer's commands. So any
 * machine that is given the id can tell which of a profile's layers the image lacks, without
 * asking anything and without a record kept anywhere else: a team shares the id in its config.
 * The last part is the provider's own and is never read here: it may contain slashes and colons.
 */
import { createHash } from "node:crypto"
import { orderedSteps } from "../../core/image.ts"
import type { ImageSpec, ImageStep } from "../../core/plugin.ts"

const short = (text: string) => createHash("sha256").update(text).digest("hex").slice(0, 6)
/** What stands for a base image in an id. */
const baseMark = (base: string) => short(`FROM ${base}`)
/** What stands for a layer: its commands, so a layer that changed counts as one the image lacks. */
const layerMark = (step: ImageStep) => short(step.commands.join("\n"))

export interface Prebuilt {
  /** The id as sbx prints and takes it. */
  readonly text: string
  /** The name of the provider that holds it. */
  readonly provider: string
  /** What that provider calls it. */
  readonly id: string
  /** The base it was built on and the layers it contains, as marks. */
  readonly base: string
  readonly layers: ReadonlySet<string>
}

/** The id for an image `provider` built from all of `spec` and calls `id`. */
export const prebuiltId = (provider: string, id: string, spec: ImageSpec): string =>
  `${provider}/${[baseMark(spec.base), ...orderedSteps(spec).map(layerMark)].join(".")}/${id}`

/** Read an id made by `prebuiltId`. Throws, saying what to give, for anything else. */
export const readPrebuilt = (text: string): Prebuilt => {
  const match = /^([a-z][a-z0-9-]*)\/([0-9a-f]{6}(?:\.[0-9a-f]{6})*)\/(\S+)$/.exec(text.trim())
  if (!match) {
    throw new Error(`${JSON.stringify(text)} is not an image id of sbx's: it takes the id that \`sbx image build\` or \`sbx image bake\` printed, whole, which also says what the image contains`)
  }
  const [base, ...layers] = match[2]!.split(".")
  return { text: text.trim(), provider: match[1]!, id: match[3]!, base: base!, layers: new Set(layers) }
}

/**
 * A prebuilt image against what a profile's image is made of now: the layers it lacks, in the
 * order they would be applied. `otherBase`: it was built on another base image, so nothing can
 * be said about its layers and nothing can be added to make it the profile's image.
 */
export const lacking = (prebuilt: Prebuilt, spec: ImageSpec): { readonly otherBase: boolean; readonly missing: ReadonlyArray<ImageStep> } => ({
  otherBase: prebuilt.base !== baseMark(spec.base),
  missing: orderedSteps(spec).filter((step) => !prebuilt.layers.has(layerMark(step))),
})

export interface Overlay {
  /** The id as `sbx image bake --overlay` prints it and `[image]` / `sbx up --overlay` take it. */
  readonly text: string
  /** The provider that holds it (e.g. "nitro"). */
  readonly provider: string
  /** Provider-specific snapshot/overlay id. */
  readonly id: string
}

/** Format an async overlay archive id as `<provider>/overlay/<id>`. */
export const overlayId = (provider: string, id: string): string => `${provider}/overlay/${id}`

/** Parse an id made by `overlayId`. Throws, saying what to give, for anything else. */
export const readOverlay = (text: string): Overlay => {
  const match = /^([a-z][a-z0-9-]*)\/overlay\/(\S+)$/.exec(text.trim())
  if (!match) {
    throw new Error(`${JSON.stringify(text)} is not an overlay id of sbx's: it takes the id that \`sbx image bake --overlay\` printed (e.g. "nitro/overlay/...")`)
  }
  return { text: text.trim(), provider: match[1]!, id: match[2]! }
}
