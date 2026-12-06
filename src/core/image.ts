/**
 * Images: what a sandbox starts from. The base every image is built on, helpers for building
 * image specs, and the id `sbx image build` and `sbx image bake` print for an image that was
 * built ahead of time.
 */
import { createHash } from "node:crypto"
import type { ImageFile, ImageRef, ImageSpec, ImageStep } from "./plugin.ts"

/** What every image is built on unless a profile names another (`[sandbox] base_image`). */
export const BASE_IMAGE: ImageRef = { registry: "python:3.12-slim-bookworm" }

/** An image reference in words, for people. */
export const refText = (ref: ImageRef): string => ("registry" in ref ? ref.registry : ref.id)

const shq = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`

/** A layer that writes small text files into the image (providers have no local build context). */
export const fileStep = (id: string, order: number, files: ReadonlyArray<ImageFile>, then: ReadonlyArray<string> = []): ImageStep => ({
  id,
  order,
  commands: [
    ...files.map(
      (f) =>
        `RUN mkdir -p ${shq(f.path.slice(0, f.path.lastIndexOf("/")) || "/")} && echo ${Buffer.from(f.content).toString("base64")} | base64 -d > ${shq(f.path)}` +
        (f.mode ? ` && chmod ${f.mode} ${shq(f.path)}` : ""),
    ),
    ...then,
  ],
})

/** Steps in the order they are applied: by `order`, then by id, so the build cache is stable. */
export const orderedSteps = (spec: ImageSpec): ReadonlyArray<ImageStep> =>
  [...spec.steps].sort((a, b) => a.order - b.order || a.id.localeCompare(b.id))

// ---------------------------------------------------------------- prebuilt images
//
// An image that was built ahead of time is named by an id of sbx's own, which says three things:
// the provider that holds it, what it contains, and what that provider calls it:
//
//   modal/9c1f0a.4be2d1.77aa03/im-01JXYZ
//
// What it contains is a short hash of the base image and one of each layer's commands. So any
// machine that is given the id can tell which of a profile's layers the image lacks, without
// asking anything and without a record kept anywhere else: the id is what a profile's
// `[sandbox] prebuilt_image` holds, and that is where a team shares it. The last part is the
// provider's own and is never read here: it may contain anything, slashes and colons included.

const short = (text: string) => createHash("sha256").update(text).digest("hex").slice(0, 6)
/** What stands for a base image in a prebuilt image's id. */
const baseMark = (base: ImageRef) => short(`FROM ${refText(base)}`)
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

/** Read an id made by `prebuiltId`. Throws, saying what to do, for anything else. */
export const readPrebuilt = (text: string): Prebuilt => {
  const match = /^([a-z][a-z0-9-]*)\/([0-9a-f]{6}(?:\.[0-9a-f]{6})*)\/(\S+)$/.exec(text.trim())
  if (!match) {
    throw new Error(
      `${JSON.stringify(text)} is not an image id of sbx's: it takes the id that \`sbx image build\` or \`sbx image bake\` printed, whole, which also says what the image contains`,
    )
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
