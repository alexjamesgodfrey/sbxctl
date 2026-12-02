/** Helpers for building image specs. */
import type { ImageFile, ImageSpec, ImageStep } from "./plugin.ts"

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
