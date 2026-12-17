/**
 * The marks of plugins and providers (src/control/marks.ts, the same ones the dashboard shows),
 * loaded as images the stage can draw at any size, mono ones tinted for a dark stage.
 */

import type { AssetBundle, MarkInfo } from "./bundle.ts"

export type { AssetBundle, MarkInfo }

export interface Assets {
  readonly mark: (key: string) => MarkInfo | undefined
  /** The mark of a plugin, by its id (egress-api.example.com is an egress rule). */
  readonly keyOf: (pluginId: string) => string
  /** The mark drawn `px` device pixels wide, or undefined while it isn't loaded. */
  readonly image: (key: string, px: number) => CanvasImageSource | undefined
  /** A PNG mark fills its square (an app icon); an SVG one sits on a chip. */
  readonly fullBleed: (key: string) => boolean
}

const TINT = "#e7e7ea"

export const loadAssets = async (bundle: AssetBundle): Promise<Assets> => {
  const images = new Map<string, HTMLImageElement>()
  await Promise.all(
    Object.entries(bundle.files).map(
      ([path, content]) =>
        new Promise<void>((resolve) => {
          const img = new Image()
          img.onload = () => {
            images.set(path, img)
            resolve()
          }
          img.onerror = () => resolve()
          img.src = content.startsWith("data:") ? content : `data:image/svg+xml;charset=utf-8,${encodeURIComponent(content)}`
        }),
    ),
  )

  const keyOf = (pluginId: string): string => {
    if (bundle.marks[pluginId]) return pluginId
    const underscored = pluginId.replaceAll("-", "_")
    if (bundle.marks[underscored]) return underscored
    if (pluginId.startsWith("egress-")) return "egress"
    return "sandbox"
  }
  const mark = (key: string) => bundle.marks[key]

  const cache = new Map<string, HTMLCanvasElement>()
  const image = (key: string, px: number): CanvasImageSource | undefined => {
    const info = mark(key)
    if (!info) return undefined
    const img = images.get(info.asset)
    if (!img) return undefined
    const size = Math.max(8, Math.round(px))
    const id = `${key}@${size}`
    const hit = cache.get(id)
    if (hit) return hit
    const canvas = document.createElement("canvas")
    // Draw at a size of its own, keeping the mark's shape inside the square.
    const ratio = img.naturalWidth && img.naturalHeight ? img.naturalWidth / img.naturalHeight : 1
    canvas.width = size
    canvas.height = size
    const ctx = canvas.getContext("2d")!
    const w = ratio >= 1 ? size : size * ratio
    const h = ratio >= 1 ? size / ratio : size
    ctx.imageSmoothingQuality = "high"
    ctx.drawImage(img, (size - w) / 2, (size - h) / 2, w, h)
    if (info.mono) {
      ctx.globalCompositeOperation = "source-in"
      ctx.fillStyle = TINT
      ctx.fillRect(0, 0, size, size)
    }
    cache.set(id, canvas)
    return canvas
  }
  const fullBleed = (key: string) => mark(key)?.asset.startsWith("marks/") === true
  return { mark, keyOf, image, fullBleed }
}
