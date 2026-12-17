/** The marks the page draws, as the server sends them (view.ts, /assets.json) or the standalone page carries them. */

export interface MarkInfo {
  readonly name: string
  readonly asset: string
  readonly mono?: boolean
  readonly lightBackground?: boolean
}

export interface AssetBundle {
  readonly marks: Record<string, MarkInfo>
  /** By asset path: an SVG's text, or a PNG as a data URL. */
  readonly files: Record<string, string>
}
