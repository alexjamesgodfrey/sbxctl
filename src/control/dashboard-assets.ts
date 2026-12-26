/**
 * How the dashboard's page, its files and its data go over the line. The files are read once and
 * kept, each compressed at most once. The page names them under a hash of all of them, so a
 * browser keeps them for good, and after a deploy the page, which is never kept, names others.
 */
import { createHash } from "node:crypto"
import { promisify } from "node:util"
import { gzip, gzipSync } from "node:zlib"
import { asset, assetNames } from "./workspace.ts"

const ASSETS = "/dashboard/assets/"
/** Under this it goes in one packet either way. */
const SMALL = 1000
const gzipped = promisify(gzip) as (data: Uint8Array) => Promise<Uint8Array<ArrayBuffer>>

type Kept = { readonly body: Uint8Array<ArrayBuffer>; readonly headers: Headers; readonly etag: string; gzip?: Uint8Array<ArrayBuffer> | null }
let kept: Promise<{ readonly hash: string; readonly files: ReadonlyMap<string, Kept> }> | undefined
const shipped = () =>
  (kept ??= (async () => {
    const files = new Map<string, Kept>()
    const all = createHash("sha256")
    for (const name of assetNames) {
      const file = asset(name)
      const body = new Uint8Array(await file.arrayBuffer())
      const digest = createHash("sha256").update(body).digest("hex")
      all.update(`${name} ${digest}\n`)
      // Weak: the same file compressed or not, here or by a proxy in front, has the same one.
      files.set(name, { body, headers: file.headers, etag: `W/"${digest.slice(0, 16)}"` })
    }
    return { hash: all.digest("hex").slice(0, 16), files }
  })().catch((cause) => {
    kept = undefined
    throw cause
  }))

/** Where the page finds its files, as they are now. */
export const assetBase = async () => `${ASSETS}${(await shipped()).hash}/`

/** The file a path under /dashboard/assets/ is about, and the hash it was named under, if any. */
export const assetOf = (path: string): { readonly name: string; readonly hash?: string } => {
  const [, hash, name] = /^(?:([0-9a-f]{16})\/)?(.*)$/s.exec(path.slice(ASSETS.length))!
  return { name: name!, ...(hash ? { hash } : {}) }
}

/** Whether whoever asks says that it can unpack gzip. */
export const takesGzip = (request: Request) =>
  (request.headers.get("accept-encoding") ?? "").split(",").some((one) => {
    const [coding, ...params] = one.split(";").map((part) => part.trim().toLowerCase())
    return coding === "gzip" && !params.some((param) => /^q=0(\.0*)?$/.test(param))
  })

/** If-None-Match compares weakly: a proxy that compresses makes a strong tag a weak one. */
const has = (request: Request, etag: string) => {
  const tag = (value: string) => value.trim().replace(/^W\//, "")
  const asked = request.headers.get("if-none-match")
  return asked !== null && (asked.trim() === "*" || asked.split(",").some((one) => tag(one) === tag(etag)))
}

export const serveAsset = async (request: Request, { name, hash }: { readonly name: string; readonly hash?: string }) => {
  const now = await shipped()
  const file = now.files.get(name)
  if (!file) return new Response(null, { status: 404 })
  const headers = new Headers(file.headers)
  headers.set("etag", file.etag)
  headers.set("vary", "accept-encoding")
  // Under another version's hash (a page from before a deploy, or from a newer server) it is
  // today's file, which must not be kept under that name.
  if (hash === now.hash) headers.set("cache-control", "private, max-age=31536000, immutable")
  if (has(request, file.etag)) return new Response(null, { status: 304, headers })
  if (file.gzip === undefined) {
    const text = file.body.length >= SMALL && !/^(image\/png|font\/)/.test(headers.get("content-type") ?? "")
    file.gzip = text ? gzipSync(file.body, { level: 9 }) : null
  }
  if (!file.gzip || !takesGzip(request)) return new Response(file.body, { headers })
  headers.set("content-encoding", "gzip")
  return new Response(file.gzip, { headers })
}

/**
 * The same answer, compressed when asked for so (on another thread than the server's one). Only for
 * what the dashboard's page alone reads, whole, with nothing secret in it: a secret next to text
 * that a caller chose can be guessed from the size of the two compressed (BREACH). Never for what a
 * sandbox or `sbx` calls.
 */
export const compressed = async (request: Request, response: Response) => {
  if (response.status !== 200) return response
  response.headers.append("vary", "accept-encoding")
  if (!takesGzip(request)) return response
  const body = new Uint8Array(await response.arrayBuffer())
  if (body.length < SMALL) return new Response(body, response)
  const headers = new Headers(response.headers)
  headers.set("content-encoding", "gzip")
  return new Response(await gzipped(body), { headers })
}
