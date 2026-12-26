/**
 * An answer that is sent as a command goes (`/v1/run`), when its reader is slower than the command.
 *
 * The command is never held back for a reader: it runs to its end whether or not someone reads, and
 * whoever reads on later still gets all of it, in order. What waits for them is kept in memory up
 * to MOST_IN_MEMORY, and past that in files that have no name any more (so nothing is left behind,
 * however this process ends). Where there is no disk to use, or it is nearly full, the rest waits
 * in memory.
 */
import { randomBytes } from "node:crypto"
import { closeSync, mkdirSync, openSync, readSync, statfsSync, unlinkSync, writeSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { STATE_DIR } from "../core/host.ts"

export const MOST_IN_MEMORY = 4 << 20
/** One file: when all of it was read it is closed, which gives its space back. */
const FILE_BYTES = 64 << 20
/** How much of the disk is left alone: the control plane's own state may be on it. */
const LEFT_FREE = 2 * 1024 ** 3
/** What is read from a file at once, and handed over before the reader has to take some. */
const PIECE = 256 << 10
/** Linux's number for a filesystem in memory: a file there would save nothing. */
const TMPFS = 0x01021994

interface Kept {
  readonly fd: number
  written: number
  read: number
}

/** A new file without a name, in the first of `places` that is on a disk with room. Null: there is none. */
const nameless = (places: ReadonlyArray<string>): Kept | null => {
  for (const place of places) {
    try {
      mkdirSync(place, { recursive: true, mode: 0o700 })
      const disk = statfsSync(place)
      if (disk.type === TMPFS || disk.bavail * disk.bsize < LEFT_FREE + FILE_BYTES) continue
      const path = join(place, `sbx-waiting-${process.pid}-${randomBytes(6).toString("hex")}`)
      const fd = openSync(path, "wx+", 0o600)
      try {
        unlinkSync(path)
      } catch (cause) {
        closeSync(fd)
        throw cause
      }
      return { fd, written: 0, read: 0 }
    } catch {
      // The next one, or memory.
    }
  }
  return null
}

/** What `source` is given in place of a stream's own controller. */
export interface Answer {
  /** Throws when the reader is gone. */
  readonly enqueue: (chunk: Uint8Array) => void
  /** No more comes: the stream ends once what waits was read. */
  readonly close: () => void
}

/** A stream like `new ReadableStream(source)`, whose reader may be behind by more than fits in memory. */
export const waitingOutput = (
  source: { readonly start: (answer: Answer) => void; readonly cancel: () => void },
  options: { readonly signal?: AbortSignal; readonly inMemory?: number; readonly places?: ReadonlyArray<string> } = {},
): ReadableStream<Uint8Array> => {
  const most = options.inMemory ?? MOST_IN_MEMORY
  const places = options.places ?? [tmpdir(), STATE_DIR]
  // In the order it was printed. Only the last one may be a file that is still written to.
  const waiting: (Uint8Array | Kept)[] = []
  let inMemory = 0
  let noDisk = false
  let ended = false
  let over = false
  let reader: ReadableStreamDefaultController<Uint8Array>

  const drop = () => {
    over = true
    for (const one of waiting.splice(0)) if (!(one instanceof Uint8Array)) closeSync(one.fd)
    options.signal?.removeEventListener("abort", drop)
  }

  const toFile = (chunk: Uint8Array): boolean => {
    if (noDisk) return false
    const last = waiting.at(-1)
    let file = last && !(last instanceof Uint8Array) && last.written < FILE_BYTES ? last : null
    if (!file) {
      file = nameless(places)
      if (!file) {
        noDisk = true
        return false
      }
      waiting.push(file)
    }
    try {
      for (let at = 0; at < chunk.byteLength; ) at += writeSync(file.fd, chunk, at, chunk.byteLength - at, file.written + at)
    } catch {
      // The disk is full, say. What was written of this piece is not counted, and it waits in memory.
      noDisk = true
      return false
    }
    file.written += chunk.byteLength
    return true
  }

  const keep = (chunk: Uint8Array) => {
    const last = waiting.at(-1)
    if (((last && !(last instanceof Uint8Array)) || inMemory + chunk.byteLength > most) && toFile(chunk)) return
    waiting.push(chunk)
    inMemory += chunk.byteLength
  }

  /** The next piece for the reader. */
  const next = (): Uint8Array | undefined => {
    for (;;) {
      const first = waiting[0]
      if (!first) return undefined
      if (first instanceof Uint8Array) {
        waiting.shift()
        inMemory -= first.byteLength
        return first
      }
      const size = Math.min(PIECE, first.written - first.read)
      if (size > 0) {
        const piece = new Uint8Array(size)
        const got = readSync(first.fd, piece, 0, size, first.read)
        if (got <= 0) throw new Error("what waited for the reader can't be read back")
        first.read += got
        return got === size ? piece : piece.subarray(0, got)
      }
      waiting.shift()
      closeSync(first.fd)
    }
  }

  const hand = () => {
    if (over) return
    try {
      while ((reader.desiredSize ?? 0) > 0) {
        const piece = next()
        if (!piece) break
        reader.enqueue(piece)
      }
    } catch (cause) {
      drop()
      try {
        reader.error(cause)
      } catch {
        // Already gone.
      }
      return
    }
    if (ended && !waiting.length) {
      drop()
      reader.close()
    }
  }

  return new ReadableStream<Uint8Array>(
    {
      start(controller) {
        reader = controller
        if (options.signal?.aborted) drop()
        else options.signal?.addEventListener("abort", drop, { once: true })
        source.start({
          enqueue: (chunk) => {
            if (over || ended) throw new Error("nobody reads this any more")
            keep(chunk)
            hand()
          },
          close: () => {
            ended = true
            hand()
          },
        })
      },
      pull: hand,
      cancel() {
        drop()
        source.cancel()
      },
    },
    new ByteLengthQueuingStrategy({ highWaterMark: PIECE }),
  )
}
