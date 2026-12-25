/**
 * What was printed, written out before the process ends. A pipe takes 64 KB at a time, and
 * `process.exit` drops whatever its reader has not made room for yet: a long `--json` document
 * reached `jq` cut off in the middle.
 */
const drained = (stream: NodeJS.WriteStream): Promise<void> =>
  new Promise((done) => {
    // A reader that has gone (`| head`) wants no more of it: that is not a failure of the command's.
    stream.once("error", () => done())
    stream.once("close", () => done())
    if (stream.destroyed || stream.writableEnded) return done()
    try {
      // Not the callback of a last write, nor `writableLength`: Bun says "written" before it is.
      stream.end(() => done())
    } catch {
      done()
    }
  })

/** End the process with this status, once its output is out. */
export const exitWith = async (code: number): Promise<never> => {
  await Promise.all([drained(process.stdout), drained(process.stderr)])
  process.exit(code)
}
