/** Waiting no longer than so long: for what goes over a network, which can stop answering without ever failing. */

/** Milliseconds as people say them: "4s", "0.5s". */
const said = (ms: number) => `${Math.round(ms / 100) / 10}s`

/**
 * What `work` comes to, or a failure once `ms` have gone by, whether or not it takes notice of
 * the signal it is given. What it comes to after that is dropped.
 */
export const within = async <A>(ms: number, what: string, work: (signal: AbortSignal) => Promise<A>): Promise<A> => {
  const over = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const why = new Error(`${what} within ${said(ms)}`)
      reject(why)
      over.abort(why)
    }, ms)
  })
  try {
    return await Promise.race([work(over.signal), late])
  } finally {
    clearTimeout(timer)
  }
}
