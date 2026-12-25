/** `work`, never twice at once: whoever asks while it runs waits for one more, which begins after they asked. */
export const oneAtATime = <A>(work: () => Promise<A>): (() => Promise<A>) => {
  let running: Promise<A> | undefined
  let next: Promise<A> | undefined
  const run = (): Promise<A> => {
    if (!running) return (running = work().finally(() => (running = undefined)))
    return (next ??= running
      .catch(() => {})
      .then(() => {
        next = undefined
        return run()
      }))
  }
  return run
}
