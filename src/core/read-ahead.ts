/** Reading a list of things over a network a few at a time, for a loop that wants them one by one, in order. */

export interface Ahead {
  /** How many are read at once, the one whose turn it is among them. */
  readonly atOnce: number
  /** How much may be held or on its way at once, in the unit of `size`. One that is larger is read by itself. */
  readonly room: number
}

/**
 * What `read` answers for each item, in the items' order, as if each were read when the one before
 * it was done with. The first failure ends it, at the same item as then, and one that hangs holds
 * up only what comes after it. A read that failed beside others may have failed because of them (a
 * store that refuses so many at once), so it is not believed: from then on nothing more is read
 * ahead, and it is read again when its turn comes.
 */
export async function* readAhead<A, B>(items: ReadonlyArray<A>, read: (item: A) => Promise<B>, size: (item: A) => number, { atOnce, room }: Ahead): AsyncGenerator<B, void, undefined> {
  const ahead: Array<{ readonly size: number; readonly got: Promise<{ readonly value: B } | null> }> = []
  let next = 0
  let held = 0
  let oneByOne = items.length < 2
  for (let turn = 0; turn < items.length; turn++) {
    while (!oneByOne && next < items.length && ahead.length < atOnce) {
      const takes = size(items[next]!)
      if (ahead.length && held + takes > room) break
      held += takes
      ahead.push({
        size: takes,
        got: read(items[next++]!).then(
          (value) => ({ value }),
          () => ((oneByOne = true), null),
        ),
      })
    }
    const mine = ahead.shift()
    if (!mine) next = turn + 1
    const got = mine ? await mine.got : null
    yield got ? got.value : await read(items[turn]!)
    held -= mine?.size ?? 0
  }
}
