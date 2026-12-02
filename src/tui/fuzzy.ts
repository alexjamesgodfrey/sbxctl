/** The filter's matching: loose enough to type a few letters of a name, a profile or a repo. */

/** Are the letters of `word` in `text`, in that order, with anything between them? */
const within = (word: string, text: string) => {
  let found = 0
  for (const letter of text) if (letter === word[found]) found++
  return found === word.length
}

/** Every word of the query must be found in one of the texts. An empty query matches. */
export const matches = (query: string, texts: ReadonlyArray<string>) => {
  const lowered = texts.map((text) => text.toLowerCase())
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((word) => lowered.some((text) => within(word, text)))
}
