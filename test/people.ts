/** The people of a control plane, for the tests: `peopleOf({ ada: { admin: true }, bo: {} })`, each at example.com unless told. */
import { PEOPLE_KEY, type People, type Person } from "../src/core/people.ts"
import { DEFAULTS_KEY, storedKey } from "../src/core/stored-profiles.ts"
import { fileState } from "../src/state/file.ts"

export const AT = "2026-01-02T03:04:05.000Z"

export const peopleOf = (given: Readonly<Record<string, Partial<Person>>>, more: Partial<People> = {}): People => ({
  version: 1,
  people: Object.fromEntries(Object.entries(given).map(([name, one]) => [name, { admin: false, emails: [`${name}@example.com`], by: "ada", at: AT, ...one }])),
  removedEmails: {},
  ...more,
})

/** Them, put in the SQLite file a control plane keeps what is made on it in ([defaults.state] provider = "file"). */
export const keepPeople = async (path: string, people: People): Promise<void> => {
  await fileState({ path }).put(PEOPLE_KEY, JSON.stringify(people))
}

/** A profile made on that control plane, put there. */
export const keepProfile = async (path: string, name: string, sections: Record<string, unknown>, by = "ada"): Promise<void> => {
  await fileState({ path }).put(storedKey(name), JSON.stringify({ sections, by, at: AT }))
}

/** The team's settings of that control plane, put there. */
export const keepSettings = async (path: string, sections: Record<string, unknown>): Promise<void> => {
  await fileState({ path }).put(DEFAULTS_KEY, JSON.stringify({ sections, since: AT }))
}
