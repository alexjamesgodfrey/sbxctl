/**
 * A person's own provider secrets, moved to another name (`sbx team merge`): what the old name kept
 * becomes the new one's, in each place a profile keeps sandbox secrets.
 *
 * A person's own are those under `p.<account>.` and each a plugin gives every person (their GitHub
 * token, `sbx-github-<account>`). A plugin's person secret also names its person in its keys
 * (`SBX_GH_TOKEN_<ACCOUNT>`), and those are renamed with it, so that the edge finds them under the
 * new name. Where the new name already keeps one, that one is kept: it is the newer. The old copy
 * is taken away once the new one is there. A secret's value is never said. Running it again finds
 * nothing left to move.
 *
 * Where: the one store of sandbox secrets when the profile has it ([sandbox_secrets] store), else
 * each of its providers. A provider that can't list what it keeps (exe's vault) is asked by name
 * about the old name's secrets that are known: the plugins' person secrets, and the `p.` ones the
 * other places, the profile's settings and the caller know of.
 */
import { Effect } from "effect"
import type { Root } from "./config.ts"
import { providersOf } from "./config.ts"
import type { Engine } from "./engine.ts"
import { ownSecret } from "./plugin.ts"
import { fail, SbxError, type SandboxProviderShape } from "./provider.ts"
import { account } from "./shared.ts"
import { envName, personSecret } from "../plugins/github/index.ts"

/** One place secrets are kept, as the merge reaches it. */
export interface SecretPlace {
  /** Every secret it keeps; left out by one that can't say. */
  readonly list?: () => Promise<ReadonlyArray<string>>
  readonly has: (name: string) => Promise<boolean>
  readonly read: (name: string) => Promise<Readonly<Record<string, string>>>
  readonly put: (name: string, values: Readonly<Record<string, string>>) => Promise<void>
  /** Left out by one that can't take a secret away: the old copy then stays. */
  readonly remove?: (name: string) => Promise<boolean>
}

export interface MergeSecretsInput {
  /** The old name's account, and the new one's (`account()` of each person). */
  readonly from: string
  readonly to: string
  /** Each place, for as long as `use` runs (a provider is reached only while it is open). */
  readonly places: ReadonlyArray<{ readonly name: string; readonly within: <A>(use: (place: SecretPlace) => Promise<A>) => Promise<A> }>
  /** The secret each plugin gives a person, by their account. */
  readonly personSecrets: ReadonlyArray<(account: string) => string>
  /** More of the old name's secrets to ask a place that can't list about (`p.<from>.NAME`). */
  readonly known?: ReadonlyArray<string>
  readonly dryRun: boolean
}

export interface MergedSecret {
  /** The old name's secret, and what it is called now. */
  readonly name: string
  readonly to: string
  readonly place: string
  /**
   * "moved": the new name has it now; "kept theirs": the new name had one already, which is kept;
   * "left": the new name has it, and the old copy stays where it is (the place can't take a secret
   * away); "failed": nothing changed (see `error`). With dryRun, what would be.
   */
  readonly action: "moved" | "kept theirs" | "left" | "failed" | "would move" | "would keep theirs" | "would leave"
  /** The old copy was taken away (with dryRun: would be). */
  readonly removed: boolean
  readonly error?: string
}

export interface MergeSecretsReport {
  readonly dryRun: boolean
  readonly secrets: ReadonlyArray<MergedSecret>
  /** "OLD -> NEW (place)", for each moved (or that would be). */
  readonly moved: ReadonlyArray<string>
  /** "OLD (place)", where the new name's own was kept. */
  readonly keptTheirs: ReadonlyArray<string>
  /** "OLD (place)", whose old copy stays: the place can't take a secret away. */
  readonly left: ReadonlyArray<string>
  readonly failed: ReadonlyArray<{ readonly name: string; readonly place: string; readonly error: string }>
  /** What could not be looked at: a place that can't list, for the old name's secrets it was not asked about by name. */
  readonly unchecked: ReadonlyArray<string>
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 300)

/** The new name of one of the old name's secrets, and whether a plugin made it (its keys then name the person); null when it is not theirs. */
const renamed = (name: string, from: string, to: string, personSecrets: MergeSecretsInput["personSecrets"]): { readonly to: string; readonly plugin: boolean } | null => {
  if (name.startsWith(ownSecret(from, "")) && name.length > ownSecret(from, "").length) return { to: ownSecret(to, name.slice(ownSecret(from, "").length)), plugin: false }
  for (const of of personSecrets) if (of(from) === name) return { to: of(to), plugin: true }
  return null
}

/** A plugin's person secret's keys, for the new person: `SBX_GH_TOKEN_<FROM>` becomes `SBX_GH_TOKEN_<TO>`. */
export const keysFor = (values: Readonly<Record<string, string>>, from: string, to: string): Record<string, string> => {
  const suffix = `_${envName(from)}`
  return Object.fromEntries(Object.entries(values).map(([key, value]) => [key.endsWith(suffix) ? `${key.slice(0, -suffix.length)}_${envName(to)}` : key, value]))
}

/** Move the old name's secrets to the new one, in each place. */
export const mergeSecrets = async (input: MergeSecretsInput): Promise<MergeSecretsReport> => {
  const { from, to, dryRun } = input
  const secrets: MergedSecret[] = []
  const unchecked: string[] = []
  if (from === to) return report(dryRun, secrets, unchecked)
  // Names of the old name's that a place that can't list is asked about: the plugins' own, and
  // every `p.` one known from elsewhere.
  const known = new Set([...input.personSecrets.map((of) => of(from)), ...(input.known ?? []).filter((name) => renamed(name, from, to, input.personSecrets))])
  const moveIn = async (placeName: string, place: SecretPlace, names: ReadonlyArray<string>) => {
    for (const name of names) {
      const target = renamed(name, from, to, input.personSecrets)
      if (!target) continue
      try {
        const theirs = await place.has(target.to)
        const removing = Boolean(place.remove)
        if (dryRun) {
          secrets.push({ name, to: target.to, place: placeName, action: theirs ? (removing ? "would keep theirs" : "would leave") : "would move", removed: removing })
          continue
        }
        if (!theirs) {
          const values = await place.read(name)
          if (!Object.keys(values).length) throw new Error(`${placeName}'s copy has no keys`)
          await place.put(target.to, target.plugin ? keysFor(values, from, to) : values)
          // The old copy goes only once the new one is there.
          if (!(await place.has(target.to))) throw new Error(`${target.to} is not there after it was written: the old copy is left`)
        }
        // False when it was gone already: either way it is not there now.
        if (removing) await place.remove!(name)
        secrets.push({ name, to: target.to, place: placeName, action: theirs ? (removing ? "kept theirs" : "left") : "moved", removed: removing })
      } catch (cause) {
        secrets.push({ name, to: target.to, place: placeName, action: "failed", removed: false, error: text(cause) })
      }
    }
  }
  // The places that can list first, so that what they find is asked of the ones that can't, which
  // are opened again afterwards.
  const unlisted: Array<MergeSecretsInput["places"][number]> = []
  for (const place of input.places) {
    await place.within(async (one) => {
      if (!one.list) {
        unlisted.push(place)
        return
      }
      const names = (await one.list()).filter((name) => renamed(name, from, to, input.personSecrets))
      for (const name of names) known.add(name)
      await moveIn(place.name, one, [...names].sort())
    })
  }
  for (const place of unlisted) {
    await place.within(async (one) => {
      const found: string[] = []
      for (const name of [...known].sort()) {
        try {
          if (await one.has(name)) found.push(name)
        } catch (cause) {
          secrets.push({ name, to: renamed(name, from, to, input.personSecrets)!.to, place: place.name, action: "failed", removed: false, error: text(cause) })
        }
      }
      unchecked.push(`${place.name}: can't list what it keeps, so only ${known.size ? [...known].sort().join(", ") : "nothing"} was looked for there; any other ${ownSecret(from, "")}* it keeps is left`)
      await moveIn(place.name, one, found)
    })
  }
  return report(dryRun, secrets, unchecked)
}

const report = (dryRun: boolean, secrets: MergedSecret[], unchecked: string[]): MergeSecretsReport => ({
  dryRun,
  secrets,
  moved: secrets.filter((one) => one.action === "moved" || one.action === "would move").map((one) => `${one.name} -> ${one.to} (${one.place})`),
  keptTheirs: secrets.filter((one) => one.action === "kept theirs" || one.action === "would keep theirs").map((one) => `${one.name} (${one.place})`),
  left: secrets.filter((one) => one.action === "left" || one.action === "would leave" || ((one.action === "moved" || one.action === "would move") && !one.removed)).map((one) => `${one.name} (${one.place})`),
  failed: secrets.filter((one) => one.action === "failed").map((one) => ({ name: one.name, place: one.place, error: one.error ?? "" })),
  unchecked,
})

/** Every `p.{person}.NAME` a configuration names, for one person: what a place that can't list is asked about. */
const namedIn = (value: unknown, person: string, into: Set<string>) => {
  if (typeof value === "string") {
    for (const match of value.matchAll(/p\.\{person\}\.([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)/g)) into.add(ownSecret(person, match[1]!))
  } else if (Array.isArray(value)) for (const one of value) namedIn(one, person, into)
  else if (typeof value === "object" && value !== null) for (const one of Object.values(value)) namedIn(one, person, into)
}

export interface MergeProfileSecretsDeps {
  readonly root: Root
  readonly profileName: string
  readonly runProvider: <A>(pName: string, use: (p: SandboxProviderShape) => Effect.Effect<A, SbxError>, on?: string) => Promise<A>
  readonly runEngine: <A>(pName: string, use: (e: Engine) => Effect.Effect<A, SbxError>, on?: string) => Promise<A>
  /** More of the old name's secrets known elsewhere (their own settings may name one). */
  readonly known?: ReadonlyArray<string>
}

export interface MergeProfileSecretsReport extends MergeSecretsReport {
  readonly profile: string
  /** Where they were looked for: "the one store (...)" or each provider. */
  readonly places: ReadonlyArray<string>
}

/** For one profile: move `from`'s own secrets to `to` (sbx names), where the profile keeps them. */
export const mergeProfileSecrets = async (deps: MergeProfileSecretsDeps, from: string, to: string, dryRun: boolean): Promise<MergeProfileSecretsReport> => {
  const { root, profileName } = deps
  const profile = root.profile(profileName)
  // A person's GitHub token is theirs even where the plugin is off now (one kept while it was on).
  const declared = await deps.runEngine(profileName, (e) => Effect.succeed([...(e.context.registry.personSecrets ?? [])])).catch(() => [])
  const personSecrets = [...new Set([...declared, personSecret])]
  const known = new Set(deps.known ?? [])
  namedIn(root.toml?.defaults, account(from), known)
  namedIn(root.toml?.profiles?.[profileName], account(from), known)
  const run = <B>(effect: Effect.Effect<B, SbxError>) => Effect.runPromise(effect)
  const store = profile.secretStore
  const places: MergeSecretsInput["places"] = store
    ? [
        {
          name: store.description,
          within: (use) =>
            use({
              list: store.list,
              has: store.has,
              read: async (name) => {
                const values = await store.read(name)
                if (!values) throw new Error(`${store.description} has no ${name}`)
                return values
              },
              put: store.put,
              remove: store.remove,
            }),
        },
      ]
    : providersOf(profile).map((def) => ({
        name: def.description,
        within: <A>(use: (place: SecretPlace) => Promise<A>) =>
          deps.runProvider(
            profileName,
            (provider) =>
              Effect.tryPromise({
                try: () =>
                  use({
                    ...(provider.listSecrets ? { list: () => run(provider.listSecrets!) } : {}),
                    has: (name) => run(provider.hasSecret(name)),
                    read: (name) => run(provider.readSecret(name)),
                    put: (name, values) => run(provider.putSecret(name, values)),
                    ...(provider.deleteSecret ? { remove: (name: string) => run(provider.deleteSecret!(name)) } : {}),
                  }),
                catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
              }),
            def.name,
          ),
      }))
  const done = await mergeSecrets({ from: account(from), to: account(to), places, personSecrets, known: [...known], dryRun })
  return { profile: profileName, places: places.map((one) => one.name), ...done }
}
