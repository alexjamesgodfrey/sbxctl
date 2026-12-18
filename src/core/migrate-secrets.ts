/**
 * `sbx secret migrate`: a profile's sandbox secrets, moved from where each of its providers kept a
 * copy into the one store (`[sandbox_secrets] store`, secrets/store.ts), and the copies taken away.
 *
 * Only what is sbx's moves: a secret the profile's sandboxes are given (its spec names it: the
 * edge's CA, GitHub's token, a header rule's), and a person's own (`p.<person>.NAME`, a person's
 * GitHub token). Anything else a provider keeps (another app's Modal secrets) is left as it is. One
 * the store already has keeps the store's value (it is newer: a token kept since the store was
 * turned on), and its copies are still taken away. Running it again finds nothing left to move.
 */

/** What a provider kept, as `sbx secret migrate` reaches it. */
export interface ProviderCopies {
  /** Every secret it keeps; left out by one that can't say. */
  readonly list?: () => Promise<ReadonlyArray<string>>
  readonly read: (name: string) => Promise<Readonly<Record<string, string>>>
  /** Left out by one that can't take a secret away. */
  readonly remove?: (name: string) => Promise<boolean>
}

export interface MigrateProvider {
  readonly name: string
  /** Its copies, for as long as `use` runs (a provider is reached only while it is open). */
  readonly within: <A>(use: (copies: ProviderCopies) => Promise<A>) => Promise<A>
}

export interface MigrateInput {
  readonly store: {
    readonly description: string
    readonly has: (name: string) => Promise<boolean>
    readonly read: (name: string) => Promise<Readonly<Record<string, string>> | null>
    readonly forget?: (name: string) => void
    readonly put: (name: string, values: Readonly<Record<string, string>>) => Promise<void>
  }
  readonly providers: ReadonlyArray<MigrateProvider>
  /** Whose a secret is when it is sbx's ("team" or "person"); null: not sbx's, left alone. */
  readonly whose: (name: string) => "team" | "person" | null
  /**
   * A copy that is not to go into the store as it is (a person's GitHub token that is not a
   * fine-grained one): why, or null. Only asked of the names it `applies` to, whose copies are
   * then read even with `dryRun`.
   */
  readonly drop?: { readonly applies: (name: string) => boolean; readonly why: (name: string, values: Readonly<Record<string, string>>) => string | null }
  readonly dryRun: boolean
  /** Copy into the store, and leave every provider's copy where it is (while another profile on
   * the same provider still reads them). */
  readonly keepCopies?: boolean
}

export interface MigratedSecret {
  readonly name: string
  readonly whose: "team" | "person"
  /** "moved": copied into the store; "in store": the store had it already; "failed": left where it
   * was (see `error`). With --dry-run, what would be. */
  readonly action: "moved" | "in store" | "dropped" | "would move" | "would keep the store's" | "would drop" | "failed"
  /** The providers that kept a copy. */
  readonly providers: ReadonlyArray<string>
  /** The ones whose copy was taken away (with --dry-run: would be). */
  readonly removed: ReadonlyArray<string>
  /** What went wrong with it, when something did: it is then left where it was. */
  readonly error?: string
  /** Why it was not put in the store ("dropped"): its copies are taken away all the same. */
  readonly reason?: string
}

export interface MigrateReport {
  readonly store: string
  readonly dryRun: boolean
  readonly keepCopies: boolean
  readonly secrets: ReadonlyArray<MigratedSecret>
  /** How many secrets the providers keep that this profile does not use, left as they are. */
  readonly leftAlone: number
  /** Their names (another profile on the same provider may use one: migrating it moves it). */
  readonly others: ReadonlyArray<string>
  /** Providers that can't list what they keep, so nothing of theirs was moved. */
  readonly unlisted: ReadonlyArray<string>
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

export const migrateSecrets = async (input: MigrateInput): Promise<MigrateReport> => {
  const byName = new Map<string, { whose: "team" | "person"; providers: string[]; removed: string[]; action?: MigratedSecret["action"]; error?: string; reason?: string }>()
  const unlisted: string[] = []
  const others = new Set<string>()
  // One provider at a time, each while it is open: the first that has a secret fills the store
  // (they hold the same, written together by `sbx secret set`), and every copy is taken away once
  // the store has it.
  for (const provider of input.providers) {
    await provider.within(async (copies) => {
      if (!copies.list) {
        unlisted.push(provider.name)
        return
      }
      for (const name of await copies.list()) {
        const whose = input.whose(name)
        if (whose === null) {
          others.add(name)
          continue
        }
        const one = byName.get(name) ?? { whose, providers: [], removed: [] }
        byName.set(name, one)
        one.providers.push(provider.name)
        if (one.error) continue
        try {
          const inStore = await input.store.has(name)
          const removing = Boolean(copies.remove) && !input.keepCopies
          let dropped: string | null = null
          if (!inStore && input.drop?.applies(name)) {
            dropped = input.drop.why(name, await copies.read(name))
            if (dropped) one.reason ??= dropped
          }
          if (input.dryRun) {
            one.action ??= dropped ? "would drop" : inStore ? "would keep the store's" : "would move"
            if (removing) one.removed.push(provider.name)
            continue
          }
          if (dropped) one.action ??= "dropped"
          else if (!inStore) {
            const values = await copies.read(name)
            if (!Object.keys(values).length) throw new Error(`${provider.name}'s copy has no keys`)
            await input.store.put(name, values)
            one.action ??= "moved"
          } else one.action ??= "in store"
          if (removing && copies.remove) {
            const kept = dropped ? null : await input.store.read(name)
            await copies.remove(name)
            // A store where the provider keeps its own (the same prefix): taking the copy away took
            // the store's. It is put back, and nothing more is taken away.
            input.store.forget?.(name)
            if (kept && !(await input.store.has(name))) {
              await input.store.put(name, kept)
              throw new Error(`the store and ${provider.name} keep ${name} in the same place (sandbox_secrets.prefix is where ${provider.name} keeps its own): it was put back, and no copy is taken away`)
            }
            one.removed.push(provider.name)
          }
        } catch (cause) {
          one.action = "failed"
          one.error = text(cause)
        }
      }
    })
  }
  const secrets = [...byName]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, one]): MigratedSecret => ({ name, whose: one.whose, action: one.action ?? "failed", providers: one.providers, removed: one.removed, ...(one.error ? { error: one.error } : {}), ...(one.reason ? { reason: one.reason } : {}) }))
  return { store: input.store.description, dryRun: input.dryRun, keepCopies: input.keepCopies === true, secrets, leftAlone: others.size, others: [...others].sort(), unlisted }
}
