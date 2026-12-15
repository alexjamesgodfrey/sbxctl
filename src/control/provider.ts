/**
 * A profile's sandbox provider as a person's machine has it when the profile has a control plane
 * (`[control] url`): the same provider by name, with nothing of its credentials here.
 *
 * It cannot make, stop or snapshot anything: the control plane does that, as whole commands
 * (`sbx up`, `sbx sleep`), with the profile as it has it. What is left for this machine is its own
 * half of a sandbox that runs: a command in it (pairing an app), and a way in to one of its ports
 * (ssh). Both are asked of the control plane, which decides who may.
 *
 * A person's own secrets (their GitHub token) are kept through it too: the control plane stores
 * them with the provider, where only it reads them.
 */
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import { STATE_DIR } from "../core/host.ts"
import type { Capability, ExecResult } from "../core/plugin.ts"
import { SandboxProvider, SbxError, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../core/provider.ts"
import { connectRemote, controlUrl, documentRemote, readHandedProviderFacts, secretRemote, whoami } from "./client.ts"

/** Where a profile's control plane is. */
export interface Control {
  readonly url: string
}

/** What the control plane says of a provider of the profile: what its sandboxes can do. */
export interface ProviderFacts {
  readonly name: string
  readonly description: string
  readonly app: string
  readonly capabilities: ReadonlyArray<Capability>
  readonly lifetimeLimit: boolean
}

const FACTS_SECONDS = 3600

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))
const attempt = <A>(use: () => Promise<A>) => Effect.tryPromise({ try: use, catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: text(cause), cause })) })

export const providerFactsPath = (url: string, profile: string, provider: string) =>
  join(STATE_DIR, "control", `${createHash("sha256").update(`${url}\0${profile}\0${provider}`).digest("hex").slice(0, 16)}.provider.json`)

const writeAtomic = (filePath: string, content: string) => {
  mkdirSync(join(STATE_DIR, "control"), { recursive: true, mode: 0o700 })
  const tmp = `${filePath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`
  writeFileSync(tmp, content, { mode: 0o600 })
  renameSync(tmp, filePath)
}

/** Persist providerFacts embedded in GET /v1 or GET /v1/config so `controlProvider` skips `_provider` RPCs. */
export const cacheProviderFacts = (
  url: string,
  byProfile: Readonly<Record<string, Readonly<Record<string, ProviderFacts>>>> | undefined,
): void => {
  if (!byProfile || typeof byProfile !== "object") return
  const now = Date.now() / 1000
  try {
    for (const [profile, providers] of Object.entries(byProfile)) {
      if (!providers || typeof providers !== "object") continue
      for (const [provider, found] of Object.entries(providers)) {
        if (!found || typeof found.name !== "string" || !Array.isArray(found.capabilities)) continue
        writeAtomic(providerFactsPath(url, profile, provider), JSON.stringify({ at: now, facts: found }))
      }
    }
  } catch {
    // Best-effort cache write.
  }
}

/** What the provider is, as the control plane last said: asked again after an hour. */
const facts = async (url: string, profile: string, provider: string): Promise<ProviderFacts> => {
  const path = providerFactsPath(url, profile, provider)
  try {
    const kept = JSON.parse(readFileSync(path, "utf8")) as { at: number; facts: ProviderFacts }
    if (Date.now() / 1000 - kept.at < FACTS_SECONDS && kept.facts.name === provider) return kept.facts
  } catch {
    // Not kept yet.
  }
  const handed = readHandedProviderFacts(url, profile, provider)
  if (handed && handed.name === provider) {
    try {
      writeAtomic(path, JSON.stringify({ at: Date.now() / 1000, facts: handed }))
    } catch {
      // Best-effort cache write.
    }
    return handed
  }
  const found = await documentRemote<ProviderFacts>(url, { profile, argv: ["--provider", provider, "_provider"] })
  writeAtomic(path, JSON.stringify({ at: Date.now() / 1000, facts: found }))
  return found
}

/**
 * `inner`, the profile's provider as its config names it, reached through the control plane at
 * `control.url`. Nothing of `inner` is used but its name: its credentials are never read here.
 */
export const controlProvider = (inner: ProviderDefinition, control: Control, profile: string): ProviderDefinition => {
  const url = controlUrl(control.url)
  const theirs = (what: string) => Effect.fail(new SbxError({ message: `${what} is done by profile ${profile}'s control plane (${url}), not from this machine` }))

  const instance = (id: string): ProviderInstance => {
    const ask = <A>(request: Record<string, unknown>) => documentRemote<A>(url, { profile, argv: ["--provider", inner.name, "_instance"], stdin: JSON.stringify({ id, ...request }) })
    return {
      id,
      exec: (command, options) =>
        attempt(async (): Promise<ExecResult> => {
          const done = await ask<ExecResult>({ action: "exec", command, ...(options?.stdin !== undefined ? { stdin: options.stdin } : {}), ...(options?.timeoutSeconds ? { timeoutSeconds: options.timeoutSeconds } : {}) })
          options?.onStdout?.(done.stdout)
          return done
        }),
      alive: attempt(async () => (await ask<{ alive: boolean }>({ action: "alive" })).alive),
      snapshot: theirs("snapshotting a sandbox"),
      terminate: theirs("stopping a sandbox"),
      tunnelUrl: (port) => attempt(async () => (await ask<{ url: string }>({ action: "tunnel", port })).url),
      connectToken: (port, metadata) => attempt(() => connectRemote(url, { profile, provider: inner.name, instance: id, port, metadata })),
      // A sidecar holds what must not be read from a person's machine: the credentials themselves.
      sidecarExec: () => theirs("a command in a sandbox's sidecar"),
    }
  }

  const layer = Layer.effect(
    SandboxProvider,
    Effect.gen(function* () {
      const found = yield* attempt(() => facts(url, profile, inner.name))
      const service: SandboxProviderShape = {
        name: inner.name,
        description: `${found.description}, through its control plane`,
        app: found.app,
        capabilities: new Set(found.capabilities),
        lifetimeLimit: found.lifetimeLimit,
        check: attempt(() => whoami(url)).pipe(Effect.asVoid),
        create: () => theirs("making or waking a sandbox"),
        ...(found.capabilities.includes("images") ? { buildImage: () => theirs("building an image") } : {}),
        // The record says whether it runs; the control plane is asked when something is done with it.
        find: (id) => Effect.succeed(instance(id)),
        deleteSnapshot: () => theirs("deleting a snapshot"),
        exitSnapshot: () => theirs("reading what a sandbox left behind"),
        discardExitSnapshot: () => theirs("deleting a snapshot"),
        hasSecret: (name) => attempt(async () => (await secretRemote(url, { profile, provider: inner.name, action: "has", name })).has === true),
        putSecret: (name, values) => attempt(() => secretRemote(url, { profile, provider: inner.name, action: "put", name, values })).pipe(Effect.asVoid),
        deleteSecret: (name) =>
          attempt(async () => {
            try {
              return (await secretRemote(url, { profile, provider: inner.name, action: "rm", name })).removed === true
            } catch (cause) {
              // A control plane from before `secret rm` knows only "has" and "put".
              if (/"has" or "put"/.test(text(cause))) throw new SbxError({ message: `the control plane at ${url} runs an sbx that can't take a secret away yet: it has to be updated before \`secret rm\` works through it`, cause })
              throw cause
            }
          }),
        readSecret: () => theirs("reading a secret back"),
        identity: () => theirs("asking who a sidecar is"),
      }
      return service
    }),
  )
  // Its own commands stay: the ones that need its credentials are run by the control plane (`remote`).
  return { kind: "provider", name: inner.name, description: `${inner.description}, through ${url}`, credentials: `your sign-in at ${url} (\`sbx login\`)`, layer, ...(inner.commands ? { commands: inner.commands } : {}) }
}
