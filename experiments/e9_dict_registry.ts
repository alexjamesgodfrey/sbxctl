// Throwaway probe: can a Modal Dict hold a small shared registry from the JS SDK? The SDK has no
// Dict class, only the raw RPCs. Checked: create by name, put, put-if-absent (a lock), get,
// list, pop, and how long each call takes.
// Run: MODAL_PROFILE=<profile> MODAL_ENVIRONMENT=<env> bun experiments/e9_dict_registry.ts
import { ModalClient } from "modal"

const client = new ModalClient()
const environment = process.env.MODAL_ENVIRONMENT ?? ""
const enc = (s: string) => new TextEncoder().encode(s)
const dec = (b: Uint8Array | undefined) => (b ? new TextDecoder().decode(b) : undefined)
const timed = async <A>(label: string, f: () => Promise<A>): Promise<A> => {
  const t0 = performance.now()
  const out = await f()
  console.log(`${label}: ${(performance.now() - t0).toFixed(0)} ms -> ${JSON.stringify(out, (_, v) => (v instanceof Uint8Array ? dec(v) : v))?.slice(0, 160)}`)
  return out
}
const cp = client.cpClient
try {
  const { dictId } = await timed("getOrCreate", () => cp.dictGetOrCreate({ deploymentName: "sbx-probe-registry", environmentName: environment, objectCreationType: 1, data: [] }))
  await timed("put a", () => cp.dictUpdate({ dictId, updates: [{ key: enc("sandbox/a"), value: enc(JSON.stringify({ name: "a", status: "asleep", version: 1 })) }], ifNotExists: false }))
  await timed("put-if-absent lock (free)", () => cp.dictUpdate({ dictId, updates: [{ key: enc("lock/a"), value: enc("alice") }], ifNotExists: true }))
  await timed("put-if-absent lock (held)", () => cp.dictUpdate({ dictId, updates: [{ key: enc("lock/a"), value: enc("bob") }], ifNotExists: true }))
  await timed("get lock", () => cp.dictGet({ dictId, key: enc("lock/a") }))
  await timed("get a", () => cp.dictGet({ dictId, key: enc("sandbox/a") }))
  await timed("get missing", () => cp.dictGet({ dictId, key: enc("sandbox/none") }))
  const t0 = performance.now()
  const entries: string[] = []
  for await (const entry of cp.dictContents({ dictId, keys: true, values: true })) entries.push(`${dec(entry.key)}=${dec(entry.value)}`)
  console.log(`contents: ${(performance.now() - t0).toFixed(0)} ms -> ${entries.join(" | ")}`)
  await timed("pop lock", () => cp.dictPop({ dictId, key: enc("lock/a") }))
  await timed("pop lock again", () => cp.dictPop({ dictId, key: enc("lock/a") }))
  await timed("len", () => cp.dictLen({ dictId }))
  await timed("delete dict", () => cp.dictDelete({ dictId }))
} finally {
  client.close()
}
