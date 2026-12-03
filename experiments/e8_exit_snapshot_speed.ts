// Throwaway probe: how fast is a sandbox that starts from an exit snapshot, compared with one
// from an ordinary filesystem snapshot of the same sandbox? And does building a layer on the
// exit snapshot (to keep it without expiry) change that?
// Run: MODAL_PROFILE=<profile> MODAL_ENVIRONMENT=<env> bun experiments/e8_exit_snapshot_speed.ts [vm]
import { ModalClient, type Image, type Sandbox } from "modal"

const runtime = process.argv[2] === "vm" ? ("vm" as const) : undefined
const client = new ModalClient()
const app = await client.apps.fromName("sbx-probe", { createIfMissing: true })
const base = client.images.fromRegistry("node:24-bookworm-slim").dockerfileCommands(["RUN npm i -g typescript@5 eslint@9 prettier@3 >/dev/null 2>&1"])
const created: string[] = []
const WORK = "t0=$(date +%s%N); find /usr/local/lib/node_modules -type f | xargs cat | wc -c; tsc --version; echo \"read everything in $(( ($(date +%s%N) - t0) / 1000000 )) ms\""

const run = async (sb: Sandbox, command: string) => {
  const p = await sb.exec(["bash", "-c", command], { mode: "text", timeoutMs: 600_000 })
  const out = await p.stdout.readText()
  await p.wait()
  return out.trim().split("\n").pop()
}
const startFrom = async (label: string, image: Image) => {
  const t0 = Date.now()
  const sb = await client.sandboxes.create(app, image, { command: ["sleep", "600"], timeoutMs: 900_000, ...(runtime ? { runtime } : {}) })
  const first = await run(sb, "echo up")
  console.log(`${label}: answers after ${((Date.now() - t0) / 1000).toFixed(1)}s (${first}); ${await run(sb, WORK)}`)
  await sb.terminate()
}

try {
  console.log(`runtime ${runtime ?? "gvisor (default)"}`)
  const options = { timeoutMs: 600_000, experimentalOptions: { enable_exit_snapshot: true }, ...(runtime ? { runtime } : {}) }
  const sb = await client.sandboxes.create(app, base, { command: ["bash", "-c", "while [ ! -e /root/go ]; do sleep 0.5; done"], ...options })
  console.log(`first sandbox: ${await run(sb, WORK)}`)
  await run(sb, "head -c 200000000 /dev/urandom > /root/blob; echo written")
  const ordinary = await sb.snapshotFilesystem({ timeoutMs: 600_000, ttlMs: null })
  created.push(ordinary.imageId)
  await run(sb, "touch /root/go")
  await sb.wait()
  const exit = await (await client.sandboxes.fromId(sb.sandboxId)).experimentalGetExitSnapshot({ timeoutMs: 300_000 })
  created.push(exit.imageId)
  const t0 = Date.now()
  const pinned = await (await client.images.fromId(exit.imageId)).dockerfileCommands(["RUN true"]).build(app)
  created.push(pinned.imageId)
  console.log(`pinning took ${((Date.now() - t0) / 1000).toFixed(1)}s`)

  await startFrom("ordinary snapshot      ", await client.images.fromId(ordinary.imageId))
  await startFrom("exit snapshot          ", await client.images.fromId(exit.imageId))
  await startFrom("exit snapshot, pinned  ", await client.images.fromId(pinned.imageId))
  await startFrom("exit snapshot, again   ", await client.images.fromId(exit.imageId))
} finally {
  for (const id of created) await client.images.delete(id).catch((e) => console.log("could not delete", id, (e as Error).message))
  client.close()
}
