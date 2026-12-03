// Throwaway probe: can a sandbox put itself to sleep? Modal can snapshot a sandbox's filesystem
// when it exits (experimental option `enable_exit_snapshot`). Checked here, on the VM runtime with
// a sidecar and an egress policy as sbxctl uses them:
//   1. the main process exits by itself   -> is there a snapshot, and does it hold the files?
//   2. the sandbox is killed at its timeout -> is there one too?
//   3. can the snapshot be pinned by building a trivial layer on it (exit snapshots take no TTL)?
// Run: MODAL_PROFILE=<profile> MODAL_ENVIRONMENT=<env> bun experiments/e6_exit_snapshot.ts
import { ModalClient, OutboundPolicy, OutboundRoute, type Image, type Sandbox } from "modal"

const client = new ModalClient()
const app = await client.apps.fromName("sbx-probe", { createIfMissing: true })
const base = client.images.fromRegistry("debian:bookworm-slim")
const policy = new OutboundPolicy({
  allowTlsDecryption: true,
  routes: [OutboundRoute.https({ domains: ["example.com"], headerReplacements: [{ headers: { "X-Probe": "1" } }] }), OutboundRoute.any()],
})
const created: string[] = []
const timed = async <A>(label: string, f: () => Promise<A>): Promise<A> => {
  const t0 = Date.now()
  try {
    const out = await f()
    console.log(`${label}: ok in ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    return out
  } catch (e) {
    console.log(`${label}: FAILED after ${((Date.now() - t0) / 1000).toFixed(1)}s: ${(e as Error).constructor.name}: ${(e as Error).message.split("\n")[0]}`)
    throw e
  }
}
const read = async (sb: Sandbox, command: string) => {
  const p = await sb.exec(["bash", "-c", command], { mode: "text" })
  const out = await p.stdout.readText()
  await p.wait()
  return out.trim()
}
const exitSnapshot = async (id: string): Promise<Image> => (await client.sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: 180_000 })

try {
  // 1. Exits by itself, with a sidecar and a policy present.
  const self = await timed("create (vm, sidecar, policy, enable_exit_snapshot)", () =>
    client.sandboxes.create(app, base, {
      command: ["bash", "-c", "echo written-before-exit > /root/marker; mkdir -p /run/probe; echo in-run > /run/probe/x; sleep 25; echo last-words >> /root/marker"],
      runtime: "vm", cpu: 1, memoryMiB: 2048, timeoutMs: 300_000, outboundPolicy: policy,
      experimentalOptions: { enable_exit_snapshot: true, vm_sidecar_memory_reserve_mib: "256" },
    }),
  )
  await self.experimentalSidecars.create("edge", base, { command: ["sleep", "infinity"], experimentalMemoryReserveConsumeMiB: 256 })
  console.log("self-exit sandbox", self.sandboxId, "exit code", await timed("wait for its own exit", () => self.wait()))
  const image1 = await timed("exit snapshot after self-exit", () => exitSnapshot(self.sandboxId))
  created.push(image1.imageId)
  const woken = await timed("create from the exit snapshot", () => client.sandboxes.create(app, image1, { command: ["sleep", "120"], runtime: "vm", timeoutMs: 180_000 }))
  console.log("  marker:", JSON.stringify(await read(woken, "cat /root/marker")), "| /run kept:", await read(woken, "cat /run/probe/x 2>/dev/null || echo no"))
  await woken.terminate()

  // 3. Pin it: a trivial layer on the snapshot is an ordinary built image.
  const pinned = await timed("pin by building a layer on it", async () => (await client.images.fromId(image1.imageId)).dockerfileCommands(["RUN true"]).build(app))
  created.push(pinned.imageId)
  console.log("  pinned image", pinned.imageId, pinned.imageId === image1.imageId ? "(same id)" : "(new id)")

  // 2. Killed at its timeout.
  const doomed = await timed("create (30 s timeout)", () =>
    client.sandboxes.create(app, base, { command: ["bash", "-c", "echo before-timeout > /root/marker; sleep 600"], runtime: "vm", timeoutMs: 30_000, experimentalOptions: { enable_exit_snapshot: true } }),
  )
  console.log("timeout sandbox", doomed.sandboxId, "exit code", await timed("wait for the timeout", () => doomed.wait()))
  const image2 = await timed("exit snapshot after a timeout kill", () => exitSnapshot(doomed.sandboxId))
  created.push(image2.imageId)
  const check = await client.sandboxes.create(app, image2, { command: ["sleep", "60"], runtime: "vm", timeoutMs: 120_000 })
  console.log("  marker:", JSON.stringify(await read(check, "cat /root/marker")))
  await check.terminate()
} finally {
  for (const id of created) await client.images.delete(id).catch((e) => console.log("could not delete", id, (e as Error).message))
  client.close()
}
