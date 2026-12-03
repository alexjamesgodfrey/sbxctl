// Throwaway probe, for sandboxes that put themselves to sleep. On both runtimes (gVisor and VM):
//   1. does a terminal's device (/dev/pts/N) record when it was last typed into (atime) and
//      last printed to (mtime)? That is what tells an idle terminal from a used one.
//   2. is there an exit snapshot when the main process ends, and when the sandbox is terminated?
// Run: MODAL_PROFILE=<profile> MODAL_ENVIRONMENT=<env> bun experiments/e7_terminals_and_exit.ts
import { ModalClient, type Sandbox } from "modal"

const client = new ModalClient()
const app = await client.apps.fromName("sbx-probe", { createIfMissing: true })
const base = client.images.fromRegistry("python:3.12-slim-bookworm")
const created: string[] = []

const PTY_TEST = `
import os, pty, subprocess, time
m, s = pty.openpty()
name = os.ttyname(s)
T0 = int(time.time())
def st(label):
    r = os.stat(name)
    print(f"  {label:<28} atime +{int(r.st_atime) - T0:>3}s  mtime +{int(r.st_mtime) - T0:>3}s", flush=True)
p = subprocess.Popen(["bash", "-c", "read x; sleep 12; echo output; sleep 60"], stdin=s, stdout=s, stderr=s, start_new_session=True)
st("start (t=0)")
time.sleep(12); os.write(m, b"hello\\n"); time.sleep(2)
st("after typing at t=12")
time.sleep(14); os.read(m, 1000)
st("after output at t=24")
p.kill()
open("/root/marker", "w").write("written-before-exit")
`

const read = async (sb: Sandbox, command: string) => {
  const p = await sb.exec(["bash", "-c", command], { mode: "text" })
  const out = await p.stdout.readText()
  await p.wait()
  return out.trim()
}
const markerOf = async (imageId: string, runtime: "vm" | undefined) => {
  const sb = await client.sandboxes.create(app, await client.images.fromId(imageId), { command: ["sleep", "60"], timeoutMs: 120_000, ...(runtime ? { runtime } : {}) })
  try {
    return await read(sb, "cat /root/marker 2>/dev/null || echo MISSING")
  } finally {
    await sb.terminate()
  }
}
const exitSnapshot = async (label: string, id: string) => {
  const t0 = Date.now()
  try {
    const image = await (await client.sandboxes.fromId(id)).experimentalGetExitSnapshot({ timeoutMs: 180_000 })
    created.push(image.imageId)
    console.log(`  ${label}: exit snapshot after ${((Date.now() - t0) / 1000).toFixed(1)}s`)
    return image.imageId
  } catch (e) {
    console.log(`  ${label}: NO exit snapshot (${(e as Error).constructor.name}: ${(e as Error).message.split("\n")[0]})`)
    return null
  }
}

try {
  for (const runtime of [undefined, "vm"] as const) {
    console.log(`\n== runtime ${runtime ?? "gvisor (default)"}`)
    const options = { timeoutMs: 300_000, experimentalOptions: { enable_exit_snapshot: true }, ...(runtime ? { runtime } : {}) }

    const self = await client.sandboxes.create(app, base, { command: ["python3", "-c", PTY_TEST], ...options })
    const out = await self.stdout.readText()
    console.log(out.trimEnd())
    console.log(`  exit code ${await self.wait()}`)
    const a = await exitSnapshot("main process ended", self.sandboxId)
    if (a) console.log(`    marker: ${await markerOf(a, runtime)}`)

    const killed = await client.sandboxes.create(app, base, { command: ["sleep", "600"], ...options })
    await read(killed, "echo written-before-terminate > /root/marker")
    await killed.terminate()
    const b = await exitSnapshot("terminated", killed.sandboxId)
    if (b) console.log(`    marker: ${await markerOf(b, runtime)}`)
  }
} finally {
  for (const id of created) await client.images.delete(id).catch((e) => console.log("could not delete", id, (e as Error).message))
  client.close()
}
