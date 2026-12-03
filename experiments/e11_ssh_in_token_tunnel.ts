// Throwaway probe: SSH carried inside a connect-token tunnel (a WebSocket through Modal's HTTPS
// proxy, which turns away anyone without a token) next to SSH on a raw TCP tunnel (reachable by
// anyone). For each: time to connect, round trips on an open connection, download rate, and
// whether an idle connection survives.
// Run: MODAL_PROFILE=<profile> MODAL_ENVIRONMENT=<env> bun experiments/e11_ssh_in_token_tunnel.ts [vm]
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { ModalClient, type Sandbox } from "modal"

const runtime = process.argv[2] === "vm" ? ("vm" as const) : undefined
const client = new ModalClient()
const app = await client.apps.fromName("sbx-probe", { createIfMissing: true })
const image = client.images
  .fromRegistry("python:3.12-slim-bookworm")
  .dockerfileCommands(["RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server >/dev/null && mkdir -p /run/sshd && pip install -q websockets"])
const dir = mkdtempSync("/tmp/sbx-e11-")
const RELAY_PORT = 8022

/** In the sandbox: a WebSocket's bytes to sshd and back. */
const RELAY = `
import asyncio, websockets
async def handle(ws):
    reader, writer = await asyncio.open_connection("127.0.0.1", 22)
    async def up():
        try:
            async for message in ws:
                writer.write(message if isinstance(message, bytes) else message.encode())
                await writer.drain()
        finally:
            writer.close()
    async def down():
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await ws.send(data)
        finally:
            await ws.close()
    await asyncio.gather(up(), down(), return_exceptions=True)
async def main():
    async with websockets.serve(handle, "0.0.0.0", ${RELAY_PORT}, max_size=None, compression=None, ping_interval=None):
        await asyncio.Future()
asyncio.run(main())
`

/** On this machine, as ssh's ProxyCommand: stdin and stdout to the WebSocket. */
const PROXY = `
const [url, tokenFile] = process.argv.slice(2)
const token = (await Bun.file(tokenFile).text()).trim()
const ws = new WebSocket(url.replace(/^https/, "wss"), { headers: { Authorization: "Bearer " + token } })
ws.binaryType = "arraybuffer"
const out = Bun.stdout.writer()
ws.onmessage = (event) => { out.write(new Uint8Array(event.data)); out.flush() }
ws.onclose = () => process.exit(0)
ws.onerror = () => { console.error("the tunnel refused or dropped the connection"); process.exit(1) }
await new Promise((resolve) => (ws.onopen = resolve))
for await (const chunk of Bun.stdin.stream()) ws.send(chunk)
ws.close()
`

const sh = async (command: string, args: string[]) => {
  const p = Bun.spawn([command, ...args], { stdout: "pipe", stderr: "pipe", stdin: "ignore" })
  const [out, err, code] = await Promise.all([new Response(p.stdout).arrayBuffer(), new Response(p.stderr).text(), p.exited])
  return { bytes: out.byteLength, out: new TextDecoder().decode(out.slice(0, 2000)).trim(), err: err.trim(), code }
}
const inside = async (sb: Sandbox, command: string) => {
  const p = await sb.exec(["bash", "-c", command], { mode: "text" })
  const [out, err] = await Promise.all([p.stdout.readText(), p.stderr.readText()])
  const code = await p.wait()
  if (code !== 0) throw new Error(`in the sandbox: ${command.slice(0, 60)}… exit ${code}: ${err.trim().slice(-300)}`)
  return out.trim()
}
const seconds = async <A>(f: () => Promise<A>): Promise<[number, A]> => {
  const t0 = performance.now()
  const out = await f()
  return [(performance.now() - t0) / 1000, out]
}

let sb: Sandbox | undefined
try {
  sb = await client.sandboxes.create(app, image, { command: ["sleep", "900"], timeoutMs: 900_000, unencryptedPorts: [22], ...(runtime ? { runtime } : {}) })
  console.log(`runtime: ${runtime ?? "gvisor"}`)
  await Bun.spawn(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", join(dir, "ca")]).exited
  await Bun.spawn(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", join(dir, "id")]).exited
  await Bun.spawn(["ssh-keygen", "-q", "-s", join(dir, "ca"), "-I", "alice@probe", "-n", "alice", "-V", "+15m", join(dir, "id.pub")]).exited
  const ca = (await Bun.file(join(dir, "ca.pub")).text()).trim()
  await inside(
    sb,
    `useradd -m -s /bin/bash alice && echo '${ca}' > /etc/ssh/sbx_ca.pub && ` +
      `printf 'TrustedUserCAKeys /etc/ssh/sbx_ca.pub\\nPasswordAuthentication no\\nKbdInteractiveAuthentication no\\nAuthorizedKeysFile none\\n' > /etc/ssh/sshd_config.d/sbx.conf && ssh-keygen -A >/dev/null && /usr/sbin/sshd && ` +
      `cat > /root/relay.py <<'EOF'\n${RELAY}\nEOF\nnohup python3 /root/relay.py >/root/relay.log 2>&1 & sleep 2; head -c 30000000 /dev/urandom > /home/alice/blob`,
  )
  const [host, port] = (await sb.tunnels())[22]!.tcpSocket
  const creds = await sb.createConnectToken({ userMetadata: JSON.stringify({ user: "alice" }), port: RELAY_PORT })
  writeFileSync(join(dir, "token"), creds.token, { mode: 0o600 })
  writeFileSync(join(dir, "proxy.ts"), PROXY)

  const refused = await fetch(creds.url)
  console.log(`the tunnel without a token: HTTP ${refused.status}`)

  const common = ["-i", join(dir, "id"), "-o", `CertificateFile=${join(dir, "id-cert.pub")}`, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no", "-o", `UserKnownHostsFile=${join(dir, "known")}`, "-o", "ConnectTimeout=30", "-o", "LogLevel=ERROR"]
  const ways: Record<string, string[]> = {
    "raw TCP tunnel": [...common, "-p", String(port), `alice@${host}`],
    "inside the token tunnel": [...common, "-o", `ProxyCommand=${process.execPath} ${join(dir, "proxy.ts")} ${creds.url} ${join(dir, "token")}`, "-o", "HostKeyAlias=probe", "alice@probe"],
  }
  for (const [label, target] of Object.entries(ways)) {
    console.log(`\n${label}`)
    const connects: number[] = []
    for (let i = 0; i < 3; i++) {
      const [t, r] = await seconds(() => sh("ssh", [...target, "true"]))
      if (r.code !== 0) throw new Error(`${label}: ${r.err.slice(0, 300)}`)
      connects.push(t)
    }
    console.log(`  connect and run a command: ${connects.map((t) => t.toFixed(2)).join(", ")} s`)
    const ctl = join(dir, `ctl-${label.length}`)
    // In the background, with nothing of ours open: a forked ssh would hold a pipe open for good.
    const master = Bun.spawn(["ssh", ...target, "-M", "-S", ctl, "-N"], { stdin: "ignore", stdout: "ignore", stderr: "ignore" })
    for (let i = 0; i < 60 && !existsSync(ctl); i++) await Bun.sleep(500)
    if (!existsSync(ctl)) throw new Error(`${label}: the shared connection did not open`)
    const trips: number[] = []
    for (let i = 0; i < 15; i++) trips.push((await seconds(() => sh("ssh", ["-S", ctl, "-o", "LogLevel=ERROR", "probe", "true"])))[0])
    trips.sort((a, b) => a - b)
    console.log(`  a command on the open connection: median ${(trips[7]! * 1000).toFixed(0)} ms, slowest ${(trips[14]! * 1000).toFixed(0)} ms`)
    const [t, blob] = await seconds(() => sh("ssh", ["-S", ctl, "-o", "LogLevel=ERROR", "probe", "cat /home/alice/blob"]))
    console.log(`  download: ${(blob.bytes / 1e6).toFixed(0)} MB in ${t.toFixed(1)} s = ${(blob.bytes / 1e6 / t).toFixed(1)} MB/s`)
    await Bun.sleep(60_000)
    const after = await sh("ssh", ["-S", ctl, "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "probe", "echo still-here"])
    console.log(`  after 60 s with nothing sent: ${after.code === 0 ? after.out : `gone (${after.err.slice(0, 100)})`}`)
    master.kill()
  }
} finally {
  if (sb) await sb.terminate().catch(() => {})
  rmSync(dir, { recursive: true, force: true })
  client.close()
}
