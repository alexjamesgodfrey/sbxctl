// Throwaway probe: two ways into a sandbox that need no private network.
//   1. Connect tokens: what the proxy refuses and lets through, what the server inside sees,
//      what the cookie looks like, how long a token lasts, and whether one works on another port.
//   2. SSH over a raw TCP tunnel, with a certificate from a throwaway CA in place of keys in
//      the image: time to connect, the account the certificate names, and a forwarded port.
// Run: MODAL_PROFILE=<profile> MODAL_ENVIRONMENT=<env> bun experiments/e10_doors.ts [vm]
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { ModalClient, type Sandbox } from "modal"

const runtime = process.argv[2] === "vm" ? ("vm" as const) : undefined
const client = new ModalClient()
const app = await client.apps.fromName("sbx-probe", { createIfMissing: true })
const image = client.images
  .fromRegistry("python:3.12-slim-bookworm")
  .dockerfileCommands(["RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server curl >/dev/null && mkdir -p /run/sshd"])
const dir = mkdtempSync(join(tmpdir(), "sbx-e10-"))

const ECHO = `
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"port": int(sys.argv[1]), "path": self.path, "headers": dict(self.headers)}).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
HTTPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
`

const sh = async (command: string, args: string[]) => {
  const p = Bun.spawn([command, ...args], { stdout: "pipe", stderr: "pipe" })
  const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited])
  return { out: out.trim(), err: err.trim(), code }
}
const inside = async (sb: Sandbox, command: string) => {
  const p = await sb.exec(["bash", "-c", command], { mode: "text" })
  const [out, err] = await Promise.all([p.stdout.readText(), p.stderr.readText()])
  const code = await p.wait()
  if (code !== 0) throw new Error(`in the sandbox: ${command.slice(0, 60)}… exit ${code}: ${err.trim().slice(-300)}`)
  return out.trim()
}
const timed = async <A>(label: string, f: () => Promise<A>): Promise<A> => {
  const t0 = performance.now()
  const out = await f()
  console.log(`  ${label}: ${((performance.now() - t0) / 1000).toFixed(1)}s`)
  return out
}
/** What a request got, with nothing secret in it. */
const ask = async (url: string, init: RequestInit = {}) => {
  const r = await fetch(url, { redirect: "manual", ...init })
  const text = await r.text()
  let seen: Record<string, any> | undefined
  try {
    seen = JSON.parse(text)
  } catch {}
  const cookie = r.headers.get("set-cookie")
  return { status: r.status, seen, text: seen ? "" : text.slice(0, 120).replace(/\s+/g, " "), cookie: cookie?.replace(/=[^;]*/, "=…"), location: r.headers.get("location")?.replace(/_modal_connect_token=[^&]*/, "_modal_connect_token=…") }
}
const shape = (url: string) => url.replace(/[a-z0-9]{6,}/g, (m) => `<${m.length}>`)

let sb: Sandbox | undefined
try {
  sb = await timed(`create (${runtime ?? "gvisor"})`, () =>
    client.sandboxes.create(app, image, { command: ["sleep", "900"], timeoutMs: 900_000, encryptedPorts: [3000], unencryptedPorts: [22], ...(runtime ? { runtime } : {}) }),
  )
  await inside(sb, `cat > /root/echo.py <<'EOF'\n${ECHO}\nEOF\nfor p in 8080 3000; do nohup python3 /root/echo.py $p >/dev/null 2>&1 & done; sleep 1; curl -s localhost:8080 >/dev/null`)

  console.log("\n1. connect tokens")
  const a = await timed("token for 8080", () => sb!.createConnectToken({ userMetadata: JSON.stringify({ user: "alice", teams: ["internal"] }) }))
  const b = await sb.createConnectToken({ userMetadata: JSON.stringify({ user: "bob" }), port: 3000 })
  const a2 = await sb.createConnectToken({ userMetadata: JSON.stringify({ user: "alice", teams: ["internal"] }) })
  console.log("  url shapes:", shape(a.url), "|", shape(b.url), "| same url for both ports:", a.url === b.url, "| same url again for 8080:", a.url === a2.url, "| same token again:", a.token === a2.token)
  const parts = a.token.split(".")
  console.log("  token:", a.token.length, "chars,", parts.length, "dot-separated parts")
  for (const part of parts.slice(0, 2)) {
    try {
      const claims = JSON.parse(Buffer.from(part, "base64url").toString())
      if (claims.exp) claims.lifetimeHours = +((claims.exp - (claims.iat ?? Date.now() / 1000)) / 3600).toFixed(2)
      console.log("   decodes to", JSON.stringify(claims).slice(0, 400))
    } catch {
      console.log("   a part that is not JSON")
    }
  }
  const bearer = { headers: { Authorization: `Bearer ${a.token}` } }
  console.log("  no token:", await ask(a.url))
  console.log("  wrong token:", await ask(a.url, { headers: { Authorization: "Bearer nope" } }))
  const ok = await ask(`${a.url}/hello`, bearer)
  console.log("  bearer:", ok.status, "port", ok.seen?.port, "| X-Verified-User-Data:", ok.seen?.headers["X-Verified-User-Data"] ?? ok.seen?.headers["x-verified-user-data"], "| Authorization reaches the server:", Object.keys(ok.seen?.headers ?? {}).some((k) => k.toLowerCase() === "authorization"))
  console.log("  headers the server saw:", Object.keys(ok.seen?.headers ?? {}).join(", "))
  const spoof = await ask(a.url, { headers: { Authorization: `Bearer ${a.token}`, "X-Verified-User-Data": '{"user":"mallory"}' } })
  console.log("  spoofed header:", spoof.seen?.headers["X-Verified-User-Data"] ?? spoof.seen?.headers["x-verified-user-data"])
  const query = await ask(`${a.url}/?_modal_connect_token=${a.token}`)
  console.log("  query param:", query.status, "| cookie:", query.cookie, "| location:", query.location, "| port", query.seen?.port)
  console.log("  cookie only:", (await ask(a.url, { headers: { Cookie: `_modal_connect_token=${a.token}` } })).status)
  if (a.url !== b.url) console.log("  8080's token on 3000's url:", (await ask(b.url, bearer)).status)
  else console.log("  bob's token (port 3000) on the shared url reaches port:", (await ask(b.url, { headers: { Authorization: `Bearer ${b.token}` } })).seen?.port)
  const open = (await sb.tunnels())[3000]!
  console.log("  the plain tunnel on 3000 without any token:", (await ask(open.url)).status, shape(open.url))

  console.log("\n2. ssh over the raw TCP tunnel")
  const [host, port] = (await sb.tunnels())[22]!.tcpSocket
  console.log("  address shape:", shape(host), port)
  await sh("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(dir, "ca"), "-C", "probe-ca"])
  await sh("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(dir, "id"), "-C", "probe-user"])
  const signed = await sh("ssh-keygen", ["-q", "-s", join(dir, "ca"), "-I", "alice@probe", "-n", "alice", "-V", "+5m", join(dir, "id.pub")])
  if (signed.code !== 0) throw new Error(`signing: ${signed.err}`)
  const ca = await Bun.file(join(dir, "ca.pub")).text()
  await inside(
    sb,
    `useradd -m -s /bin/bash alice && useradd -m -s /bin/bash bob && echo '${ca.trim()}' > /etc/ssh/sbx_ca.pub && ` +
      `printf 'TrustedUserCAKeys /etc/ssh/sbx_ca.pub\\nPasswordAuthentication no\\nKbdInteractiveAuthentication no\\nAuthorizedKeysFile none\\n' > /etc/ssh/sshd_config.d/sbx.conf && ssh-keygen -A >/dev/null && /usr/sbin/sshd`,
  )
  const ssh = (user: string, extra: string[], command: string) =>
    sh("ssh", ["-p", String(port), "-i", join(dir, "id"), "-o", `CertificateFile=${join(dir, "id-cert.pub")}`, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no", "-o", `UserKnownHostsFile=${join(dir, "known")}`, "-o", "ConnectTimeout=20", "-o", "LogLevel=ERROR", ...extra, `${user}@${host}`, command])
  const first = await timed("first connection", () => ssh("alice", [], "id -un; echo home=$HOME"))
  console.log("  as alice:", first.code, first.out.replace(/\n/g, " "), first.err.slice(0, 200))
  const again = await timed("second connection", () => ssh("alice", [], "true"))
  console.log("  again:", again.code)
  const other = await ssh("bob", [], "id -un")
  console.log("  the same certificate as bob:", other.code, other.err.slice(0, 80) || other.out)
  const plain = await sh("ssh", ["-p", String(port), "-i", join(dir, "id"), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "CertificateFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", `UserKnownHostsFile=${join(dir, "known")}`, "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", `alice@${host}`, "true"])
  console.log("  the key without its certificate:", plain.code, plain.err.slice(0, 80))
  const forward = Bun.spawn(["ssh", "-N", "-L", "18080:127.0.0.1:8080", "-p", String(port), "-i", join(dir, "id"), "-o", `CertificateFile=${join(dir, "id-cert.pub")}`, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no", "-o", `UserKnownHostsFile=${join(dir, "known")}`, "-o", "LogLevel=ERROR", `alice@${host}`], { stdout: "ignore", stderr: "ignore" })
  await Bun.sleep(3000)
  const through = await ask("http://127.0.0.1:18080/forwarded").catch((e) => ({ status: String(e), seen: undefined }))
  console.log("  a port forwarded to this machine:", through.status, "port", through.seen?.port, "| no token needed:", !Object.keys(through.seen?.headers ?? {}).some((k) => k.toLowerCase().startsWith("x-verified")))
  forward.kill()

  console.log("\n3. after the instance ends")
  await sb.terminate()
  sb = undefined
  await Bun.sleep(4000)
  console.log("  the token's url:", await ask(a.url, bearer).catch((e) => String(e).slice(0, 80)))
} finally {
  if (sb) await sb.terminate().catch(() => {})
  rmSync(dir, { recursive: true, force: true })
  client.close()
}
