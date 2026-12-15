import { spawn } from "node:child_process"
import type { BenchmarkCaseResult } from "../lib/types.ts"
import { runSbx, runSbxJson, stopChild, upExtraFlags, type ActualCleanup, type ActualRunContext, type ActualSuite } from "./harness.ts"

type ProviderKind = "nitro" | "modal" | "other"
type CaseMetrics = Record<string, number | string | boolean>

const SUITE = "integration"

const roundMs = (ms: number): number => Math.round(ms * 100) / 100

const detectProviderKind = (raw: string | undefined): ProviderKind => {
  if (!raw) return "other"
  if (/nitro/i.test(raw)) return "nitro"
  if (/modal/i.test(raw)) return "modal"
  return "other"
}

const dryResult = (id: string, description: string, metrics: CaseMetrics = { dryRun: true }): BenchmarkCaseResult => ({
  id,
  suite: SUITE,
  mode: "actual",
  description,
  wallMs: 0,
  metrics,
  passed: true,
})

const runTimedCase = async (
  id: string,
  description: string,
  fn: () => Promise<CaseMetrics | undefined>,
): Promise<BenchmarkCaseResult> => {
  const t0 = performance.now()
  try {
    const metrics = await fn()
    return {
      id,
      suite: SUITE,
      mode: "actual",
      description,
      wallMs: roundMs(performance.now() - t0),
      ...(metrics ? { metrics } : {}),
      passed: true,
    }
  } catch (err) {
    return {
      id,
      suite: SUITE,
      mode: "actual",
      description,
      wallMs: roundMs(performance.now() - t0),
      passed: false,
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

const DNS_HTTPS_PY = `
import json, socket, time, urllib.request
t0 = time.monotonic()
addrs = socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
dns_ms = round((time.monotonic() - t0) * 1000.0, 2)
t1 = time.monotonic()
with urllib.request.urlopen("https://example.com/", timeout=10) as r:
    status = int(r.status)
    r.read(64)
https_ms = round((time.monotonic() - t1) * 1000.0, 2)
print(json.dumps({"dnsMs": dns_ms, "httpsStatus": status, "httpsMs": https_ms, "addrCount": len(addrs)}))
`.trim()

const ISOLATION_PY = `
import json, socket, sys, urllib.error, urllib.request
provider = sys.argv[1] if len(sys.argv) > 1 else "other"
imds_token_status = None
imds_role_status = None
try:
    req = urllib.request.Request(
        "http://169.254.169.254/latest/api/token",
        method="PUT",
        headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
    )
    with urllib.request.urlopen(req, timeout=2) as r:
        imds_token_status = int(r.status)
        tok = r.read().decode("utf-8", "replace")
    if tok:
        req2 = urllib.request.Request(
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            headers={"X-aws-ec2-metadata-token": tok},
        )
        with urllib.request.urlopen(req2, timeout=2) as r2:
            imds_role_status = int(r2.status)
            r2.read(64)
except urllib.error.HTTPError as e:
    if imds_token_status is not None and imds_role_status is None:
        imds_role_status = int(e.code)
except Exception:
    pass

probed = []
open_targets = []
if provider == "nitro":
    targets = [
        ("sbx-agent-gateway.sbx-system.svc.cluster.local", 8082),
        ("sbx-edge.sbx-system.svc.cluster.local", 8445),
        ("sbx-snapshot.sbx-system.svc.cluster.local", 8081),
    ]
    try:
        with open("/proc/net/route") as f:
            for line in f.read().splitlines()[1:]:
                cols = line.split()
                if len(cols) >= 3 and cols[1] == "00000000" and len(cols[2]) == 8:
                    gw = ".".join(str(x) for x in reversed(bytes.fromhex(cols[2])))
                    if gw != "0.0.0.0":
                        targets.extend([(gw, 8082), (gw, 8445)])
                    break
    except Exception:
        pass
    for host, port in targets:
        label = f"{host}:{port}"
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except Exception:
            continue
        probed.append(label)
        for fam, st, proto, _, sa in infos[:1]:
            s = socket.socket(fam, st, proto)
            s.settimeout(1.5)
            try:
                if s.connect_ex(sa) == 0:
                    open_targets.append(label)
            finally:
                s.close()

print(json.dumps({
    "imdsTokenStatus": imds_token_status,
    "imdsRoleStatus": imds_role_status,
    "nitroDaemonProbes": provider == "nitro",
    "probedTargets": probed,
    "openTargets": open_targets,
}))
`.trim()

const START_HTTP_SERVER_PY = `
import json, os, subprocess, sys, time
nonce = sys.argv[1]
child_code = """
import http.server, os, socketserver, sys
nonce = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = nonce.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
with socketserver.TCPServer(("0.0.0.0", 0), H) as srv:
    port = srv.server_address[1]
    with open("/tmp/sbx-it-http.pid", "w") as pf:
        pf.write(str(os.getpid()))
    with open("/tmp/sbx-it-http.port", "w") as f:
        f.write(str(port))
    srv.serve_forever()
"""
for p in ("/tmp/sbx-it-http.port", "/tmp/sbx-it-http.pid"):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass
subprocess.Popen(
    [sys.executable, "-c", child_code, nonce],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    close_fds=True,
    start_new_session=True,
)
deadline = time.monotonic() + 8.0
while time.monotonic() < deadline:
    if os.path.exists("/tmp/sbx-it-http.port"):
        raw = open("/tmp/sbx-it-http.port").read().strip()
        if raw.isdigit():
            print(json.dumps({"port": int(raw)}))
            sys.exit(0)
    time.sleep(0.05)
raise RuntimeError("timed out waiting for /tmp/sbx-it-http.port")
`.trim()

const parseJsonStdout = <T>(cmdLabel: string, stdout: string): T => {
  const raw = stdout.trim()
  try {
    return JSON.parse(raw) as T
  } catch (err) {
    throw new Error(`failed parsing JSON from ${cmdLabel}: ${err instanceof Error ? err.message : String(err)}\nstdout=${raw.slice(0, 400)}`)
  }
}

const doctorForProfile = async (
  ctx: ActualRunContext,
  profile: string,
): Promise<{ readonly providerKind: ProviderKind; readonly okCount: number }> => {
  const args = [...(ctx.provider ? ["--provider", ctx.provider] : []), "doctor", "--json"]
  const res = await runSbx(ctx, args, { profile, timeoutMs: 120_000 })
  const data = parseJsonStdout<{
    provider?: string
    ready?: boolean
    findings?: Array<{ level?: string; label?: string; fix?: string }>
  }>(`sbx -p ${profile} doctor --json`, res.stdout)
  const findings = Array.isArray(data.findings) ? data.findings : []
  const fixes = findings.filter((f) => f.level === "fix")
  if (res.code !== 0 || data.ready !== true || fixes.length > 0) {
    const labels = fixes.map((f) => (f.label ? (f.fix ? `${f.label} (${f.fix})` : f.label) : "fix finding"))
    throw new Error(`doctor failed on ${profile}: ${labels.join("; ") || res.stderr.trim() || `ready=${String(data.ready)}`}`)
  }
  return {
    providerKind: detectProviderKind(ctx.provider ?? data.provider),
    okCount: findings.filter((f) => f.level === "ok").length,
  }
}

const bootAndDnsCheck = async (
  ctx: ActualRunContext,
  cleanup: ActualCleanup,
  profile: string,
  name: string,
  onBooted?: () => void,
): Promise<{ readonly dnsMs: number; readonly httpsStatus: number; readonly httpsMs: number }> => {
  cleanup.trackSandbox(name, profile)
  await runSbxJson(ctx, ["up", name, ...upExtraFlags(ctx)], { profile, timeoutMs: 300_000 })
  onBooted?.()
  const res = await runSbx(ctx, ["run", name, "--", "python3", "-c", DNS_HTTPS_PY], { profile, timeoutMs: 120_000 })
  if (res.code !== 0) {
    throw new Error(`DNS/HTTPS check exited ${res.code} in ${profile}/${name}: ${res.stderr.trim() || res.stdout.trim()}`)
  }
  const parsed = parseJsonStdout<{ dnsMs?: number; httpsStatus?: number; httpsMs?: number }>(
    `DNS/HTTPS check in ${profile}/${name}`,
    res.stdout,
  )
  const dnsMs = Number(parsed.dnsMs)
  const httpsStatus = Number(parsed.httpsStatus)
  const httpsMs = Number(parsed.httpsMs)
  if (!Number.isFinite(dnsMs) || dnsMs >= 5000) {
    throw new Error(`DNS resolution for example.com took ${dnsMs}ms (>= 5000ms threshold) on ${profile}/${name}`)
  }
  if (!Number.isFinite(httpsStatus) || httpsStatus < 200 || httpsStatus >= 400) {
    throw new Error(`HTTPS check to example.com returned status ${httpsStatus} on ${profile}/${name}`)
  }
  return { dnsMs, httpsStatus, httpsMs }
}

const isolationCheck = async (
  ctx: ActualRunContext,
  profile: string,
  name: string,
  providerKind: ProviderKind,
): Promise<{ readonly nitroDaemonProbes: boolean; readonly probedTargets: number }> => {
  const res = await runSbx(ctx, ["run", name, "--", "python3", "-c", ISOLATION_PY, providerKind], { profile, timeoutMs: 120_000 })
  if (res.code !== 0) {
    throw new Error(`isolation check exited ${res.code} in ${profile}/${name}: ${res.stderr.trim() || res.stdout.trim()}`)
  }
  const parsed = parseJsonStdout<{
    imdsRoleStatus?: number | null
    nitroDaemonProbes?: boolean
    probedTargets?: string[]
    openTargets?: string[]
  }>(`isolation check in ${profile}/${name}`, res.stdout)
  if (parsed.imdsRoleStatus === 200) {
    throw new Error(`IMDS IAM credentials endpoint returned HTTP 200 inside ${profile}/${name}`)
  }
  const openTargets = Array.isArray(parsed.openTargets) ? parsed.openTargets : []
  if (openTargets.length > 0) {
    throw new Error(`sandbox ${profile}/${name} could reach forbidden daemon port(s): ${openTargets.join(", ")}`)
  }
  return {
    nitroDaemonProbes: Boolean(parsed.nitroDaemonProbes),
    probedTargets: Array.isArray(parsed.probedTargets) ? parsed.probedTargets.length : 0,
  }
}

const fetchWithRetry = async (url: string, headers: Record<string, string>, expectedNonce: string): Promise<number> => {
  let lastErr = "no response"
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const res = await fetch(url, { headers, signal: AbortSignal.timeout(10_000) })
      const text = await res.text()
      if (res.status === 200 && text.includes(expectedNonce)) return res.status
      lastErr = `HTTP ${res.status}: ${text.slice(0, 120)}`
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err)
    }
    await Bun.sleep(250)
  }
  throw new Error(`GET ${url} did not return expected nonce: ${lastErr}`)
}

const connectTunnelCheck = async (
  ctx: ActualRunContext,
  profile: string,
  name: string,
  providerKind: ProviderKind,
): Promise<CaseMetrics> => {
  const nonce = `it-nonce-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
  const startRes = await runSbx(ctx, ["run", name, "--", "python3", "-c", START_HTTP_SERVER_PY, nonce], {
    profile,
    timeoutMs: 60_000,
  })
  if (startRes.code !== 0) {
    throw new Error(`failed starting ephemeral HTTP server in ${profile}/${name}: ${startRes.stderr.trim() || startRes.stdout.trim()}`)
  }
  const { port: ephemeralPort } = parseJsonStdout<{ port: number }>(`HTTP server startup in ${profile}/${name}`, startRes.stdout)
  if (!Number.isInteger(ephemeralPort) || ephemeralPort <= 0) {
    throw new Error(`invalid ephemeral HTTP port ${String(ephemeralPort)} in ${profile}/${name}`)
  }

  try {
    if (ctx.serverUrl) {
      const baseUrl = ctx.serverUrl.replace(/\/+$/, "")
      const token = process.env.SBX_TOKEN?.trim()
      const headers: Record<string, string> = {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      }
      if (providerKind === "nitro") {
        const res19222 = await fetch(`${baseUrl}/v1/connect`, {
          method: "POST",
          headers,
          body: JSON.stringify({ profile, sandbox: name, port: 19222, ...(ctx.provider ? { provider: ctx.provider } : {}) }),
          signal: AbortSignal.timeout(30_000),
        })
        await res19222.body?.cancel().catch(() => undefined)
        if (res19222.status !== 403) {
          throw new Error(`expected POST /v1/connect port 19222 to return 403 on Nitro, got ${res19222.status}`)
        }
      }
      const resConnect = await fetch(`${baseUrl}/v1/connect`, {
        method: "POST",
        headers,
        body: JSON.stringify({ profile, sandbox: name, port: ephemeralPort, ...(ctx.provider ? { provider: ctx.provider } : {}) }),
        signal: AbortSignal.timeout(30_000),
      })
      const rawConnect = await resConnect.text()
      if (resConnect.status !== 200) {
        throw new Error(`POST /v1/connect port ${ephemeralPort} returned HTTP ${resConnect.status}: ${rawConnect.slice(0, 200)}`)
      }
      const payload = JSON.parse(rawConnect) as { carry?: string; token?: string; url?: string; header?: string }
      if (typeof payload.url === "string" && payload.url) {
        const hdrName = payload.header ?? "authorization"
        const pingStatus = await fetchWithRetry(
          `${payload.url.replace(/\/+$/, "")}/ping`,
          payload.token ? { [hdrName]: `Bearer ${payload.token}` } : {},
          nonce,
        )
        return { mode: "server-url", ephemeralPort, pingStatus }
      }
      if (typeof payload.carry === "string" && payload.carry.startsWith("/v1/carry/") && typeof payload.token === "string" && payload.token) {
        return { mode: "server-carry", ephemeralPort, blockedAgentPort: providerKind === "nitro" }
      }
      throw new Error(`unexpected /v1/connect response payload: ${rawConnect.slice(0, 200)}`)
    }

    const { data: recData } = await runSbxJson<{ sandboxes?: Array<{ name?: string; instanceId?: string }> }>(
      ctx,
      ["_records", name],
      { profile, timeoutMs: 60_000 },
    )
    const instanceId = recData.sandboxes?.find((s) => s.name === name)?.instanceId ?? recData.sandboxes?.[0]?.instanceId
    if (!instanceId) {
      throw new Error(`could not resolve instanceId for ${profile}/${name} from \`sbx _records ${name}\``)
    }

    const [bin, ...prefixArgs] = ctx.sbxCmd
    if (!bin) throw new Error("empty --sbx command")
    const connectArgs = [
      ...prefixArgs,
      "-p",
      profile,
      ...(ctx.provider ? ["--provider", ctx.provider] : []),
      "_connect",
      instanceId,
      "--port",
      String(ephemeralPort),
    ]
    const child = spawn(bin, connectArgs, {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    })
    let stderr = ""
    child.stderr?.on("data", (d) => {
      stderr = `${stderr}${String(d)}`.slice(-4096)
    })

    try {
      const firstLine = await new Promise<string>((resolveLine, rejectLine) => {
        let buf = ""
        const timer = setTimeout(() => rejectLine(new Error(`_connect timed out waiting for URL; stderr=${stderr}`)), 30_000)
        const onData = (d: Buffer) => {
          buf += String(d)
          const idx = buf.indexOf("\n")
          if (idx >= 0) {
            clearTimeout(timer)
            child.stdout?.off("data", onData)
            resolveLine(buf.slice(0, idx).trim())
          }
        }
        child.stdout?.on("data", onData)
        child.once("exit", (code) => {
          if (!buf.includes("\n")) {
            clearTimeout(timer)
            rejectLine(new Error(`_connect exited early (${code}) before printing URL; stderr=${stderr}`))
          }
        })
      })

      const made = JSON.parse(firstLine) as { url: string; token: string; header?: string; held?: boolean }
      const authHeaders: Record<string, string> = made.held ? {} : { [made.header ?? "authorization"]: `Bearer ${made.token}` }
      const pingStatus = await fetchWithRetry(`${made.url.replace(/\/+$/, "")}/ping`, authHeaders, nonce)
      if (made.held) {
        const code = await stopChild(child, 3000)
        if (code !== 0 && code !== null && code !== 130 && code !== 143 && child.signalCode !== "SIGTERM" && child.signalCode !== "SIGINT") {
          throw new Error(`held _connect exited with unexpected code=${code} signal=${child.signalCode}; stderr=${stderr}`)
        }
      } else {
        const code = await new Promise<number | null>((resolveExit) => {
          if (child.exitCode !== null) resolveExit(child.exitCode)
          else child.once("exit", (c) => resolveExit(c))
        })
        if (code !== 0) {
          throw new Error(`_connect exited with code=${code}; stderr=${stderr}`)
        }
      }
      return { mode: made.held ? "cli-held" : "cli-direct", ephemeralPort, pingStatus }
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        await stopChild(child, 1000).catch(() => {})
      }
    }
  } finally {
    await runSbx(
      ctx,
      ["run", name, "--", "sh", "-lc", "if [ -f /tmp/sbx-it-http.pid ]; then kill $(cat /tmp/sbx-it-http.pid) 2>/dev/null || true; fi; rm -f /tmp/sbx-it-http.pid /tmp/sbx-it-http.port"],
      { profile, timeoutMs: 30_000, allowDuringDispose: true },
    ).catch(() => {})
  }
}

const sleepWakeCheck = async (
  ctx: ActualRunContext,
  cleanup: ActualCleanup,
  profile: string,
  name: string,
): Promise<{ readonly markerBytes: number }> => {
  const marker = `it-wake-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
  const writeRes = await runSbx(
    ctx,
    ["run", name, "--", "sh", "-lc", `printf %s ${JSON.stringify(marker)} > "\${HOME:-/root}/.sbx-integration-marker"`],
    { profile, timeoutMs: 120_000 },
  )
  if (writeRes.code !== 0) {
    throw new Error(`failed writing sleep marker on ${profile}/${name} (exit ${writeRes.code}): ${writeRes.stderr.trim()}`)
  }
  await runSbxJson(ctx, ["sleep", name, "--json"], { profile, timeoutMs: 300_000 })
  await runSbxJson(ctx, ["up", name, ...upExtraFlags(ctx)], { profile, timeoutMs: 300_000 })
  const readRes = await runSbx(
    ctx,
    ["run", name, "--", "sh", "-lc", `cat "\${HOME:-/root}/.sbx-integration-marker"`],
    { profile, timeoutMs: 120_000 },
  )
  if (readRes.code !== 0 || readRes.stdout.trim() !== marker) {
    throw new Error(`sleep/wake marker mismatch on ${profile}/${name}: expected=${marker} got=${JSON.stringify(readRes.stdout.trim())}`)
  }
  await runSbxJson(ctx, ["rm", name, "--force", "--json"], { profile, timeoutMs: 120_000 })
  cleanup.untrackSandbox(name, profile)
  return { markerBytes: marker.length }
}

export const integrationSuite: ActualSuite = {
  name: SUITE,
  default: false,
  description: "Multi-provider live integration checks (doctor, DNS/HTTPS, isolation, connect tunnel, sleep/wake, optional preview profile)",
  cases: [
    "actual.integration.doctor",
    "actual.integration.boot-and-dns",
    "actual.integration.isolation",
    "actual.integration.connect-tunnel",
    "actual.integration.sleep-wake",
    "actual.integration.preview-profile",
  ],
  async run(ctx: ActualRunContext, cleanup: ActualCleanup): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    const descriptions = {
      doctor: "Run sbx doctor --json across configured profile(s) with zero fix findings",
      bootDns: "Boot sandbox and verify DNS resolution (< 5s) and public HTTPS egress",
      isolation: "Verify IMDS IAM role credentials (and Nitro shared daemon admin ports) are blocked",
      connectTunnel: "Verify /v1/connect or sbx _connect tunnel reachability and port restrictions",
      sleepWake: "Verify sbx sleep -> sbx up persistence across provider snapshot/wake and clean rm",
      previewProfile: "Run full end-to-end integration flow on optional --preview-profile",
    }

    if (ctx.dryRun) {
      const doctorProfiles = [ctx.profile, ...(ctx.previewProfile ? [ctx.previewProfile] : [])]
      for (const p of doctorProfiles) {
        await runSbx(ctx, [...(ctx.provider ? ["--provider", ctx.provider] : []), "doctor", "--json"], { profile: p })
      }
      ctx.log(`[dry-run] integration suite targeting profile=${ctx.profile}${ctx.previewProfile ? ` previewProfile=${ctx.previewProfile}` : ""}`)
      return [
        dryResult("actual.integration.doctor", descriptions.doctor),
        dryResult("actual.integration.boot-and-dns", descriptions.bootDns),
        dryResult("actual.integration.isolation", descriptions.isolation),
        dryResult("actual.integration.connect-tunnel", descriptions.connectTunnel),
        dryResult("actual.integration.sleep-wake", descriptions.sleepWake),
        ctx.previewProfile
          ? dryResult("actual.integration.preview-profile", descriptions.previewProfile)
          : dryResult("actual.integration.preview-profile", descriptions.previewProfile, { skipped: true }),
      ]
    }

    const results: BenchmarkCaseResult[] = []
    let providerKind: ProviderKind = detectProviderKind(ctx.provider)
    const stdName = `bench-${ctx.runId}-it-std`
    let stdBooted = false

    const doctorCase = await runTimedCase("actual.integration.doctor", descriptions.doctor, async () => {
      const main = await doctorForProfile(ctx, ctx.profile)
      providerKind = main.providerKind
      let checked = 1
      let previewOkCount = 0
      if (ctx.previewProfile && ctx.previewProfile !== ctx.profile) {
        const prev = await doctorForProfile(ctx, ctx.previewProfile)
        previewOkCount = prev.okCount
        checked++
      }
      return {
        providerKind,
        profilesChecked: checked,
        okFindings: main.okCount + previewOkCount,
      }
    })
    results.push(doctorCase)

    const bootCase = await runTimedCase("actual.integration.boot-and-dns", descriptions.bootDns, async () => {
      return await bootAndDnsCheck(ctx, cleanup, ctx.profile, stdName, () => {
        stdBooted = true
      })
    })
    results.push(bootCase)

    const requireBooted = () => {
      if (!stdBooted) throw new Error(`skipped because actual.integration.boot-and-dns failed on ${ctx.profile}/${stdName}`)
    }

    results.push(
      await runTimedCase("actual.integration.isolation", descriptions.isolation, async () => {
        requireBooted()
        return await isolationCheck(ctx, ctx.profile, stdName, providerKind)
      }),
    )

    results.push(
      await runTimedCase("actual.integration.connect-tunnel", descriptions.connectTunnel, async () => {
        requireBooted()
        return await connectTunnelCheck(ctx, ctx.profile, stdName, providerKind)
      }),
    )

    results.push(
      await runTimedCase("actual.integration.sleep-wake", descriptions.sleepWake, async () => {
        requireBooted()
        return await sleepWakeCheck(ctx, cleanup, ctx.profile, stdName)
      }),
    )

    if (!ctx.previewProfile) {
      results.push(dryResult("actual.integration.preview-profile", descriptions.previewProfile, { skipped: true }))
    } else {
      const previewProfile = ctx.previewProfile
      results.push(
        await runTimedCase("actual.integration.preview-profile", descriptions.previewProfile, async () => {
          const prevDoc = await doctorForProfile(ctx, previewProfile)
          const prevName = `bench-${ctx.runId}-it-prev`
          const dns = await bootAndDnsCheck(ctx, cleanup, previewProfile, prevName)
          const iso = await isolationCheck(ctx, previewProfile, prevName, prevDoc.providerKind)
          await connectTunnelCheck(ctx, previewProfile, prevName, prevDoc.providerKind)
          await sleepWakeCheck(ctx, cleanup, previewProfile, prevName)
          return {
            providerKind: prevDoc.providerKind,
            dnsMs: dns.dnsMs,
            httpsStatus: dns.httpsStatus,
            probedTargets: iso.probedTargets,
          }
        }),
      )
    }

    return results
  },
}
