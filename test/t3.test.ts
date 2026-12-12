/** The T3 plugin's probe for whether its threads are in use, and its removal guard. */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, Instance, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { STATE_DIR } from "../src/core/host.ts"
import { autoVersion, buildT3ImageStep, DEFAULT_RELEASE_BASE_URL, t3 } from "../src/plugins/t3/index.ts"

const guest = (plugin: SandboxPlugin) => plugin.guest!({ registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } }, sandbox: { name: "api" } } as never) as GuestContribution

const ctx = { sandbox: { name: "api", workdir: "/work/app", repos: ["app"], repo: null, branch: null, firstBoot: false }, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } } } as unknown as SandboxContext

/** An instance whose `t3 thread list` prints `threads` (or fails when given null). */
const instance = (threads: unknown[] | null): Instance => ({
  id: "sb-1",
  exec: async () => (threads === null ? { code: 1, stdout: "", stderr: "t3 is down" } : { code: 0, stdout: JSON.stringify(threads), stderr: "" }),
  tunnelUrl: async () => "", connectToken: async () => ({ url: "", token: "" }), sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
})

// The probe runs inside the sandbox; here it runs under this machine's bash and jq, against a
// `t3` that prints what the test gives each project.
const TMP = mkdtempSync(join(tmpdir(), "sbx-t3-test-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
const hasJq = spawnSync("jq", ["--version"]).status === 0

describe.skipIf(!hasJq)("the activity probe", () => {
  const probe = (guest(t3()).steps ?? []).find((s) => s.kind === "activity")!
  let run = 0
  /** What the probe prints when `t3 thread list` answers with `projects[<dir>]` (absent: it fails). */
  const probed = (projects: Record<string, unknown[]>, repoDirs = "") => {
    const dir = join(TMP, `run-${++run}`)
    mkdirSync(join(dir, "bin"), { recursive: true })
    for (const [project, threads] of Object.entries(projects)) writeFileSync(join(dir, `${project.replaceAll("/", "_")}.json`), JSON.stringify(threads))
    // t3 thread list --json --project DIR --base-dir /root/.t3
    writeFileSync(join(dir, "bin/t3"), `#!/bin/bash\necho "$5" >> '${dir}/asked'\ncat "${dir}/$(echo "$5" | tr / _).json" 2>/dev/null || { echo "No T3 Code project matches"; exit 1; }\n`, { mode: 0o755 })
    const done = spawnSync("bash", ["-c", probe.script], { env: { PATH: `${join(dir, "bin")}:${process.env.PATH}`, SBX_WORKDIR: "/work/app", SBX_REPO_DIRS: repoDirs }, encoding: "utf8" })
    return { out: done.stdout.trim(), asked: existsSync(join(dir, "asked")) ? readFileSync(join(dir, "asked"), "utf8").trim().split("\n") : [] }
  }

  test("it reports under the plugin's name", () => {
    expect(probe.name).toBe("t3")
  })

  test("a running thread means busy", () => {
    expect(probed({ "/work/app": [{ status: "running", updatedAt: "2026-01-01T00:00:00.000Z" }] }).out).toBe("busy")
  })

  test("so does a thread with pending background tasks", () => {
    expect(probed({ "/work/app": [{ status: "completed", pendingBackgroundTasks: [{ id: "task" }], updatedAt: "2026-01-01T00:00:00.000Z" }] }).out).toBe("busy")
  })

  test("an empty list of pending tasks is not busy: the last change counts, as an epoch second", () => {
    const threads = [
      { status: "completed", pendingBackgroundTasks: [], updatedAt: "2026-01-01T10:00:00.123Z" },
      { status: "completed", pendingBackgroundTasks: [], updatedAt: "2026-01-02T10:00:00Z" },
    ]
    expect(probed({ "/work/app": threads }).out).toBe(String(Date.parse("2026-01-02T10:00:00Z") / 1000))
  })

  test("every repo's project is asked once, and one that isn't a project doesn't spoil the rest", () => {
    const result = probed(
      { "/work/app": [{ status: "completed", updatedAt: "2026-01-01T00:00:00Z" }], "/work/tools": [{ status: "running" }] },
      "/work/app /work/tools /work/notes",
    )
    expect(result.asked).toEqual(["/work/app", "/work/tools", "/work/notes"])
    expect(result.out).toBe("busy")
  })

  test("no threads, or a server that can't be asked: nothing to say", () => {
    expect(probed({ "/work/app": [] }).out).toBe("")
    expect(probed({}).out).toBe("")
  })
})

describe("the agents T3 runs", () => {
  const agents = [
    { id: "codex", name: "Codex", command: "codex -m gpt-x", model: "gpt-x" },
    { id: "claude", name: "Claude", command: "claude" },
    // One T3 has no provider for, and one named like something every object has.
    { id: "aider", name: "Aider", command: "aider" },
    { id: "toString", name: "Odd", command: "odd" },
  ]
  const made = (plugin: SandboxPlugin, list: unknown[]) =>
    plugin.guest!({ registry: { agents: list, mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } }, sandbox: { name: "api" } } as never) as GuestContribution
  const listed = (contribution: GuestContribution) => JSON.parse(contribution.files!.find((f) => f.path === "/run/sbx/t3/agents.json")!.content)

  test("T3 knows its own provider for each agent by the agent's id; an agent says nothing about T3", () => {
    const contribution = made(t3(), agents)
    expect(contribution.env!.SBX_T3_PROVIDERS).toBe("codex claudeAgent")
    expect(listed(contribution)).toEqual([
      { name: "Codex", provider: "codex", model: "gpt-x" },
      { name: "Claude", provider: "claudeAgent" },
    ])
  })

  test("the first-boot threads are off unless asked for", () => {
    expect(made(t3(), agents).env!.SBX_WELCOME_THREADS).toBe("0")
    expect(made(t3({ welcomeThreads: true }), agents).env!.SBX_WELCOME_THREADS).toBe("1")
  })

  test("an agent T3 has no provider for gets none, and no first-boot thread", () => {
    const contribution = made(t3(), [agents[2]])
    expect(contribution.env!.SBX_T3_PROVIDERS).toBe("")
    expect(listed(contribution)).toEqual([])
    // The first-boot step reads T3's own list, not the registry's.
    const welcome = contribution.steps!.find((s) => s.name === "t3-welcome")!.script
    expect(welcome).toContain("/run/sbx/t3/agents.json")
    expect(welcome).not.toContain("t3Provider")
  })

  test("a profile can say which of T3's providers runs an agent of its own", () => {
    const contribution = made(t3({ providers: { aider: "opencode", claude: "opencode" } }), agents)
    expect(contribution.env!.SBX_T3_PROVIDERS).toBe("codex opencode")
    expect(listed(contribution).map((a: { name: string; provider: string }) => `${a.name}:${a.provider}`)).toEqual(["Codex:codex", "Claude:opencode", "Aider:opencode"])
  })
})

describe("the removal guard", () => {
  const guard = (handle: Instance | null) => Promise.resolve(t3().beforeRemove!(ctx, handle))

  test("an asleep sandbox can't be checked: removing it goes ahead and says what is kept", async () => {
    const said: string[] = []
    expect(await Promise.resolve(t3().beforeRemove!({ ...ctx, say: (m: string) => void said.push(m) }, null))).toBeNull()
    expect(said[0]).toStartWith("api is asleep, so its threads weren't checked.")
    expect(said[0]).toContain("`sbx up api` first")
  })

  test("unarchived threads are named", async () => {
    expect(await guard(instance([{ threadId: "t1", title: "Fix login", archivedAt: null }]))).toContain('"Fix login"')
  })

  test("with every thread archived, removal goes ahead", async () => {
    expect(await guard(instance([{ threadId: "t1", title: "Fix login", archivedAt: "2026-01-01T00:00:00Z" }]))).toBeNull()
  })
})

describe("[t3] app = false", () => {
  test("T3 Code on this machine is left alone: no pairing, no links, even on a first boot", async () => {
    const execs: string[] = []
    const inst = { ...instance([]), exec: async (command: string) => (execs.push(command), { code: 0, stdout: "", stderr: "" }) } as Instance
    let paired: unknown = "untouched"
    const local = { get: () => ({}), set: (patch: Record<string, unknown>) => void (paired = patch.paired) }
    await t3({ app: false }).ready!({ ...ctx, local } as unknown as SandboxContext, inst, { pair: true, open: true })
    expect(execs).toEqual([])
    expect(paired).toBe("untouched")
    // The sandbox still runs its T3 server.
    expect(((await t3({ app: false }).guest!(ctx)) as GuestContribution).steps!.some((s) => s.kind === "boot" && s.name === "t3")).toBe(true)
  })

  test("t3.image() bakes standalone release runtime + wrapper + sqlite template and open:false skips desktopSessions", async () => {
    const plugin = t3({ version: "0.1.20" }, { desktopVersion: () => "0.1.20" })
    const step = plugin.image!({} as never)[0]!
    expect(step.id).toBe("t3")
    expect(step.order).toBe(40)
    const cmd = step.commands[0]!
    expect(cmd).toContain("SHA256SUMS")
    expect(cmd).toContain('"/opt/t3/runtime/versions/0.1.20"')
    expect(cmd).toContain("/usr/local/bin/t3")
    expect(cmd).toContain("/opt/t3/template/statev2-0.1.20.sqlite")
    expect(cmd).toContain("chmod -R a+rX /opt/t3")
    expect(cmd).not.toContain('rm -rf "$dest/client"')

    const stripped = buildT3ImageStep({ version: "0.1.20", stripClient: true, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })
    expect(stripped.commands[0]!).toContain('rm -rf "$dest/client"')
    expect(stripped.commands[0]!).toContain("client/index.html")

    const unpinned = t3({}, { desktopVersion: () => "" })
    expect(unpinned.image!({} as never)[0]!.commands).toEqual(["RUN npm i -g t3 && t3 --version"])
    // "auto" follows the app here only to a version upstream releases; a fork's gets the latest.
    expect(autoVersion("0.1.20", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.20")
    expect(autoVersion("0.1.9-nightly.20261111.4515", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.9-nightly.20261111.4515")
    expect(autoVersion("0.1.9-preview.20261111.4511", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.9-preview.20261111.4511")
    expect(autoVersion("0.1.15-s3.4", DEFAULT_RELEASE_BASE_URL)).toBe("")
    expect(autoVersion("0.1.15-s3.4", "https://releases.example.com/fork")).toBe("0.1.15-s3.4")
    expect(t3({}, { desktopVersion: () => "0.1.15-s3.4" }).image!({} as never)[0]!.commands).toEqual(["RUN npm i -g t3 && t3 --version"])

    expect(() => t3({ version: "bad version" })).toThrow(/invalid version/)
    expect(() => t3({ releaseBaseUrl: "https://bad url" })).toThrow(/invalid releaseBaseUrl/)
    expect(() => buildT3ImageStep({ version: "../evil", stripClient: false, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })).toThrow(/invalid version/)

    // Verify Dockerfile RUN bash -c script has zero single quotes, passes bash -n, and emits exact /usr/local/bin/t3 wrapper.
    const match = /^RUN bash -euo pipefail -c '([^']*)'$/.exec(cmd)
    expect(match).not.toBeNull()
    const inner = match![1]!
    expect(spawnSync("bash", ["-n"], { input: inner, encoding: "utf8" }).status).toBe(0)
    for (const script of ["boot.sh", "post-project.sh", "stop.sh", "activity.sh"]) {
      expect(spawnSync("bash", ["-n", join(import.meta.dir, `../src/plugins/t3/guest/${script}`)], { encoding: "utf8" }).status).toBe(0)
    }
    const wrapperLine = inner.split("; ").find((part) => part.includes("> /usr/local/bin/t3"))!
    const wrapperOut = join(TMP, "wrapper-t3")
    const ran = spawnSync("sh", ["-c", `bash -euo pipefail -c '${wrapperLine.replace("/usr/local/bin/t3", wrapperOut)}'`], { encoding: "utf8" })
    expect(ran.status).toBe(0)
    expect(readFileSync(wrapperOut, "utf8")).toBe('#!/bin/sh\nexec /opt/t3/runtime/versions/0.1.20/t3 "$@"\n')

    const execs: string[] = []
    const inst: Instance = {
      id: "sb-1",
      exec: async (command: string) => {
        execs.push(command)
        return { code: 0, stdout: "Pairing URL: http://127.0.0.1:3773/pair#token=ABC\n", stderr: "" }
      },
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    const local = { get: () => ({}), set: () => {} }
    await plugin.ready!({ ...ctx, local, say: () => {} } as unknown as SandboxContext, inst, { pair: true, open: false })
    expect(execs.some((c) => c.includes("auth session list"))).toBe(false)
    expect(execs.some((c) => c.includes(" pair "))).toBe(true)
  })

  test("bootEvent('t3:ready') starts t3 pair early and ready() reuses it without a second exec", async () => {
    const plugin = t3({ version: "0.1.20" }, { desktopVersion: () => "0.1.20" })
    const execs: string[] = []
    const said: string[] = []
    let pairedVal: unknown
    const inst: Instance = {
      id: "sb-1",
      exec: async (command: string) => {
        execs.push(command)
        return { code: 0, stdout: "Pairing URL: http://127.0.0.1:3773/pair#token=EARLY\n", stderr: "" }
      },
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    const local = { get: () => ({}), set: (patch: Record<string, unknown>) => void (pairedVal = patch.paired) }
    const sctx = { ...ctx, local, say: (m: string) => void said.push(m) } as unknown as SandboxContext
    await plugin.bootEvent!(sctx, inst, "t3:ready", { pair: true, open: false })
    expect(execs).toHaveLength(1)
    await plugin.ready!(sctx, inst, { pair: true, open: false })
    expect(execs).toHaveLength(1)
    expect(pairedVal).toBe(false)
  })

  test("SBX_T3_WANT_PAIR is only 1 on firstBoot when app is enabled and not unattended", async () => {
    const mk = (sandboxOver: Record<string, unknown>, opts = {}) =>
      (t3(opts, { desktopVersion: () => "" }).guest!({
        ...ctx,
        sandbox: { ...ctx.sandbox, ...sandboxOver },
      } as unknown as SandboxContext) as GuestContribution).env!.SBX_T3_WANT_PAIR

    expect(mk({ firstBoot: true })).toBe("1")
    expect(mk({ firstBoot: false })).toBe("0")
    expect(mk({ firstBoot: true, unattended: true })).toBe("0")
    expect(mk({ firstBoot: true }, { app: false })).toBe("0")
  })

  test("L3: t3/guest/boot.sh parses Pairing URL without trailing newline and omits t3-pair-url when SBX_STREAM_FD is set", () => {
    const bootSh = readFileSync(join(import.meta.dir, "../src/plugins/t3/guest/boot.sh"), "utf8")
    const blockStart = bootSh.indexOf('if [ "${SBX_T3_WANT_PAIR:-1}" = "1" ]')
    const blockEnd = bootSh.indexOf('\nevent "t3:ready"')
    expect(blockStart).toBeGreaterThan(-1)
    expect(blockEnd).toBeGreaterThan(blockStart)
    const snippet = bootSh.slice(blockStart, blockEnd)

    const dir = mkdtempSync(join(TMP, "l3-"))
    const logPath = join(dir, "t3.log")
    const pairPath = join(dir, "t3-pair-url")
    const streamOut = join(dir, "stream.out")
    // Write Pairing URL WITHOUT trailing newline.
    writeFileSync(logPath, "starting\nPairing URL: https://t3.example/pair#tok=abc")
    const relocated = snippet.replaceAll("/var/log/t3.log", logPath).replaceAll("/run/sbx/t3-pair-url", pairPath)

    // 1. With SBX_STREAM_FD set, streams P:... and does NOT create t3-pair-url on disk.
    const rStream = spawnSync("bash", ["-c", `unset T3CODE_RELAY_URL\nexport SBX_T3_WANT_PAIR=1\nexec 7>"${streamOut}"\nSBX_STREAM_FD=7\nlog_off=1\nsecret_event() { printf 'P:%s\\n' "$1" >&"$SBX_STREAM_FD"; }\n${relocated}\nexec 7>&-`], { encoding: "utf8" })
    expect(rStream.status).toBe(0)
    expect(readFileSync(streamOut, "utf8").trim()).toBe("P:https://t3.example/pair#tok=abc")
    expect(existsSync(pairPath)).toBe(false)

    // 2. With SBX_STREAM_FD unset, falls back to writing mode-600 t3-pair-url.
    const rFile = spawnSync("bash", ["-c", `unset T3CODE_RELAY_URL SBX_STREAM_FD\nexport SBX_T3_WANT_PAIR=1\nlog_off=1\n${relocated}`], { encoding: "utf8" })
    expect(rFile.status).toBe(0)
    expect(readFileSync(pairPath, "utf8").trim()).toBe("https://t3.example/pair#tok=abc")
  })

  test("beforeSleep archives t3 thread transcripts with bounded concurrency (max 4 in-flight)", async () => {
    const plugin = t3({ version: "0.1.20" }, { desktopVersion: () => "0.1.20" })
    const threads = Array.from({ length: 8 }, (_, i) => ({ threadId: `th-${i}` }))
    const sandboxName = `before-sleep-conc-${process.pid}`
    const archiveDir = join(STATE_DIR, "archive", sandboxName)
    let inFlight = 0
    let maxInFlight = 0
    const inst: Instance = {
      id: "sb-sleep",
      exec: async (command: string) => {
        if (command.startsWith("t3 thread list ")) {
          return { code: 0, stdout: JSON.stringify(threads), stderr: "" }
        }
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await new Promise((r) => setTimeout(r, 15))
        inFlight -= 1
        const match = /t3 thread show '([^']+)'/.exec(command)
        return { code: 0, stdout: `transcript:${match?.[1] ?? "unknown"}`, stderr: "" }
      },
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    try {
      await plugin.beforeSleep!({ ...ctx, sandbox: { ...ctx.sandbox, name: sandboxName } } as unknown as SandboxContext, inst)
      expect(maxInFlight).toBe(4)
      expect(JSON.parse(readFileSync(join(archiveDir, "threads.json"), "utf8"))).toHaveLength(8)
      for (const th of threads) {
        expect(readFileSync(join(archiveDir, `${th.threadId}.txt`), "utf8")).toBe(`transcript:${th.threadId}`)
      }
    } finally {
      rmSync(archiveDir, { recursive: true, force: true })
    }
  })
})

// The aws plugin trusts the edge's current CA in the background on every wake, holding
// /run/sbx/aws-edge-wait while it does. T3's server reads the CA bundle once, so it must start after
// that (#82). Here the boot step's wait and the restart it falls back on run under this machine's bash.
describe("T3 and the edge CA", () => {
  const GUEST = join(import.meta.dir, "../src/plugins/t3/guest")
  const BOOT = readFileSync(join(GUEST, "boot.sh"), "utf8")
  const CA_WATCH = readFileSync(join(GUEST, "ca-watch.sh"), "utf8")
  let run = 0
  const world = () => {
    const root = join(TMP, `edge-${++run}`)
    mkdirSync(join(root, "run"), { recursive: true })
    writeFileSync(join(root, "bundle.crt"), "old CA\n")
    return root
  }
  const moved = (script: string, root: string) =>
    script.replaceAll("/run/sbx", join(root, "run")).replaceAll("/etc/ssl/certs/ca-certificates.crt", join(root, "bundle.crt"))
  const waitFn = BOOT.slice(BOOT.indexOf("t3_wait_edge() {"), BOOT.indexOf("\n}\n", BOOT.indexOf("t3_wait_edge() {")) + 3)
  /** Runs the boot step's wait with a bound of `seconds`: its exit code and how long it took. */
  const waited = async (root: string, seconds: number) => {
    const t0 = performance.now()
    const proc = Bun.spawn(["bash", "-c", `${moved(waitFn, root)}\nt3_wait_edge ${seconds}`])
    const code = await proc.exited
    return { code, ms: performance.now() - t0 }
  }
  const alive = (pid: number) => { try { process.kill(pid, 0); return true } catch { return false } }
  const until = async (ok: () => boolean, ms = 3000) => { for (const t0 = Date.now(); Date.now() - t0 < ms && !ok();) await Bun.sleep(20) }

  test("the T3 server, and its install from GitHub, start only after the wait", () => {
    expect(waitFn).toStartWith("t3_wait_edge() {")
    const waitAt = BOOT.indexOf("if ! t3_wait_edge 60; then")
    expect(waitAt).toBeGreaterThan(0)
    expect(waitAt).toBeLessThan(BOOT.indexOf("setsid bash -c"))
    expect(BOOT.indexOf("t3_wait_edge || true")).toBeLessThan(BOOT.indexOf("curl -fsSL"))
    // Restarted only when it had to start before the CA was settled, by the script shipped with it.
    expect(BOOT).toContain('[ "$T3_EDGE_LATE" = 1 ] && setsid bash /run/sbx/t3/ca-watch.sh "$T3_CA_SUM"')
    expect(BOOT.indexOf("ca-watch.sh")).toBeGreaterThan(BOOT.indexOf("touch /run/sbx/t3-healthy"))
    expect(guest(t3()).files!.find((f) => f.path === "/run/sbx/t3/ca-watch.sh")!.content).toBe(CA_WATCH)
    expect(spawnSync("bash", ["-n"], { input: CA_WATCH, encoding: "utf8" }).status).toBe(0)
    // dockerd reads the bundle once too (ECR pulls go through the edge).
    const docker = readFileSync(join(import.meta.dir, "../src/plugins/docker/guest/boot.sh"), "utf8")
    expect(docker.indexOf("/run/sbx/aws-edge-wait")).toBeGreaterThan(0)
    expect(docker.indexOf("/run/sbx/aws-edge-wait")).toBeLessThan(docker.indexOf("/run/sbx/docker.sh start"))
  })

  test("without the aws plugin, or once the CA is settled, there is no wait", async () => {
    const { code, ms } = await waited(world(), 60)
    expect(code).toBe(0)
    expect(ms).toBeLessThan(1000)
  })

  test("while the CA is refreshed, T3 waits until it is done", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    setTimeout(() => rmSync(join(root, "run/aws-edge-wait")), 400)
    const { code, ms } = await waited(root, 60)
    expect(code).toBe(0)
    expect(ms).toBeGreaterThanOrEqual(400)
    expect(ms).toBeLessThan(5000)
  })

  test("the wait is bounded, and says it gave up", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    const { code, ms } = await waited(root, 1)
    expect(code).toBe(1)
    expect(ms).toBeGreaterThanOrEqual(900)
    expect(ms).toBeLessThan(5000)
  })

  /** A stand-in T3 server, ca-watch.sh started with the bundle's sum from when it started. */
  const watched = (root: string) => {
    const server = Bun.spawn(["sleep", "30"])
    writeFileSync(join(root, "run/t3-serve.pid"), `${server.pid}\n`)
    const sum = spawnSync("bash", ["-c", `cksum < ${join(root, "bundle.crt")}`], { encoding: "utf8" }).stdout.trim()
    const watcher = Bun.spawn(["bash", "-c", moved(CA_WATCH, root), "_", sum], { stdout: "pipe" })
    return { server, watcher }
  }

  test("T3 started too early is restarted once the CA it holds turns out stale", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    const { server, watcher } = watched(root)
    try {
      await Bun.sleep(300)
      expect(alive(server.pid)).toBe(true)   // not while the refresh still runs
      writeFileSync(join(root, "bundle.crt"), "new CA\n")
      rmSync(join(root, "run/aws-edge-wait"))
      expect(await watcher.exited).toBe(0)
      await until(() => !alive(server.pid))
      expect(alive(server.pid)).toBe(false)
      expect(await new Response(watcher.stdout).text()).toContain("the edge CA changed after t3 started; restarting t3")
    } finally { server.kill() }
  })

  test("T3 started too early is left alone when the CA did not change", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    const { server, watcher } = watched(root)
    try {
      setTimeout(() => rmSync(join(root, "run/aws-edge-wait")), 200)
      expect(await watcher.exited).toBe(0)
      expect(alive(server.pid)).toBe(true)
    } finally { server.kill() }
  })
})
