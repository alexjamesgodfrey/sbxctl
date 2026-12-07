/** The T3 plugin's probe for whether its threads are in use, and its removal guard. */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, Instance, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { buildT3ImageStep, DEFAULT_RELEASE_BASE_URL, t3 } from "../src/plugins/t3/index.ts"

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

    expect(() => t3({ version: "bad version" })).toThrow(/invalid version/)
    expect(() => t3({ releaseBaseUrl: "https://bad url" })).toThrow(/invalid releaseBaseUrl/)
    expect(() => buildT3ImageStep({ version: "../evil", stripClient: false, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })).toThrow(/invalid version/)

    // Verify Dockerfile RUN bash -c script has zero single quotes, passes bash -n, and emits exact /usr/local/bin/t3 wrapper.
    const match = /^RUN bash -euo pipefail -c '([^']*)'$/.exec(cmd)
    expect(match).not.toBeNull()
    const inner = match![1]!
    expect(spawnSync("bash", ["-n"], { input: inner, encoding: "utf8" }).status).toBe(0)
    for (const script of ["boot.sh", "ensure.sh", "person.sh", "post-project.sh", "stop.sh", "activity.sh"]) {
      expect(spawnSync("bash", ["-n", join(import.meta.dir, `../src/plugins/t3/guest/${script}`)], { encoding: "utf8" }).status).toBe(0)
    }
    for (const py of ["launch.py", "sessions.py"]) {
      expect(spawnSync("python3", ["-m", "py_compile", join(import.meta.dir, `../src/plugins/t3/guest/${py}`)], { encoding: "utf8" }).status).toBe(0)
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
})

describe("[t3] per_person = true", () => {
  const perPersonPlugin = (opts: { prestart?: boolean; app?: boolean } = {}) =>
    t3({ version: "0.1.20", perPerson: true, ...opts }, { desktopVersion: () => "0.1.20" })

  test("keeps plugin id 't3', requires ssh, omits clientPorts, and shares the exact same image layer", () => {
    const shared = t3({ version: "0.1.20", stripClient: true }, { desktopVersion: () => "0.1.20" })
    const own = t3({ version: "0.1.20", stripClient: true, perPerson: true }, { desktopVersion: () => "0.1.20" })
    expect(own.id).toBe("t3")
    expect(own.kind).toBe("client")
    expect(own.needs).toEqual(["ssh"])
    expect(own.image!({} as never)).toEqual(shared.image!({} as never))

    const reg = { agents: [], sessionSources: [] as Array<{ harness: string; command: string }>, mcpServers: [], lends: [], forwards: [], clientPorts: [] as Array<{ name: string; port: number }>, edge: { domains: [], hosts: [], secrets: [] } }
    own.register!( { registry: reg } as never )
    expect(reg.clientPorts).toEqual([])
    expect(reg.sessionSources).toEqual([{ harness: "t3", command: "python3 /run/sbx/sessions.d/t3.py" }])
  })

  test("contributes t3-ensure, launch.py (755), zz-t3.sh, stop, post-project, activity, and sessions.py", () => {
    const plugin = perPersonPlugin({ prestart: true })
    const g = guest(plugin)
    expect(g.env).toMatchObject({
      SBX_T3_VERSION: "0.1.20",
      SBX_T3_PER_PERSON: "1",
      SBX_T3_PRESTART: "1",
      SBX_T3_STRIP_CLIENT: "0",
    })
    expect(g.files!.find((f) => f.path === "/run/sbx/t3/launch.py")?.mode).toBe("755")
    expect(g.files!.some((f) => f.path === "/run/sbx/person.d/zz-t3.sh")).toBe(true)
    expect(g.files!.some((f) => f.path === "/run/sbx/sessions.d/t3.py")).toBe(true)
    expect(g.steps!.map((s) => `${s.kind}:${s.order ?? ""}:${s.name}`)).toEqual([
      "boot:25:t3-ensure",
      "stop:10:t3",
      "post:5:t3-project",
      "activity::t3",
    ])
    const offPrestart = guest(perPersonPlugin({ prestart: false }))
    expect(offPrestart.env!.SBX_T3_PRESTART).toBe("0")
  })

  test("bootEvent and ready skip pairing/t3confirm and print the SSH connection hint on first boot or --pair", async () => {
    const plugin = perPersonPlugin()
    const execs: string[] = []
    const said: string[] = []
    const inst: Instance = {
      id: "sb-1",
      exec: async (command: string) => (execs.push(command), { code: 0, stdout: "", stderr: "" }),
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    const sctx = {
      ...ctx,
      sandbox: { ...ctx.sandbox, firstBoot: true },
      registry: {
        ...ctx.registry,
        network: { kind: "ssh", hostname: (n: string) => n, url: async () => "", ssh: { host: (n: string) => `sbx-${n}`, noWakeHost: (n: string) => `sbx-${n}.nowake` } },
      },
      local: { get: () => ({}), set: () => {} },
      say: (m: string) => void said.push(m),
    } as unknown as SandboxContext
    await plugin.bootEvent!(sctx, inst, "t3:ready", { pair: true, open: true })
    await plugin.ready!(sctx, inst, { pair: false, open: true })
    expect(execs).toEqual([])
    expect(said).toHaveLength(1)
    expect(said[0]).toContain("sbx-api")
    expect(said[0]).toContain("sbx-api.nowake")
    expect(said[0]).toContain("Settings → Environments → Add environment → SSH")

    said.length = 0
    await perPersonPlugin({ app: false }).ready!(sctx, inst, { pair: true, open: true })
    expect(said).toEqual([])
  })

  test("beforeRemove checks per-person threads and refuses when unarchived threads exist", async () => {
    const plugin = perPersonPlugin()
    const refused = await plugin.beforeRemove!(
      ctx,
      instance([{ baseDir: "/home/alice/.t3", thread: { threadId: "t1", title: "Alice work", archivedAt: null } }]),
    )
    expect(refused).toContain('"Alice work"')
    expect(
      await plugin.beforeRemove!(
        ctx,
        instance([{ baseDir: "/home/alice/.t3", thread: { threadId: "t1", title: "Alice work", archivedAt: "2026-12-01T00:00:00Z" } }]),
      ),
    ).toBeNull()
  })

  test("launch.py spawns detached t3 serve with env vars and avoids colliding loopback ports", async () => {
    const launchScript = join(import.meta.dir, "../src/plugins/t3/guest/launch.py")
    const workDir = realpathSync(mkdtempSync(join(TMP, "launch-")))
    const fakeHome = join(workDir, "home")
    const workdir = join(workDir, "work")
    const envFile1 = join(workDir, "test1.env")
    const envFile2 = join(workDir, "test2.env")
    const fakeT3 = join(workDir, "t3")
    const pidFile1 = join(workDir, "ssh-launch", "sbx-boot-1.pid")
    const logFile1 = join(workDir, "ssh-launch", "sbx-boot-1.log")
    const outDir1 = join(workDir, "out1")
    const outDir2 = join(workDir, "out2")
    mkdirSync(fakeHome, { recursive: true })
    mkdirSync(workdir, { recursive: true })
    mkdirSync(outDir1, { recursive: true })
    mkdirSync(outDir2, { recursive: true })

    const baseEnv = [
      "# comment line",
      "SBX_NAME=demo-box",
      `SBX_WORKDIR=${workdir}`,
      "QUOTED_SPACES=hello world 'with' \"quotes\"",
      "PATH=/usr/local/bin:/usr/bin:/bin",
    ]
    writeFileSync(envFile1, [...baseEnv, `TEST_OUT_DIR=${outDir1}`].join("\n"))
    writeFileSync(envFile2, [...baseEnv, `TEST_OUT_DIR=${outDir2}`].join("\n"))
    writeFileSync(
      fakeT3,
      `#!/usr/bin/env python3
import os, sys, time
out_dir = os.environ["TEST_OUT_DIR"]
with open(os.path.join(out_dir, "args.txt"), "w") as f:
    f.write("\\n".join(sys.argv[1:]))
with open(os.path.join(out_dir, "env.txt"), "w") as f:
    f.write(f"CWD={os.getcwd()}\\n")
    for k in ("HOME", "USER", "T3CODE_NO_BROWSER", "T3CODE_SERVER_BROWSER_SANDBOX", "T3CODE_ENVIRONMENT_LABEL", "QUOTED_SPACES"):
        f.write(f"{k}={os.environ.get(k, '')}\\n")
print("Token: STARTUP123", flush=True)
time.sleep(0.05)
`,
    )
    chmodSync(fakeT3, 0o755)

    const user = process.env.USER || spawnSync("id", ["-un"], { encoding: "utf8" }).stdout.trim()
    const res1 = spawnSync("python3", [launchScript, user, fakeHome, envFile1, fakeT3, join(fakeHome, ".t3"), pidFile1, logFile1], {
      encoding: "utf8",
    })
    expect(res1.status).toBe(0)
    expect(existsSync(pidFile1)).toBe(true)
    const spawnedPid = Number(readFileSync(pidFile1, "utf8").trim())
    expect(Number.isInteger(spawnedPid) && spawnedPid > 0).toBe(true)

    for (let i = 0; i < 40 && !existsSync(join(outDir1, "env.txt")); i++) await Bun.sleep(25)
    const args1 = readFileSync(join(outDir1, "args.txt"), "utf8").trim().split("\n")
    expect(args1.slice(0, 3)).toEqual(["serve", "--host", "127.0.0.1"])
    expect(args1[3]).toBe("--port")
    const port1 = Number(args1[4])
    expect(port1).toBeGreaterThanOrEqual(3773)
    expect(args1.slice(5)).toEqual(["--base-dir", join(fakeHome, ".t3")])

    const capturedEnv = readFileSync(join(outDir1, "env.txt"), "utf8")
    expect(capturedEnv).toContain(`CWD=${workdir}`)
    expect(capturedEnv).toContain("T3CODE_NO_BROWSER=1")
    expect(capturedEnv).toContain("T3CODE_SERVER_BROWSER_SANDBOX=0")
    expect(capturedEnv).toContain("T3CODE_ENVIRONMENT_LABEL=demo-box")
    expect(capturedEnv).toContain("QUOTED_SPACES=hello world 'with' \"quotes\"")

    for (let i = 0; i < 40 && !readFileSync(logFile1, "utf8").includes("Token: STARTUP123"); i++) await Bun.sleep(25)
    expect(readFileSync(logFile1, "utf8")).toContain("Token: STARTUP123")

    // Hold port1 with a real listening socket and ensure a second launch picks a different free port.
    const blocker = createServer()
    await new Promise<void>((resolve) => blocker.listen(port1, "127.0.0.1", () => resolve()))
    try {
      const pidFile2 = join(workDir, "ssh-launch", "sbx-boot-2.pid")
      const logFile2 = join(workDir, "ssh-launch", "sbx-boot-2.log")
      const res2 = spawnSync("python3", [launchScript, user, fakeHome, envFile2, fakeT3, join(fakeHome, ".t3"), pidFile2, logFile2], {
        encoding: "utf8",
      })
      expect(res2.status).toBe(0)
      for (let i = 0; i < 40 && !existsSync(join(outDir2, "args.txt")); i++) await Bun.sleep(25)
      const args2 = readFileSync(join(outDir2, "args.txt"), "utf8").trim().split("\n")
      const port2 = Number(args2[4])
      expect(port2).toBeGreaterThan(port1)
    } finally {
      blocker.close()
    }
  })

  test.skipIf(!hasJq)("activity.sh and sessions.py aggregate across multiple per-person base dirs", () => {
    const root = realpathSync(mkdtempSync(join(TMP, "multi-")))
    const binDir = join(root, "bin")
    const aliceBase = join(root, "home/alice/.t3")
    const bobBase = join(root, "home/bob/.t3")
    mkdirSync(binDir, { recursive: true })
    mkdirSync(aliceBase, { recursive: true })
    mkdirSync(bobBase, { recursive: true })

    writeFileSync(
      join(binDir, "t3"),
      `#!/bin/bash
cmd="$1 $2"
tid="$3"
base=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --base-dir) base="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$cmd" = "thread list" ]; then
  if [ "$base" = "${aliceBase}" ]; then
    cat "${root}/alice-threads.json"
  else
    cat "${root}/bob-threads.json"
  fi
elif [ "$cmd" = "thread show" ]; then
  echo "[user] from $base: $tid"
fi
`,
      { mode: 0o755 },
    )

    writeFileSync(join(root, "alice-threads.json"), JSON.stringify([{ threadId: "a1", title: "Alice idle", status: "completed", updatedAt: "2026-01-01T10:00:00Z" }]))
    writeFileSync(join(root, "bob-threads.json"), JSON.stringify([{ threadId: "b1", title: "Bob running", status: "running", updatedAt: "2026-01-02T10:00:00Z" }]))

    const activityScript = join(import.meta.dir, "../src/plugins/t3/guest/activity.sh")
    const env = {
      PATH: `${binDir}:${process.env.PATH ?? ""}`,
      SBX_WORKDIR: "/work/app",
      SBX_T3_PER_PERSON: "1",
      SBX_T3_BASE_DIRS: `${aliceBase}:${bobBase}`,
    }
    expect(spawnSync("bash", [activityScript], { encoding: "utf8", env }).stdout.trim()).toBe("busy")

    writeFileSync(join(root, "bob-threads.json"), JSON.stringify([{ threadId: "b1", title: "Bob idle", status: "completed", updatedAt: "2026-01-02T10:00:00Z" }]))
    expect(spawnSync("bash", [activityScript], { encoding: "utf8", env }).stdout.trim()).toBe(String(Date.parse("2026-01-02T10:00:00Z") / 1000))

    const sessionsScript = join(import.meta.dir, "../src/plugins/t3/guest/sessions.py")
    const exported = spawnSync("python3", [sessionsScript], { input: JSON.stringify({ a1: "2026-01-01T10:00:00Z" }), encoding: "utf8", env })
    expect(exported.status).toBe(0)
    const rows = exported.stdout.trim().split("\n").map((l) => JSON.parse(l))
    expect(rows).toEqual([
      {
        id: "b1",
        title: "Bob idle",
        updatedAt: "2026-01-02T10:00:00Z",
        createdAt: "",
        cwd: "/work/app",
        transcript: `[user] from ${bobBase}: b1\n`,
      },
    ])
  })
})
