import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-t3-runtime-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
process.env.HOME = TMP

const { makeEngine } = await import("../src/core/engine.ts")
const { resolveProfile } = await import("../src/core/config.ts")
const { Store } = await import("../src/core/state.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { ssh } = await import("../src/plugins/ssh/index.ts")
const { t3Runtime, buildT3RuntimeImageStep } = await import("../src/plugins/t3-runtime/index.ts")
const { fakeProvider } = await import("./fake-provider.ts")

const loadToml = (name: string, text: string) => {
  const path = join(TMP, name)
  writeFileSync(path, text)
  return tomlRoot(path)
}

const BASE_TOML = `
[profiles.a.modal]
profile = "m"
[profiles.a.ssh]
enabled = true
[profiles.a.t3]
enabled = false
`

describe("t3-runtime plugin", () => {
  test("is off by default in config.toml, requires [ssh], and rejects [t3] enabled = true", () => {
    const offProfile = loadToml("off.toml", BASE_TOML).profile("a")
    expect(offProfile.plugins.map((p) => p.id)).not.toContain("t3-runtime")

    const onProfile = loadToml(
      "on.toml",
      `${BASE_TOML}\n[profiles.a.t3_runtime]\nenabled = true\n`,
    ).profile("a")
    expect(onProfile.plugins.map((p) => p.id)).toContain("t3-runtime")
    expect(onProfile.plugins.map((p) => p.id)).not.toContain("t3")

    expect(() =>
      loadToml(
        "no-ssh.toml",
        `[profiles.a.modal]\nprofile = "m"\n[profiles.a.tailscale]\nenabled = true\ntailnet = "x.ts.net"\n[profiles.a.t3]\nenabled = false\n[profiles.a.t3_runtime]\nenabled = true\n`,
      ).profile("a"),
    ).toThrow(/requires|needs \[ssh\]/)

    expect(() =>
      loadToml(
        "both-t3.toml",
        `[profiles.a.modal]\nprofile = "m"\n[profiles.a.ssh]\nenabled = true\n[profiles.a.t3]\nenabled = true\n[profiles.a.t3_runtime]\nenabled = true\n`,
      ).profile("a"),
    ).toThrow(/conflicts with \[t3\]/)
  })

  test("emits late order image layer with stripped client stub and pre-migrated sqlite template", async () => {
    const plugin = t3Runtime(
      { version: "auto", stripClient: true, prestart: true, releaseBaseUrl: "https://example.test/dl" },
      { desktopVersion: () => "0.1.13" },
    )
    const provider = fakeProvider()
    const profile = resolveProfile("a", {
      provider: provider.definition,
      plugins: [ssh(), plugin],
    })
    const store = new Store(":memory:")
    const engine = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

    const plan = await Effect.runPromise(engine.plan("demo"))
    const step = plan.image.steps.find((s) => s.id === "t3-runtime")
    expect(step).toBeDefined()
    expect(plan.image.steps.map((s) => s.id).indexOf("t3-runtime")).toBeGreaterThan(
      plan.image.steps.map((s) => s.id).indexOf("cli-tools"),
    )
    expect((await plugin.image?.({ settings: {} as never } as never))?.[0]?.order).toBe(87)
    const cmd = step!.commands[0]!
    expect(cmd).toContain("https://example.test/dl/v0.1.13")
    expect(cmd).toContain("--strip-components=1")
    expect(cmd).toContain('"/opt/t3/runtime/versions/0.1.13"')
    expect(cmd).toContain("client/index.html")
    expect(cmd).toContain("auth session list --base-dir")
    expect(cmd).toContain("/opt/t3/template/statev2-0.1.13.sqlite")

    const unstripped = buildT3RuntimeImageStep({
      version: "0.1.13",
      stripClient: false,
      releaseBaseUrl: "https://example.test/dl",
    })
    expect(unstripped.commands[0]!).not.toContain("rm -rf \"$dest/client\"")

    expect(plan.guest.env.SBX_T3_RUNTIME_VERSION).toBe("0.1.13")
    expect(plan.guest.env.SBX_T3_RUNTIME_PRESTART).toBe("1")
    expect(plan.guest.files).toContain("/run/sbx/person.d/zz-t3-runtime.sh")
    expect(plan.guest.files).toContain("/run/sbx/t3-runtime/launch.py")
    const guestSpec = await plugin.guest?.({
      sandbox: { name: "demo", repos: [], workdir: "/work", firstBoot: true },
      registry: { agents: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } },
      local: { get: () => undefined, set: () => {} },
      settings: {} as never,
    } as never)
    expect("files" in (guestSpec ?? {}) ? (guestSpec as { files?: ReadonlyArray<{ path: string; mode?: string }> }).files?.find((f) => f.path === "/run/sbx/t3-runtime/launch.py")?.mode : undefined).toBe("755")
  })

  test("validates bash and python guest scripts and spawns detached process cleanly via launch.py", async () => {
    const personScript = join(import.meta.dir, "../src/plugins/t3-runtime/guest/person.sh")
    const stopScript = join(import.meta.dir, "../src/plugins/t3-runtime/guest/stop.sh")
    const launchScript = join(import.meta.dir, "../src/plugins/t3-runtime/guest/launch.py")

    expect(spawnSync("bash", ["-n", personScript], { encoding: "utf8" }).status).toBe(0)
    expect(spawnSync("bash", ["-n", stopScript], { encoding: "utf8" }).status).toBe(0)
    expect(spawnSync("python3", ["-m", "py_compile", launchScript], { encoding: "utf8" }).status).toBe(0)

    const workDir = join(TMP, "launch-check")
    const fakeHome = join(workDir, "home")
    const envFile = join(workDir, "test.env")
    const fakeT3 = join(workDir, "t3")
    const pidFile = join(workDir, "ssh-launch", "sbx-boot.pid")
    const logFile = join(workDir, "ssh-launch", "sbx-boot.log")
    const outDir = join(workDir, "out")
    spawnSync("mkdir", ["-p", fakeHome, outDir])

    writeFileSync(
      envFile,
      [
        "# comment line",
        "SBX_NAME=demo-box",
        "QUOTED_SPACES=hello world 'with' \"quotes\"",
        "PATH=/usr/local/bin:/usr/bin:/bin",
      ].join("\n"),
    )
    writeFileSync(
      fakeT3,
      `#!/usr/bin/env python3
import os, sys, time
with open(${JSON.stringify(join(outDir, "args.txt"))}, "w") as f:
    f.write("\\n".join(sys.argv[1:]))
with open(${JSON.stringify(join(outDir, "env.txt"))}, "w") as f:
    for k in ("HOME", "USER", "T3CODE_NO_BROWSER", "T3CODE_SERVER_BROWSER_SANDBOX", "T3CODE_ENVIRONMENT_LABEL", "QUOTED_SPACES"):
        f.write(f"{k}={os.environ.get(k, '')}\\n")
print("Token: STARTUP123", flush=True)
time.sleep(0.1)
`,
    )
    chmodSync(fakeT3, 0o755)

    const user = process.env.USER || spawnSync("id", ["-un"], { encoding: "utf8" }).stdout.trim()
    const res = spawnSync(
      "python3",
      [launchScript, user, fakeHome, envFile, fakeT3, join(fakeHome, ".t3"), pidFile, logFile],
      { encoding: "utf8" },
    )
    expect(res.status).toBe(0)
    expect(existsSync(pidFile)).toBe(true)
    const spawnedPid = Number(readFileSync(pidFile, "utf8").trim())
    expect(Number.isInteger(spawnedPid) && spawnedPid > 0).toBe(true)

    for (let i = 0; i < 40 && !existsSync(join(outDir, "env.txt")); i++) {
      await Bun.sleep(25)
    }
    expect(readFileSync(join(outDir, "args.txt"), "utf8")).toContain(
      `serve\n--host\n127.0.0.1\n--port\n3773\n--base-dir\n${join(fakeHome, ".t3")}`,
    )
    const capturedEnv = readFileSync(join(outDir, "env.txt"), "utf8")
    expect(capturedEnv).toContain("T3CODE_NO_BROWSER=1")
    expect(capturedEnv).toContain("T3CODE_SERVER_BROWSER_SANDBOX=0")
    expect(capturedEnv).toContain("T3CODE_ENVIRONMENT_LABEL=demo-box")
    expect(capturedEnv).toContain("QUOTED_SPACES=hello world 'with' \"quotes\"")

    for (let i = 0; i < 40 && !readFileSync(logFile, "utf8").includes("Token: STARTUP123"); i++) {
      await Bun.sleep(25)
    }
    expect(readFileSync(logFile, "utf8")).toContain("Token: STARTUP123")
    rmSync(TMP, { recursive: true, force: true })
  })
})
