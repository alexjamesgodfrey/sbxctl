/**
 * The guest bundle (src/core/guest.ts): what `assemble` puts together from the plugins'
 * contributions, and the upload script, which is run here for real with bash against a temp
 * directory standing in for the sandbox's /run/sbx.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution } from "../src/core/plugin.ts"
import { tailscaleSsh } from "../src/plugins/tailscale-ssh/index.ts"
import { readUpload } from "./fake-provider.ts"

// core/host.ts reads these when it is first imported: point them at a temp dir before that.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-guest-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { assemble, bootFromStdin, earlyCloneScript, encodeBootPayload, encodeCompactPayload, uploadCompact, uploadScript, waitThenBoot } = await import("../src/core/guest.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const one = (guest: GuestContribution, plugin = "one") => [{ plugin, guest }]
const file = (bundle: { files: ReadonlyMap<string, { content: string; mode: string }> }, path: string) => {
  const found = bundle.files.get(path)
  if (!found) throw new Error(`${path} is not in the bundle (it has ${[...bundle.files.keys()].join(", ")})`)
  return found
}

// ---------------------------------------------------------------- a stand-in for /run/sbx

let roots = 0
/** A fresh directory to play the sandbox's /run/sbx. */
const newRoot = () => {
  const root = join(TMP, `run-sbx-${++roots}`)
  mkdirSync(root)
  return root
}

/**
 * The same script with /run/sbx moved to `root`. File contents travel as base64 between the
 * heredoc markers and are left alone (base64 text may contain "/run/sbx" by chance).
 */
const relocate = (script: string, root: string) => {
  if (!root.startsWith(`${TMP}/`)) throw new Error(`refusing to run a guest script outside the test's temp dir: ${root}`)
  let payload = false
  return script
    .split("\n")
    .map((line) => {
      if (payload) {
        if (line === "SBX_B64") payload = false
        return line
      }
      if (line.endsWith("<<'SBX_B64'")) payload = true
      return line.replaceAll("/run/sbx", root)
    })
    .join("\n")
}

/** Run an upload script as the engine does (`bash -s`, the script on stdin), against `root`. */
const apply = (script: string, root: string) => {
  const moved = relocate(script, root)
  // Nothing may be left that points at the real /run/sbx of this machine.
  expect(moved.split("\n").filter((line) => /^(rm|mkdir|touch|chmod|base64) /.test(line) && line.includes("/run/sbx"))).toEqual([])
  const done = spawnSync("bash", ["-s"], { input: moved, encoding: "utf8" })
  return { code: done.status, stderr: done.stderr, stdout: done.stdout }
}

const relocateRunner = (
  script: string,
  dirs: {
    readonly runSbx: string
    readonly varLib: string
    readonly varLog: string
    readonly nitroDir: string
    readonly profileEnv: string
    readonly etcHosts: string
  },
) => {
  for (const dir of Object.values(dirs)) {
    if (!dir.startsWith(`${TMP}/`)) throw new Error(`refusing to relocate runner outside temp dir: ${dir}`)
  }
  const moved = script
    .replaceAll("/run/sbx-nitro", dirs.nitroDir)
    .replaceAll("/run/sbx", dirs.runSbx)
    .replaceAll("/var/lib/sbx", dirs.varLib)
    .replaceAll("/var/log", dirs.varLog)
    .replaceAll("/etc/profile.d/sbx-env.sh", dirs.profileEnv)
    .replaceAll("/etc/hosts", dirs.etcHosts)
  for (const hostPath of ["/run/sbx-nitro", "/run/sbx", "/var/lib/sbx", "/var/log", "/etc/profile.d/sbx-env.sh", "/etc/hosts"]) {
    const leaked = moved.split("\n").filter((line) => !line.trimStart().startsWith("#") && line.includes(hostPath))
    expect(leaked).toEqual([])
  }
  return moved
}

const mode = (path: string) => (statSync(path).mode & 0o777).toString(8)
const files = (entries: Record<string, string | [content: string, mode: string]>) =>
  new Map(Object.entries(entries).map(([path, value]) => [path, typeof value === "string" ? { content: value, mode: "600" } : { content: value[0], mode: value[1] }]))

/** Source an env file the way the runner does and report the values bash ends up with. */
const sourced = (envFile: string, names: ReadonlyArray<string>) => {
  const done = spawnSync("bash", ["-c", 'set -a; . "$1"; set +a; shift; for name in "$@"; do printf "%s\\0" "${!name-<unset>}"; done', "_", envFile, ...names], { encoding: "utf8" })
  expect(done.stderr).toBe("")
  expect(done.status).toBe(0)
  const values = done.stdout.split("\0").slice(0, -1)
  return Object.fromEntries(names.map((name, i) => [name, values[i]]))
}

const until = async (check: () => boolean, what: string, ms = 5000) => {
  const deadline = Date.now() + ms
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`)
    await new Promise((r) => setTimeout(r, 20))
  }
}

const runRelocatedRunner = async (opts: {
  steps?: Record<string, string>
  postSteps?: Record<string, string>
  env?: string
  binFiles?: Record<string, string>
  extraFiles?: Record<string, { content: string; mode?: number }>
  libFiles?: Record<string, string>
  pathPrefix?: boolean
  waitFor?: (paths: { runSbx: string; varLib: string; varLog: string; profileEnv: string }) => Promise<void>
}) => {
  const root = newRoot()
  const [runSbx, varLib, varLog, nitroDir, profileEnv, etcHosts, binDir] = [
    join(root, "run"), join(root, "lib"), join(root, "log"), join(root, "run-nitro"),
    join(root, "profile-env.sh"), join(root, "hosts"), join(root, "bin"),
  ]
  for (const d of [join(runSbx, "boot.d"), join(runSbx, "post.d"), varLib, nitroDir, varLog, binDir]) mkdirSync(d, { recursive: true })
  const reloc = (s: string) => relocateRunner(s, { runSbx, varLib, varLog, nitroDir, profileEnv, etcHosts })
  writeFileSync(join(runSbx, "env"), opts.env ?? "SBX_NAME='test'\n")
  writeFileSync(join(runSbx, "boot.sh"), reloc(readFileSync(join(import.meta.dir, "../src/core/guest/runner.sh"), "utf8")), { mode: 0o700 })
  for (const [k, s] of Object.entries(opts.steps ?? {})) writeFileSync(join(runSbx, "boot.d", k), reloc(s), { mode: 0o700 })
  for (const [k, s] of Object.entries(opts.postSteps ?? {})) writeFileSync(join(runSbx, "post.d", k), reloc(s), { mode: 0o700 })
  for (const [k, s] of Object.entries(opts.binFiles ?? {})) writeFileSync(join(binDir, k), s, { mode: 0o700 })
  for (const [k, f] of Object.entries(opts.extraFiles ?? {})) writeFileSync(join(root, k), f.content, f.mode ? { mode: f.mode } : undefined)
  for (const [k, s] of Object.entries(opts.libFiles ?? {})) {
    mkdirSync(join(varLib, k, ".."), { recursive: true })
    writeFileSync(join(varLib, k), s, { mode: 0o700 })
  }
  const t0 = performance.now()
  const proc = spawn("bash", [join(runSbx, "boot.sh")], { stdio: "ignore", env: { PATH: `${opts.pathPrefix ? `${binDir}:` : ""}${process.env.PATH ?? ""}` } })
  try {
    await (opts.waitFor ?? (({ runSbx: r }) => until(() => {
      const s = existsSync(join(r, "state")) ? readFileSync(join(r, "state"), "utf8").trim() : ""
      return s === "ready" || s.startsWith("failed:")
    }, "runner state")))({ runSbx, varLib, varLog, profileEnv })
    return { elapsedMs: performance.now() - t0, state: readFileSync(join(runSbx, "state"), "utf8").trim(), runSbx, varLib, varLog, profileEnv, root }
  } finally {
    proc.kill("SIGKILL")
  }
}

// ---------------------------------------------------------------- assemble

describe("assemble", () => {
  test("every bundle has the runner, the stop, sleep and activity scripts, and the environment", () => {
    const bundle = assemble({ SBX_NAME: "api" }, [])
    expect([...bundle.files.keys()].sort()).toEqual(["/run/sbx/activity.sh", "/run/sbx/boot.sh", "/run/sbx/env", "/run/sbx/sleep.sh", "/run/sbx/stop.sh"])
    expect(file(bundle, "/run/sbx/boot.sh")).toEqual({ content: readFileSync(join(import.meta.dir, "../src/core/guest/runner.sh"), "utf8"), mode: "700" })
    for (const name of ["stop", "sleep", "activity"]) {
      expect(file(bundle, `/run/sbx/${name}.sh`)).toEqual({ content: readFileSync(join(import.meta.dir, `../src/core/guest/${name}.sh`), "utf8"), mode: "700" })
    }
    expect(file(bundle, "/run/sbx/env")).toEqual({ content: "SBX_NAME='api'\n", mode: "600" })
    expect(bundle.env).toEqual({ SBX_NAME: "api" })
    expect(bundle.secretNames).toEqual([])
  })

  test("steps land where the runner looks for them, by kind, order and name", () => {
    const bundle = assemble(
      {},
      one({
        steps: [
          { kind: "boot", order: 20, name: "name", script: "echo boot" },
          { kind: "boot", order: 5, name: "early", script: "echo early" },
          { kind: "post", order: 10, name: "setup", script: "echo post" },
          { kind: "stop", order: 40, name: "name", script: "echo stop" },
          { kind: "stop", name: "unordered", script: "echo middle" },
          { kind: "off", name: "name", script: "echo off" },
          { kind: "off", order: 7, name: "numbered", script: "echo off too" },
        ],
      }),
    )
    const steps = Object.fromEntries([...bundle.files].filter(([path]) => path.includes(".d/")).map(([path, f]) => [path, f]))
    expect(steps).toEqual({
      "/run/sbx/boot.d/20-name.sh": { content: "echo boot", mode: "700" },
      "/run/sbx/boot.d/05-early.sh": { content: "echo early", mode: "700" },
      "/run/sbx/post.d/10-setup.sh": { content: "echo post", mode: "700" },
      "/run/sbx/stop.d/40-name.sh": { content: "echo stop", mode: "700" },
      "/run/sbx/stop.d/50-unordered.sh": { content: "echo middle", mode: "700" },
      // An `off` step is found by its plugin's name alone; an order means nothing there.
      "/run/sbx/off.d/name.sh": { content: "echo off", mode: "700" },
      "/run/sbx/off.d/numbered.sh": { content: "echo off too", mode: "700" },
    })
  })

  test("files keep their content and mode; the default mode is private", () => {
    const bundle = assemble(
      {},
      one({
        files: [
          { path: "/run/sbx/agents.json", content: "[]" },
          { path: "/run/sbx/tool.sh", content: "#!/bin/sh\n", mode: "755" },
          { path: "/etc/elsewhere.conf", content: "x = 1\n", mode: "644" },
        ],
      }),
    )
    expect(file(bundle, "/run/sbx/agents.json")).toEqual({ content: "[]", mode: "600" })
    expect(file(bundle, "/run/sbx/tool.sh")).toEqual({ content: "#!/bin/sh\n", mode: "755" })
    expect(file(bundle, "/etc/elsewhere.conf")).toEqual({ content: "x = 1\n", mode: "644" })
  })

  test("the env file has the public and the one-shot values; `env` has the public ones only", () => {
    const bundle = assemble({ SBX_NAME: "api", SBX_REPO: "" }, [
      { plugin: "net", guest: { env: { SBX_NETWORK: "tailscale", SBX_TS_HOSTNAME: "work-api" }, secretEnv: { TS_AUTHKEY: "tskey-auth-one-shot" } } },
      { plugin: "agent", guest: { env: { ANTHROPIC_BASE_URL: "https://models.example:8318" }, secretEnv: { PAIRING_CODE: "123456" } } },
    ])
    // The one-shot values' names are public, so that what passes the environment on can leave them out.
    expect(bundle.env).toEqual({
      SBX_NAME: "api", SBX_REPO: "", SBX_NETWORK: "tailscale", SBX_TS_HOSTNAME: "work-api", ANTHROPIC_BASE_URL: "https://models.example:8318", SBX_ONE_SHOT: "TS_AUTHKEY PAIRING_CODE",
    })
    expect(bundle.secretNames).toEqual(["TS_AUTHKEY", "PAIRING_CODE"])
    expect(JSON.stringify(bundle.env)).not.toContain("tskey-auth-one-shot")
    expect(JSON.stringify(bundle.env)).not.toContain("123456")
    expect(file(bundle, "/run/sbx/env")).toEqual({
      content:
        "SBX_NAME='api'\nSBX_REPO=''\nSBX_NETWORK='tailscale'\nSBX_TS_HOSTNAME='work-api'\nANTHROPIC_BASE_URL='https://models.example:8318'\nSBX_ONE_SHOT='TS_AUTHKEY PAIRING_CODE'\n" +
        "TS_AUTHKEY='tskey-auth-one-shot'\nPAIRING_CODE='123456'\n",
      mode: "600",
    })
    // The one-shot values are in that file and nowhere else.
    for (const [path, f] of bundle.files) if (path !== "/run/sbx/env") expect(f.content).not.toContain("tskey-auth-one-shot")
  })

  test("a later plugin's setting replaces an earlier one's", () => {
    const bundle = assemble({ SBX_NAME: "api" }, [
      { plugin: "first", guest: { env: { EDITOR: "vi", ONLY_FIRST: "1" } } },
      { plugin: "second", guest: { env: { EDITOR: "nvim" } } },
    ])
    expect(bundle.env).toEqual({ SBX_NAME: "api", EDITOR: "nvim", ONLY_FIRST: "1" })
  })

  test("whatever a value contains, bash reads it back unchanged and runs none of it", () => {
    const canary = join(TMP, "canary")
    const values = {
      PLAIN: "hello world",
      EMPTY: "",
      SINGLE: "it's got 'single' quotes",
      DOUBLE: 'say "hi"',
      DOLLAR: "$HOME ${PATH} $(touch " + canary + ") `touch " + canary + "`",
      BACKSLASH: "a\\b\\n \\",
      LINES: "first line\nsecond line\n\nfourth\n",
      EDGES: "  padded  ",
      GLOB: "* ? [a-z] ~ ! # ; & | < > ( )",
      UNICODE: "héllo ✓ 日本語",
      DASH: "-n --flag",
      EQUALS: "a=b=c",
    }
    const secret = { ONE_SHOT: "s3cr'et $(touch " + canary + ")" }
    const bundle = assemble({ SBX_WELCOME_PROMPT: "say 'hello world'" }, one({ env: values, secretEnv: secret }))
    const envFile = join(TMP, "env-under-test")
    writeFileSync(envFile, file(bundle, "/run/sbx/env").content)
    const expected = { SBX_WELCOME_PROMPT: "say 'hello world'", ...values, ...secret }
    expect(sourced(envFile, Object.keys(expected))).toEqual(expected)
    expect(existsSync(canary)).toBe(false)
  })

  test("a one-shot value named SBX_* is refused: those names are kept in the snapshot", () => {
    expect(() => assemble({}, one({ secretEnv: { SBX_TS_AUTHKEY: "tskey" } }, "net"))).toThrow("net: one-shot value SBX_TS_AUTHKEY must not be named SBX_*")
    // Lowercase, or SBX somewhere else in the name, is not that prefix.
    expect(assemble({}, one({ secretEnv: { sbx_key: "a", MY_SBX_KEY: "b", SBXKEY: "c" } })).secretNames).toEqual(["sbx_key", "MY_SBX_KEY", "SBXKEY"])
    // As a public setting the name is fine.
    expect(assemble({}, one({ env: { SBX_TS_HOSTNAME: "work-api" } })).env).toEqual({ SBX_TS_HOSTNAME: "work-api" })
  })

  describe("the same path from two places is refused", () => {
    const clash = (first: GuestContribution, second: GuestContribution) => () => assemble({}, [{ plugin: "first", guest: first }, { plugin: "second", guest: second }])

    test("two plugins, one file", () => {
      expect(clash({ files: [{ path: "/run/sbx/shared.json", content: "1" }] }, { files: [{ path: "/run/sbx/shared.json", content: "2" }] })).toThrow(
        "second: /run/sbx/shared.json is already provided by another plugin",
      )
    })

    test("two plugins, one step", () => {
      const step = { kind: "boot", order: 20, name: "network", script: "true" } as const
      expect(clash({ steps: [step] }, { steps: [step] })).toThrow("second: /run/sbx/boot.d/20-network.sh is already provided by another plugin")
      // An `off` step has no order to tell two apart.
      expect(clash({ steps: [{ kind: "off", order: 1, name: "network", script: "true" }] }, { steps: [{ kind: "off", order: 2, name: "network", script: "true" }] })).toThrow(
        "second: /run/sbx/off.d/network.sh is already provided by another plugin",
      )
    })

    test("a file where another plugin's step goes", () => {
      expect(clash({ files: [{ path: "/run/sbx/boot.d/20-network.sh", content: "true" }] }, { steps: [{ kind: "boot", order: 20, name: "network", script: "true" }] })).toThrow(
        "second: /run/sbx/boot.d/20-network.sh is already provided by another plugin",
      )
    })

    test("a plugin's file where the runner, the stop script or the environment goes", () => {
      for (const path of ["/run/sbx/boot.sh", "/run/sbx/stop.sh", "/run/sbx/env"]) {
        expect(() => assemble({}, one({ files: [{ path, content: "mine" }] }, "greedy"))).toThrow(`greedy: ${path} belongs to sbxctl itself`)
      }
    })

    test("but the same order and name in different kinds, or the same name at different orders, is fine", () => {
      const bundle = assemble({}, [
        { plugin: "first", guest: { steps: [{ kind: "boot", order: 20, name: "network", script: "a" }, { kind: "stop", order: 20, name: "network", script: "b" }] } },
        { plugin: "second", guest: { steps: [{ kind: "boot", order: 21, name: "network", script: "c" }, { kind: "post", order: 20, name: "network", script: "d" }] } },
      ])
      expect([...bundle.files.keys()].filter((p) => p.includes(".d/")).sort()).toEqual([
        "/run/sbx/boot.d/20-network.sh", "/run/sbx/boot.d/21-network.sh", "/run/sbx/post.d/20-network.sh", "/run/sbx/stop.d/20-network.sh",
      ])
    })
  })
})

// ---------------------------------------------------------------- uploadScript

describe("uploadScript", () => {
  test("writes every file with its content and mode", () => {
    const root = newRoot()
    const big = "0123456789abcdef".repeat(20_000) // 320 kB, one long base64 line
    const contents: Record<string, [string, string]> = {
      "/run/sbx/plain.txt": ["plain\n", "600"],
      "/run/sbx/no-newline": ["no newline at the end", "644"],
      "/run/sbx/empty": ["", "600"],
      "/run/sbx/script.sh": ["#!/usr/bin/env bash\necho \"$1\" 'two' `three` $(four)\n", "700"],
      "/run/sbx/tool": ["#!/bin/sh\nexit 0\n", "755"],
      "/run/sbx/crlf.txt": ["one\r\ntwo\r\n", "600"],
      "/run/sbx/unicode.txt": ["héllo ✓ 日本語\n", "600"],
      // Would end the heredoc early if contents were sent as they are.
      "/run/sbx/heredoc.txt": ["before\nSBX_B64\nafter\nEOF\n", "600"],
      "/run/sbx/big.bin": [big, "600"],
      "/run/sbx/deep/er/still/nested.json": ['{"a":1}', "640"],
      "/run/sbx/odd dir/it's here.txt": ["quoted path\n", "600"],
    }
    const result = apply(uploadScript(files(contents)), root)
    expect(result).toEqual({ code: 0, stderr: "", stdout: "" })
    for (const [path, [content, wanted]] of Object.entries(contents)) {
      const local = path.replace("/run/sbx", root)
      expect(readFileSync(local, "utf8")).toBe(content)
      expect(`${path} ${mode(local)}`).toBe(`${path} ${wanted}`)
    }
  })

  test("directories it has to make are private", () => {
    const root = newRoot()
    expect(apply(uploadScript(files({ "/run/sbx/boot.d/20-step.sh": ["true\n", "700"] })), root).code).toBe(0)
    expect(mode(join(root, "boot.d"))).toBe("700")
  })

  test("for a boot: clears what an earlier boot left, then raises the flag", () => {
    const root = newRoot()
    mkdirSync(join(root, "boot.d"))
    writeFileSync(join(root, "boot.d/99-gone-plugin.sh"), "echo should not run again\n")
    writeFileSync(join(root, "state"), "ready\n")
    writeFileSync(join(root, "go-earlierboot"), "")
    const script = uploadScript(files({ "/run/sbx/boot.sh": ["echo boot\n", "700"], "/run/sbx/boot.d/20-step.sh": ["true\n", "700"] }), { flag: "/run/sbx/go-0a1b2c" })
    expect(apply(script, root)).toEqual({ code: 0, stderr: "", stdout: "" })
    expect(readdirSync(root).sort()).toEqual(["boot.d", "boot.sh", "go-0a1b2c"])
    expect(readdirSync(join(root, "boot.d"))).toEqual(["20-step.sh"])
    // The boot starts on the flag, so it must be the very last thing written.
    expect(script.trimEnd().split("\n").at(-1)).toBe("touch '/run/sbx/go-0a1b2c'")
  })

  test("for a boot: an upload that fails part-way does not raise the flag", () => {
    const root = newRoot()
    // The second file needs a directory where the first one is a file.
    const script = uploadScript(files({ "/run/sbx/thing": "a file\n", "/run/sbx/thing/inside": "cannot be written\n", "/run/sbx/later": "never reached\n" }), { flag: "/run/sbx/go-0a1b2c" })
    const result = apply(script, root)
    expect(result.code).not.toBe(0)
    expect(result.stderr).not.toBe("")
    expect(readdirSync(root)).toEqual(["thing"])
  })

  test("without a boot (`sbx setup`): adds to what is there, and raises no flag", () => {
    const root = newRoot()
    writeFileSync(join(root, "state"), "ready\n")
    writeFileSync(join(root, "run-setup.sh"), "old\n")
    const script = uploadScript(files({ "/run/sbx/run-setup.sh": ["new\n", "700"], "/run/sbx/setup/profile.sh": ["echo setup\n", "700"] }))
    expect(apply(script, root).code).toBe(0)
    expect(readdirSync(root).sort()).toEqual(["run-setup.sh", "setup", "state"])
    expect(readFileSync(join(root, "run-setup.sh"), "utf8")).toBe("new\n")
    expect(readFileSync(join(root, "state"), "utf8")).toBe("ready\n")
    expect(script).not.toContain("touch ")
    expect(script).not.toContain("rm -rf")
  })

  test("a whole bundle arrives as the runner expects it", () => {
    const root = newRoot()
    const bundle = assemble({ SBX_NAME: "api", SBX_WELCOME_PROMPT: "say 'hi'\nthen stop" }, [
      { plugin: "net", guest: { env: { SBX_NETWORK: "tailscale" }, secretEnv: { TS_AUTHKEY: "tskey-auth-one-shot" }, steps: [{ kind: "boot", order: 20, name: "net", script: "echo net\n" }, { kind: "stop", order: 50, name: "net", script: "echo bye\n" }] } },
      { plugin: "repo", guest: { files: [{ path: "/run/sbx/agents.json", content: "[]" }], steps: [{ kind: "boot", order: 5, name: "repo", script: "echo repo\n" }, { kind: "boot", order: 60, name: "late", script: "echo late\n" }, { kind: "post", order: 10, name: "setup", script: "echo setup\n" }, { kind: "off", name: "repo", script: "echo off\n" }] } },
    ])
    expect(apply(uploadScript(bundle.files, { flag: "/run/sbx/go-0a1b2c" }), root)).toEqual({ code: 0, stderr: "", stdout: "" })

    for (const [path, wanted] of bundle.files) {
      const local = path.replace("/run/sbx", root)
      expect(readFileSync(local, "utf8")).toBe(wanted.content)
      expect(`${path} ${mode(local)}`).toBe(`${path} ${wanted.mode}`)
    }
    expect(mode(join(root, "env"))).toBe("600")
    expect(sourced(join(root, "env"), ["SBX_NAME", "SBX_WELCOME_PROMPT", "SBX_NETWORK", "TS_AUTHKEY"])).toEqual({
      SBX_NAME: "api", SBX_WELCOME_PROMPT: "say 'hi'\nthen stop", SBX_NETWORK: "tailscale", TS_AUTHKEY: "tskey-auth-one-shot",
    })
    // The runner takes the steps in the order of this glob.
    const inOrder = spawnSync("bash", ["-c", 'for step in "$1"/boot.d/*.sh; do basename "$step"; done', "_", root], { encoding: "utf8" }).stdout.trim().split("\n")
    expect(inOrder).toEqual(["05-repo.sh", "20-net.sh", "60-late.sh"])
    expect(readdirSync(join(root, "post.d"))).toEqual(["10-setup.sh"])
    expect(readdirSync(join(root, "stop.d"))).toEqual(["50-net.sh"])
    expect(readdirSync(join(root, "off.d"))).toEqual(["repo.sh"])
  })

  test("the test double reads an upload back the same way bash writes it", () => {
    // test/fake-provider.ts records uploads without running them; keep it honest against bash.
    const root = newRoot()
    const contents = files({ "/run/sbx/a.txt": ["a\n", "644"], "/run/sbx/empty": "", "/run/sbx/odd dir/it's.sh": ["echo 'x'\n", "700"] })
    const script = uploadScript(contents, { flag: "/run/sbx/go-0a1b2c" })
    expect(apply(script, root).code).toBe(0)
    const read = readUpload(script)
    expect(read.flag).toBe("/run/sbx/go-0a1b2c")
    expect(read.clears).toBe(true)
    expect([...read.files]).toEqual([...contents])
    for (const [path, f] of read.files) expect(readFileSync(path.replace("/run/sbx", root), "utf8")).toBe(f.content)
    expect(readUpload(uploadScript(contents))).toMatchObject({ flag: null, clears: false })
  })
})

// ---------------------------------------------------------------- what the runner keeps

describe("the runner (core/guest/runner.sh)", () => {
  // BUG (src/core/guest/runner.sh:25): the SBX_* settings are kept for later commands with
  //   env | grep '^SBX_' | sed "s/'/'\\''/g; s/=\(.*\)/='\1'/" > /var/lib/sbx/sbx.env
  // Inside the double quotes sed is given '\'' as the replacement, where \' is just a quote, so
  // an apostrophe becomes three quotes and the value no longer closes: for a commit author like
  // "Conan O'Brien" (SBX_GIT_NAME) sourcing the file stops there, and run-setup.sh, the T3 and
  // Rex post-welcome steps and Rex's panes.sh lose every setting after it. And `env | grep`
  // works on lines, so a value of several lines (a welcome prompt) keeps only its first.
  // Suggested fix, which passes this test:
  //   for name in ${!SBX_@}; do printf '%s=%q\n' "$name" "${!name}"; done > /var/lib/sbx/sbx.env
  test("keeps SBX_* settings for later commands whatever they contain, in sh as in bash", () => {
    const runner = readFileSync(join(import.meta.dir, "../src/core/guest/runner.sh"), "utf8")
    const writes = /^sbx_quote=[\s\S]*?^unset sbx_value sbx_quote$/m.exec(runner)?.[0]
    if (!writes) throw new Error("runner.sh no longer writes /var/lib/sbx/sbx.env between sbx_quote= and its unset: adapt this test to how it does")
    const kept = join(TMP, "kept-sbx.env")
    const moved = writes.replace("/var/lib/sbx/sbx.env", `'${kept}'`)
    expect(moved).not.toContain("/var/lib/")
    const values = { SBX_NAME: "api", SBX_GIT_NAME: "Conan O'Brien", SBX_WELCOME_PROMPT: "say hi\nthen list the files", SBX_START_COMMAND: `it's "two" $(no) \`no\` \\ end\ttab`, SBX_REPO: "" }
    const done = spawnSync("bash", ["-c", moved], { env: { PATH: process.env.PATH ?? "", ...values, NOT_AN_SBX_SETTING: "left out" }, encoding: "utf8" })
    expect(done.status).toBe(0)
    expect(sourced(kept, [...Object.keys(values), "NOT_AN_SBX_SETTING"])).toEqual({ ...values, NOT_AN_SBX_SETTING: "<unset>" })
    // /etc/profile.d reads it in every login shell, and `sh -l` is one.
    const sh = spawnSync("sh", ["-euc", `. '${kept}'; printf '%s|%s' "$SBX_START_COMMAND" "$SBX_WELCOME_PROMPT"`], { encoding: "utf8" })
    expect({ out: sh.stdout, err: sh.stderr }).toEqual({ out: `${values.SBX_START_COMMAND}|${values.SBX_WELCOME_PROMPT}`, err: "" })
  })
})

// ---------------------------------------------------------------- the instance's main command

describe("waitThenBoot", () => {
  const until = async (check: () => boolean, what: string, ms = 5000) => {
    const deadline = Date.now() + ms
    while (!check()) {
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`)
      await new Promise((r) => setTimeout(r, 20))
    }
  }

  test("waits for this boot's flag, not an earlier boot's, then runs the uploaded runner", async () => {
    const root = join(TMP, "run-sbx-main") // the command makes it itself
    const started = join(TMP, "main-started")
    const [shell, flag, line] = waitThenBoot("0a1b2c")
    expect([shell, flag]).toEqual(["bash", "-c"])
    const main = spawn("bash", ["-c", relocate(line!, root)], { stdio: "ignore" })
    try {
      await until(() => existsSync(root), "the command to make its directory")
      // A flag left by an earlier boot, and the runner already in place: still nothing may start.
      writeFileSync(join(root, "go-earlierboot"), "")
      writeFileSync(join(root, "boot.sh"), `echo early > '${started}'\n`)
      await new Promise((r) => setTimeout(r, 700))
      expect(existsSync(started)).toBe(false)
      expect(main.exitCode).toBeNull()

      const upload = uploadScript(files({ "/run/sbx/boot.sh": [`echo "ran as $0" > '${started}'\n`, "700"] }), { flag: "/run/sbx/go-0a1b2c" })
      expect(apply(upload, root).code).toBe(0)
      await until(() => existsSync(started) && readFileSync(started, "utf8") !== "", "the runner to start")
      expect(readFileSync(started, "utf8")).toBe(`ran as ${root}/boot.sh\n`)
    } finally {
      main.kill("SIGKILL")
    }
  })

  test("prefers /opt/t3 over /root/.t3 when pre-warming the T3 binary", () => {
    const [, , line] = waitThenBoot("0a1b2c")
    expect(line).toContain("/opt/t3/runtime/versions/*/t3")
    expect(line).toContain("/root/.t3/runtime/versions/*/t3")
    expect(line!.indexOf("/opt/t3/runtime/versions/*/t3")).toBeLessThan(line!.indexOf("/root/.t3/runtime/versions/*/t3"))
  })
})

describe("uploadCompact", () => {
  test("writes every file with its content and mode and raises the boot flag last", () => {
    const root = newRoot()
    const big = "0123456789abcdef".repeat(20_000)
    const contents: Record<string, [string, string]> = {
      [`${root}/plain.txt`]: ["plain\n", "600"],
      [`${root}/empty`]: ["", "600"],
      [`${root}/unicode.txt`]: ["héllo ✓ 日本語\n", "644"],
      [`${root}/big.bin`]: [big, "600"],
      [`${root}/odd dir/it's here.txt`]: ["quoted path\n", "755"],
    }
    const script = uploadCompact(files(contents), { flag: `${root}/go-0a1b2c` })
    const moved = script
      .replace("rm -rf /run/sbx/* 2>/dev/null || true", `rm -rf '${root}'/* 2>/dev/null || true`)
      .replace("mkdir -p /run/sbx", `mkdir -p '${root}'`)
    const result = spawnSync("bash", ["-s"], { input: moved, encoding: "utf8" })
    expect({ code: result.status, stderr: result.stderr, stdout: result.stdout }).toEqual({ code: 0, stderr: "", stdout: "" })
    for (const [path, [content, wanted]] of Object.entries(contents)) {
      expect(readFileSync(path, "utf8")).toBe(content)
      expect(`${path} ${mode(path)}`).toBe(`${path} ${wanted}`)
    }
    expect(existsSync(join(root, "go-0a1b2c"))).toBe(true)
    expect(script.trimEnd().split("\n").at(-1)).toBe(`touch '${root}/go-0a1b2c'`)
  })

  test("watch: true emits __SBX_UPLOADED__, streams events and states, and exits on ready", async () => {
    const root = newRoot()
    const script = uploadCompact(files({ [`${root}/a.txt`]: ["ok\n", "600"] }), { flag: `${root}/go-0a1b2c`, watch: true })
    const moved = script
      .replace("rm -rf /run/sbx/* 2>/dev/null || true", `rm -rf '${root}'/* 2>/dev/null || true`)
      .replace("mkdir -p /run/sbx", `mkdir -p '${root}'`)
      .replaceAll("/run/sbx/events", `${root}/events`)
      .replaceAll("/run/sbx/t3-pair-url", `${root}/t3-pair-url`)
      .replaceAll("/run/sbx/state", `${root}/state`)
    const proc = spawn("bash", ["-s"], { stdio: ["pipe", "pipe", "pipe"] })
    let stdout = ""
    let stderr = ""
    let ended = false
    let look = () => {}
    proc.stdout.on("data", (chunk) => ((stdout += String(chunk)), look()))
    proc.stderr.on("data", (chunk) => (stderr += String(chunk)))
    const exit = new Promise<number | null>((resolve) => proc.once("close", (code) => ((ended = true), look(), resolve(code))))
    /**
     * Until the watcher has printed `line`. It looks at the files every so often, and a state that
     * is written over before it looked is one it never saw: so each step here waits for the one
     * before it to have been seen, however slow the machine is.
     */
    const printed = (line: string) =>
      new Promise<void>((resolve, reject) => {
        look = () => {
          if (stdout.split("\n").includes(line)) resolve()
          else if (ended) reject(new Error(`the watcher ended without printing ${line}: ${JSON.stringify(stdout)} ${stderr}`))
        }
        look()
      })
    try {
      proc.stdin.end(moved)
      // The marker comes after the files and the flag: the boot may start.
      await printed("__SBX_UPLOADED__")
      expect(existsSync(`${root}/go-0a1b2c`)).toBe(true)
      expect(readFileSync(`${root}/a.txt`, "utf8")).toBe("ok\n")
      // The boot, as runner.sh writes it: events are added to one file, the state replaces another.
      writeFileSync(`${root}/events`, "ssh:ready\n")
      await printed("E:ssh:ready")
      writeFileSync(`${root}/state`, "booting\n")
      await printed("S:booting")
      writeFileSync(`${root}/events`, "ssh:ready\nt3:ready\n")
      await printed("E:t3:ready")
      writeFileSync(`${root}/state`, "ready\n")
      expect({ code: await exit, stderr }).toEqual({ code: 0, stderr: "" })
      // Each event once, each state once, in the order they happened; and nothing after ready.
      expect(stdout.trim().split("\n")).toEqual(["__SBX_UPLOADED__", "E:ssh:ready", "S:booting", "E:t3:ready", "S:ready"])
    } finally {
      proc.kill("SIGKILL")
    }
  })

  test("watch: true streams /run/sbx/t3-pair-url without shell forks and removes the file", async () => {
    const root = newRoot()
    const script = uploadCompact(files({ [`${root}/a.txt`]: ["ok\n", "600"] }), { flag: `${root}/go-0a1b2c`, watch: true })
    const moved = script
      .replace("rm -rf /run/sbx/* 2>/dev/null || true", `rm -rf '${root}'/* 2>/dev/null || true`)
      .replace("mkdir -p /run/sbx", `mkdir -p '${root}'`)
      .replaceAll("/run/sbx/events", `${root}/events`)
      .replaceAll("/run/sbx/t3-pair-url", `${root}/t3-pair-url`)
      .replaceAll("/run/sbx/state", `${root}/state`)
    const proc = spawn("bash", ["-s"], { stdio: ["pipe", "pipe", "pipe"] })
    let stdout = ""
    let stderr = ""
    let ended = false
    let look = () => {}
    proc.stdout.on("data", (chunk) => ((stdout += String(chunk)), look()))
    proc.stderr.on("data", (chunk) => (stderr += String(chunk)))
    const exit = new Promise<number | null>((resolve) => proc.once("close", (code) => ((ended = true), look(), resolve(code))))
    const printed = (line: string) =>
      new Promise<void>((resolve, reject) => {
        look = () => {
          if (stdout.split("\n").includes(line)) resolve()
          else if (ended) reject(new Error(`the watcher ended without printing ${line}: ${JSON.stringify(stdout)} ${stderr}`))
        }
        look()
      })
    try {
      proc.stdin.end(moved)
      await printed("__SBX_UPLOADED__")
      writeFileSync(`${root}/t3-pair-url`, "http://127.0.0.1:37730/pair#token=abc\n")
      await printed("E:t3:pair-url:http://127.0.0.1:37730/pair#token=abc")
      expect(existsSync(`${root}/t3-pair-url`)).toBe(false)
      writeFileSync(`${root}/state`, "ready\n")
      expect({ code: await exit, stderr }).toEqual({ code: 0, stderr: "" })
    } finally {
      proc.kill("SIGKILL")
    }
  })
})

describe("parallel boot steps and background pids in runner.sh", () => {
  test("runs # sbx-parallel: boot steps concurrently and waits for them before later serial steps", async () => {
    const marker = join(TMP, "parallel-marker.txt")
    rmSync(marker, { force: true })
    const res = await runRelocatedRunner({
      steps: {
        "10-serial.sh": `echo serial >> '${marker}'\n`,
        "20-par-a.sh": `# sbx-parallel: boot\nsleep 0.6\necho par-a >> '${marker}'\n`,
        "30-par-b.sh": `# sbx-parallel: boot\nsleep 0.6\necho par-b >> '${marker}'\n`,
        "90-after.sh": `echo after >> '${marker}'\n`,
      },
    })
    expect(res.state).toBe("ready")
    expect(res.elapsedMs).toBeLessThan(1100)
    const lines = readFileSync(marker, "utf8").trim().split("\n")
    expect(lines[0]).toBe("serial")
    expect(lines.slice(1, 3).sort()).toEqual(["par-a", "par-b"])
    expect(lines[3]).toBe("after")
  })

  test("waits on /run/sbx/bg/*.pid before marking state ready", async () => {
    const bgMarker = join(TMP, "bg-only-marker.txt")
    rmSync(bgMarker, { force: true })
    const res = await runRelocatedRunner({
      steps: {
        "10-bg.sh": `(sleep 0.25 && echo ok > '${bgMarker}') &\nmkdir -p /run/sbx/bg\necho $! > /run/sbx/bg/test.pid\n`,
      },
    })
    expect(res.state).toBe("ready")
    expect(existsSync(bgMarker)).toBe(true)
    expect(readFileSync(bgMarker, "utf8").trim()).toBe("ok")
  })

  test("propagates /run/sbx/failed written by a background /run/sbx/bg/*.pid job", async () => {
    const res = await runRelocatedRunner({
      steps: {
        "10-bg-fail.sh": `(\nsleep 0.05\n[ -f /run/sbx/failed ] || echo 'bg boom' > /run/sbx/failed\nexit 1\n) &\nmkdir -p /run/sbx/bg\necho $! > /run/sbx/bg/fail.pid\n`,
      },
    })
    expect(res.state).toBe("failed: bg boom")
  })

  test("propagates fail from a parallel boot step and skips later steps", async () => {
    const afterMarker = join(TMP, "fail-after.txt")
    rmSync(afterMarker, { force: true })
    const res = await runRelocatedRunner({
      steps: {
        "20-par-ok.sh": "# sbx-parallel: boot\nsleep 0.1\n",
        "30-par-bad.sh": '# sbx-parallel: boot\nfail "parallel boom"\n',
        "90-after.sh": `echo ran > '${afterMarker}'\n`,
      },
    })
    expect(res.state).toBe("failed: parallel boom")
    expect(existsSync(afterMarker)).toBe(false)
  })
})

describe("bootFromStdin", () => {
  test("unpacks bundle, streams S:/E:/P: on FD 3, and keeps secrets out of log", () => {
    const root = mkdtempSync(join(TMP, "bootstdin-"))
    const runDir = join(root, "run")
    const logDir = join(root, "log")
    mkdirSync(runDir, { recursive: true })
    mkdirSync(logDir, { recursive: true })

    const files = new Map([
      [`${runDir}/boot.sh`, { content: "#!/bin/bash\nprintf 'S:booting\\n' >&\"$SBX_STREAM_FD\"\nprintf 'E:ssh:ready\\n' >&\"$SBX_STREAM_FD\"\nprintf 'P:http://127.0.0.1:3773/pair#token=SECRET\\n' >&\"$SBX_STREAM_FD\"\necho 'normal stdout log'\necho 'err log' >&2\nprintf 'S:ready\\n' >&\"$SBX_STREAM_FD\"\n", mode: "700" }],
      [`${runDir}/env`, { content: "SBX_NAME='demo'\n", mode: "600" }],
    ])
    const payload = encodeBootPayload(files)
    const [py, flag, src] = bootFromStdin()
    expect([py, flag]).toEqual(["python3", "-c"])
    const relocated = src!
      .replaceAll("/run/sbx", runDir)
      .replaceAll("/var/log/sbx-boot.log", join(logDir, "sbx-boot.log"))
      .replaceAll("/var/log", logDir)
    const res = spawnSync("python3", ["-c", relocated], { input: payload, encoding: "utf8" })
    expect(res.status).toBe(0)
    expect(res.stdout.trim().split("\n")).toEqual([
      "S:booting",
      "E:ssh:ready",
      "P:http://127.0.0.1:3773/pair#token=SECRET",
      "S:ready",
    ])
    const bootLog = readFileSync(join(logDir, "sbx-boot.log"), "utf8")
    expect(bootLog).toContain("normal stdout log")
    expect(bootLog).toContain("err log")
    expect(bootLog).not.toContain("SECRET")
    expect(statSync(join(runDir, "env")).mode & 0o777).toBe(0o600)
  })

  test("the tight umask is for the bundle only: the boot script starts with the usual one", () => {
    const root = mkdtempSync(join(TMP, "bootstdin-"))
    const runDir = join(root, "run")
    const logDir = join(root, "log")
    mkdirSync(runDir, { recursive: true })
    mkdirSync(logDir, { recursive: true })
    const files = new Map([
      [`${runDir}/deep/kept`, { content: "x\n", mode: "600" }],
      [`${runDir}/boot.sh`, { content: `umask > '${root}/umask'\necho made > '${root}/made'\n`, mode: "700" }],
    ])
    const [, , src] = bootFromStdin()
    const relocated = src!.replaceAll("/run/sbx", runDir).replaceAll("/var/log/sbx-boot.log", join(logDir, "sbx-boot.log")).replaceAll("/var/log", logDir)
    const res = spawnSync("python3", ["-c", relocated], { input: encodeBootPayload(files), encoding: "utf8" })
    expect(res.status).toBe(0)
    expect(readFileSync(join(root, "umask"), "utf8").trim()).toBe("0022")
    expect(statSync(join(root, "made")).mode & 0o777).toBe(0o644)
    // The bundle itself stays closed.
    expect(statSync(join(runDir, "deep")).mode & 0o777).toBe(0o700)
  })

  test("text of any alphabet arrives as it was", () => {
    const root = mkdtempSync(join(TMP, "bootstdin-"))
    const runDir = join(root, "run")
    mkdirSync(runDir, { recursive: true })
    const text = "é \u{1F41F} \0 tab\t'\"\\\n"
    const relocated = bootFromStdin()[2]!.replaceAll("/run/sbx", runDir).replaceAll("/var/log/sbx-boot.log", join(root, "boot.log")).replaceAll("/var/log", root)
    const res = spawnSync("python3", ["-c", relocated], { input: encodeBootPayload(new Map([[`${root}/lib/a.ts`, { content: text, mode: "644" }], [`${runDir}/boot.sh`, { content: "true\n", mode: "700" }]])), encoding: "utf8" })
    expect(res.status).toBe(0)
    expect(readFileSync(join(root, "lib/a.ts"), "utf8")).toBe(text)
    expect(statSync(join(root, "lib/a.ts")).mode & 0o777).toBe(0o644)
  })

  test("guards stdin with signal.alarm and exits 1 when stdin payload is empty", () => {
    const [_py, _flag, src] = bootFromStdin()
    expect(src).toContain("signal.alarm(90)")
    expect(src).toContain("signal.alarm(0)")
    const root = mkdtempSync(join(TMP, "bootstdin-empty-"))
    const res = spawnSync("python3", ["-c", src!.replaceAll("/run/sbx", join(root, "run"))], {
      input: "   \n",
      encoding: "utf8",
    })
    expect(res.status).toBe(1)
  })

  // `flock` is util-linux's: every sandbox has it, a Mac does not.
  const REPOS_STEP = readFileSync(join(import.meta.dir, "../src/plugins/base/guest/boot.sh"), "utf8")
  /** Boots with a repo to clone and only the repos step. `slow`: the early clone takes that many seconds more. */
  const cloning = (options: { readonly refused?: boolean; readonly branch?: string; readonly slow?: number; readonly there?: boolean; readonly killed?: boolean } = {}) => {
    const root = mkdtempSync(join(TMP, "early-"))
    const [run, bin, work] = [join(root, "run"), join(root, "bin"), join(root, "work", "app")]
    const env = { ...process.env, HOME: root, GIT_CONFIG_GLOBAL: join(root, "gitconfig"), GIT_AUTHOR_NAME: "a", GIT_AUTHOR_EMAIL: "a@example.com", GIT_COMMITTER_NAME: "a", GIT_COMMITTER_EMAIL: "a@example.com" }
    const git = (...args: string[]) => {
      const done = spawnSync("git", args, { cwd: root, env, encoding: "utf8" })
      if (done.status !== 0) throw new Error(done.stderr)
      return done.stdout
    }
    git("init", "-q", "-b", "main", "seed")
    writeFileSync(join(root, "seed/file"), "kept\n")
    git("-C", "seed", "add", ".")
    git("-C", "seed", "commit", "-q", "-m", "one")
    git("config", "--global", `url.file://${join(root, "seed")}.insteadOf`, "https://git.example.com/acme/app")
    // A git that counts the clones, and does to the early one what the test asks.
    mkdirSync(bin)
    const early = options.killed ? "kill -9 $PPID $$" : options.refused ? "exit 128" : `sleep ${options.slow ?? 0}`
    writeFileSync(join(bin, "git"), `#!/bin/bash\nif [ "$1" = clone ]; then echo "$*" >> '${root}/clones'; [[ "$*" != *early-clone* ]] || ${early}; fi\nexec '${Bun.which("git")}' "$@"\n`, { mode: 0o755 })
    if (options.there) git("clone", "-q", "seed", work)
    const place = (text: string) => text.replaceAll("/run/sbx", run).replaceAll("/var/lib/sbx", join(root, "lib")).replaceAll("/var/log", root)
    const boot = `state() { echo "S:$1" >&"$SBX_STREAM_FD"; }; fail() { state "failed: $1"; exit 1; }\nexport SBX_REPO=https://git.example.com/acme/app SBX_WORKDIR='${work}' ${options.branch ? `SBX_BRANCH=${options.branch}` : ""}\n${REPOS_STEP}\nstate ready\n`
    const command = bootFromStdin({ repo: "https://git.example.com/acme/app", workdir: work, branch: options.branch ?? null, mode: "full" })
    const done = spawnSync("python3", ["-c", place(command[2]!)], { input: encodeBootPayload(new Map([[join(run, "boot.sh"), { content: place(boot), mode: "700" }]])), env: { ...env, PATH: `${bin}:${process.env.PATH}` }, encoding: "utf8" })
    const read = (path: string) => (existsSync(path) ? readFileSync(path, "utf8") : "")
    return { states: done.stdout.trim().split("\n"), clones: read(join(root, "clones")).trim().split("\n").filter(Boolean).length, file: read(join(work, "file")), pending: read(join(root, "lib/unshallow-pending")).trim(), left: existsSync(join(root, "lib/early-clone")), branch: git("-C", work, "branch", "--show-current").trim(), work }
  }

  test.skipIf(!Bun.which("flock"))("the clone begun before the boot files came is the sandbox's, and is waited for when it is slow", () => {
    for (const slow of [0, 0.7]) {
      const done = cloning({ slow })
      expect(done).toMatchObject({ clones: 1, states: ["S:cloning", "S:ready"], file: "kept\n", pending: done.work, left: false, branch: "main" })
    }
  })

  test.skipIf(!Bun.which("flock"))("one that fails, or is killed, is as none: the repo is cloned as ever", () => {
    for (const how of [{ refused: true }, { killed: true }, { branch: "made-here" }]) {
      const done = cloning(how)
      expect(done.clones).toBeGreaterThan(1)
      expect(done.states.at(-1)).toBe("S:ready")
      expect(done).toMatchObject({ file: "kept\n", pending: done.work, left: false, branch: how.branch ?? "main" })
    }
  })

  test.skipIf(!Bun.which("flock"))("a repo that is there already is left as it is", () => {
    expect(cloning({ there: true })).toMatchObject({ clones: 0, file: "kept\n", states: ["S:ready"], pending: "", left: false })
  })

  test("a repo's password is never in the instance's command, and only an https repo is begun on", () => {
    const clone = (repo: string) => earlyCloneScript({ repo, workdir: "/work/app", branch: null, mode: "full" })
    expect(clone("https://git.example.com/acme/app")).toContain("git clone --depth=1")
    expect([clone("https://x:secret@git.example.com/acme/app"), clone("git@git.example.com:acme/app"), clone("ssh://git@git.example.com/app")]).toEqual([null, null, null])
    expect(bootFromStdin({ repo: "https://x:secret@git.example.com/acme/app", workdir: "/work/app", branch: null, mode: "full" })).toEqual(bootFromStdin())
  })

  test("prefers /opt/t3 over /root/.t3 when pre-warming the T3 binary", () => {
    const [, , src] = bootFromStdin()
    expect(src).toContain("/opt/t3/runtime/versions/*/t3")
    expect(src).toContain("/root/.t3/runtime/versions/*/t3")
    expect(src!.indexOf("/opt/t3/runtime/versions/*/t3")).toBeLessThan(src!.indexOf("/root/.t3/runtime/versions/*/t3"))
  })
})

describe("post-setup.sh (plugins/base/guest/post-setup.sh)", () => {
  const postSetup = readFileSync(join(import.meta.dir, "../src/plugins/base/guest/post-setup.sh"), "utf8")
  const runSetup = readFileSync(join(import.meta.dir, "../src/plugins/base/guest/run-setup.sh"), "utf8")

  const runPost = (options: { executable?: boolean; profileScript?: string } = {}) => {
    const root = newRoot()
    const runDir = join(root, "run")
    const libDir = join(root, "lib")
    const logDir = join(root, "log")
    const homeDir = join(root, "home")
    mkdirSync(join(runDir, "setup"), { recursive: true })
    mkdirSync(libDir, { recursive: true })
    mkdirSync(logDir, { recursive: true })
    mkdirSync(homeDir, { recursive: true })
    const relocateScript = (text: string) =>
      text
        .replaceAll("/run/sbx", runDir)
        .replaceAll("/var/lib/sbx", libDir)
        .replaceAll("/var/log", logDir)
        .replaceAll(" /root ", ` ${homeDir} `)
    if (options.executable !== false) {
      writeFileSync(join(runDir, "run-setup.sh"), relocateScript(runSetup), { mode: 0o700 })
    }
    if (options.profileScript !== undefined) {
      writeFileSync(join(runDir, "setup", "profile.sh"), options.profileScript, { mode: 0o700 })
    }
    const res = spawnSync("bash", ["-c", relocateScript(postSetup)], { encoding: "utf8", env: { PATH: process.env.PATH ?? "" } })
    const donePath = join(runDir, "setup-done")
    return {
      code: res.status,
      done: existsSync(donePath) ? readFileSync(donePath, "utf8") : null,
      tmpExists: existsSync(join(runDir, "setup-done.tmp")),
    }
  }

  test("records 'none' when run-setup.sh is missing or no setup script applies", () => {
    expect(runPost({ executable: false })).toEqual({ code: 0, done: "none\n", tmpExists: false })
    expect(runPost()).toEqual({ code: 0, done: "none\n", tmpExists: false })
  })

  test("records '0' when setup scripts succeed and the failing code when one fails", () => {
    expect(runPost({ profileScript: "echo ok\n" })).toEqual({ code: 0, done: "0\n", tmpExists: false })
    expect(runPost({ profileScript: "echo boom >&2\nexit 7\n" })).toEqual({ code: 0, done: "7\n", tmpExists: false })
  })
})

describe("runner.sh post.d backgrounding, boot-serial-done & bg waiters", () => {
  test("backgrounds post.d without blocking state=ready; boot-serial-done only on boot group; tailscale-ssh authkey + SBX_ONE_SHOT isolation", async () => {
    // 1. boot.d vs agents vs post.d + isolated off.d
    const [marker, agentsSaw, offMarker] = [join(TMP, "post-order.txt"), join(TMP, "agents-saw.txt"), join(TMP, "off-ran.txt")]
    for (const p of [marker, agentsSaw, offMarker]) rmSync(p, { force: true })
    const res1 = await runRelocatedRunner({
      env: "SBX_FIRST_BOOT=1\n",
      libFiles: { "off.d/dummy.sh": `echo ran > '${offMarker}'\n` },
      steps: {
        "10-fast.sh": "# sbx-parallel: boot\necho boot-ok\n",
        "20-agent.sh": `# sbx-parallel: agents\nif [ -f "/run/sbx/boot-serial-done" ]; then echo yes > "${agentsSaw}"; else echo no > "${agentsSaw}"; fi\n`,
      },
      postSteps: {
        "05-unshallow.sh": `sleep 0.5\necho unshallow >> '${marker}'\n`,
        "10-setup.sh": `echo setup >> '${marker}'\n`,
      },
      waitFor: async ({ runSbx }) => {
        await until(() => existsSync(join(runSbx, "state")) && readFileSync(join(runSbx, "state"), "utf8").trim() === "ready", "ready", 3000)
        await until(() => existsSync(marker) && readFileSync(marker, "utf8").includes("setup"), "setup", 2000)
      },
    })
    expect(res1.state).toBe("ready")
    expect(readFileSync(offMarker, "utf8").trim()).toBe("ran")
    expect(readFileSync(res1.profileEnv, "utf8")).toContain(join(res1.varLib, "sbx.env"))
    expect(readFileSync(agentsSaw, "utf8").trim()).toBe("yes")
    expect(readFileSync(marker, "utf8").trim()).toBe("setup")

    // 2. tailscale-ssh plugin puts key in /run/sbx/ts2-authkey (not env); runner clears key & SBX_ONE_SHOT after boot.d
    const tsContrib = (await tailscaleSsh({ name: "corp", tag: "tag:corp", oauthFile: join(TMP, "unused"), ssh: [] }).guest!({
      planning: true,
      sandbox: { name: "sbx-1", firstBoot: true },
      registry: { network: { kind: "tailscale", hostname: (n: string) => n, url: async () => "" } },
      state: { get: () => ({}), set: () => {} },
    } as any)) as GuestContribution
    expect(tsContrib.env).not.toHaveProperty("TS2_AUTHKEY")
    expect(tsContrib.files).toEqual([{ path: "/run/sbx/ts2-authkey", content: "(minted at boot)", mode: "600" }])

    const [tsArgsOut, siblingEnvOut, postEnvOut] = [join(TMP, "ts-args.txt"), join(TMP, "sibling-env.txt"), join(TMP, "post-env.txt")]
    for (const p of [tsArgsOut, siblingEnvOut, postEnvOut]) rmSync(p, { force: true })
    const res2 = await runRelocatedRunner({
      env: "SBX_FIRST_BOOT=1\nSBX_TS2_NAME='corp'\nSBX_TS2_TAG='tag:corp'\nSBX_TS2_HOSTNAME='sbx-1'\nSBX_TS2_SSH=''\nSBX_ONE_SHOT='SECRET_ONE'\nSECRET_ONE='top-secret-1'\n",
      pathPrefix: true,
      binFiles: {
        tailscaled: "#!/usr/bin/env bash\nwhile [ $# -gt 0 ]; do case \"$1\" in --socket=*) mkdir -p \"$(dirname \"${1#--socket=}\")\"; touch \"${1#--socket=}\";; esac; shift; done\nsleep 2\n",
        tailscale: `#!/usr/bin/env bash\nif [ "$2" = "up" ]; then printf '%s\n' "$@" > '${tsArgsOut}'; elif [ "$2" = "status" ]; then echo '{"Self":{"ID":"node-123"}}'; fi\n`,
      },
      extraFiles: { "run/ts2-authkey": { content: "tskey-auth-secret-2", mode: 0o600 } },
      steps: {
        "25-tailscale-ssh.sh": readFileSync(join(import.meta.dir, "../src/plugins/tailscale-ssh/guest/boot.sh"), "utf8")
          .replaceAll("/var/lib/tailscale-$SBX_TS2_NAME", join(TMP, "ts2-state"))
          .replaceAll("/var/run/tailscale-$SBX_TS2_NAME", join(TMP, "ts2-run"))
          .replaceAll("/root", TMP)
          .replaceAll('[ -S "$T2SOCK" ]', '[ -e "$T2SOCK" ]'),
        "26-sibling-agent.sh": `# sbx-parallel: agents\nenv > '${siblingEnvOut}'\n`,
      },
      postSteps: {
        "10-check.sh": `printf 'SECRET_ONE=%s SBX_ONE_SHOT=%s TS2=%s\n' "\${SECRET_ONE:-}" "\${SBX_ONE_SHOT:-}" "\${_ts2_key:-}" > '${postEnvOut}'\n`,
      },
      waitFor: () => until(() => existsSync(postEnvOut) && existsSync(siblingEnvOut) && existsSync(tsArgsOut), "ts2 outputs", 4000),
    })
    expect(readFileSync(tsArgsOut, "utf8")).toContain("--auth-key=tskey-auth-secret-2")
    expect(existsSync(join(res2.runSbx, "ts2-authkey"))).toBe(false)
    expect(readFileSync(siblingEnvOut, "utf8")).not.toContain("tskey-auth-secret-2")
    expect(readFileSync(postEnvOut, "utf8").trim()).toBe("SECRET_ONE= SBX_ONE_SHOT= TS2=")
  })

  test("backgrounds *-refresh.sh post steps without delaying ready or setup, and npm-harness skips boot refresh when CLI exists", async () => {
    const marker = join(TMP, "refresh-order.txt")
    rmSync(marker, { force: true })
    const res = await runRelocatedRunner({
      env: "SBX_FIRST_BOOT=1\n",
      steps: { "10-fast.sh": "echo ok\n" },
      postSteps: {
        "05-claude-refresh.sh": `sleep 0.4\necho refresh >> '${marker}'\n`,
        "10-setup.sh": `echo setup >> '${marker}'\n`,
      },
      waitFor: async ({ runSbx }) => {
        await until(() => existsSync(join(runSbx, "state")) && readFileSync(join(runSbx, "state"), "utf8").trim() === "ready", "ready", 3000)
        await until(() => existsSync(marker) && readFileSync(marker, "utf8").includes("setup"), "setup", 2000)
      },
    })
    expect(res.state).toBe("ready")
    // setup ran immediately without waiting for the slow *-refresh.sh step
    expect(readFileSync(marker, "utf8").trim()).toBe("setup")

    // Unit-test ensure_npm_harness vs refresh_npm_harness in an isolated directory
    const root = mkdtempSync(join(TMP, "npm-harness-"))
    const [binDir, optSbx, varLog, runSbx] = [join(root, "bin"), join(root, "opt-sbx"), join(root, "log"), join(root, "run-sbx")]
    for (const d of [binDir, optSbx, varLog, runSbx]) mkdirSync(d, { recursive: true })
    const npmCalled = join(root, "npm-called")
    writeFileSync(join(binDir, "claude"), "#!/usr/bin/env bash\necho '1.0.0'\n", { mode: 0o755 })
    writeFileSync(
      join(binDir, "npm"),
      `#!/usr/bin/env bash
echo "$@" >> '${npmCalled}'
if [ "$1" = "view" ]; then echo "2.0.0"; exit 0; fi
if [ "$1" = "i" ]; then
  prefix=""
  while [ $# -gt 0 ]; do [ "$1" = "--prefix" ] && { prefix=$2; shift 2; continue; }; shift; done
  mkdir -p "$prefix/bin"
  printf '#!/usr/bin/env bash\\necho 2.0.0\\n' > "$prefix/bin/claude"
  chmod 755 "$prefix/bin/claude"
  exit 0
fi
`,
      { mode: 0o755 },
    )
    const helper = readFileSync(join(import.meta.dir, "../src/plugins/npm-harness.sh"), "utf8")
      .replaceAll("/var/log/", `${varLog}/`)
      .replaceAll("/opt/sbx", optSbx)
      .replaceAll("/usr/bin/", `${binDir}/`)
      .replaceAll("/run/sbx/", `${runSbx}/`)

    // 1. Boot step with existing CLI never invokes npm even on SBX_FIRST_BOOT=1
    const rBoot = spawnSync("bash", ["-c", `${helper}\nensure_npm_harness claude @anthropic-ai/claude-code`], {
      env: { ...process.env, PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_FIRST_BOOT: "1" },
      encoding: "utf8",
    })
    expect(rBoot.status).toBe(0)
    expect(existsSync(npmCalled)).toBe(false)

    // 2. Post refresh on wake (SBX_FIRST_BOOT=0) does nothing
    const rWake = spawnSync("bash", ["-c", `${helper}\nrefresh_npm_harness claude @anthropic-ai/claude-code`], {
      env: { ...process.env, PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_FIRST_BOOT: "0" },
      encoding: "utf8",
    })
    expect(rWake.status).toBe(0)
    expect(existsSync(npmCalled)).toBe(false)

    // 3. Post refresh on SBX_FIRST_BOOT=1 skips when stopping
    writeFileSync(join(runSbx, "stopping"), "")
    const rStop = spawnSync("bash", ["-c", `${helper}\nrefresh_npm_harness claude @anthropic-ai/claude-code`], {
      env: { ...process.env, PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_FIRST_BOOT: "1" },
      encoding: "utf8",
    })
    expect(rStop.status).toBe(0)
    expect(existsSync(npmCalled)).toBe(false)
    rmSync(join(runSbx, "stopping"))

    // 4. Post refresh on SBX_FIRST_BOOT=1 upgrades staged binary and swaps symlink atomically
    const rRefresh = spawnSync("bash", ["-c", `${helper}\nrefresh_npm_harness claude @anthropic-ai/claude-code`], {
      env: { ...process.env, PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_FIRST_BOOT: "1" },
      encoding: "utf8",
    })
    expect(rRefresh.status).toBe(0)
    expect(existsSync(npmCalled)).toBe(true)
    const ver = spawnSync(join(binDir, "claude"), ["--version"], { encoding: "utf8" })
    expect(ver.stdout.trim()).toBe("2.0.0")
  })
})

describe("stop.sh (core/guest/stop.sh)", () => {
  const stopScript = readFileSync(join(import.meta.dir, "../src/core/guest/stop.sh"), "utf8")

  test("streams S:<step> markers for stop.d steps and sync, respects --no-sync, logs timings, and stays idempotent", () => {
    const setupStopDir = () => {
      const root = newRoot()
      const runDir = join(root, "run")
      const logDir = join(root, "log")
      const binDir = join(root, "bin")
      mkdirSync(join(runDir, "stop.d"), { recursive: true })
      mkdirSync(logDir, { recursive: true })
      mkdirSync(binDir, { recursive: true })
      if (spawnSync("flock", ["--version"], { stdio: "ignore" }).status !== 0) {
        writeFileSync(join(binDir, "flock"), "#!/bin/sh\nexit 0\n", { mode: 0o755 })
      }
      writeFileSync(join(runDir, "stop.d", "10-t3.sh"), `echo t3 > '${root}/ran-t3'\n`, { mode: 0o700 })
      writeFileSync(join(runDir, "stop.d", "40-docker.sh"), `echo docker > '${root}/ran-docker'\n`, { mode: 0o700 })
      const relocated = stopScript.replaceAll("/run/sbx", runDir).replaceAll("/var/log", logDir)
      writeFileSync(join(runDir, "stop.sh"), relocated, { mode: 0o700 })
      return { root, runDir, logDir, env: { PATH: `${binDir}:${process.env.PATH ?? ""}` } }
    }

    const normal = setupStopDir()
    const first = spawnSync("bash", [join(normal.runDir, "stop.sh")], { encoding: "utf8", env: normal.env })
    expect({ status: first.status, stderr: first.stderr }).toEqual({ status: 0, stderr: "" })
    expect(first.stdout.trim().split("\n")).toEqual(["S:t3", "S:docker", "S:sync", "stopped"])
    expect(existsSync(join(normal.runDir, "stopping"))).toBe(true)
    expect(existsSync(join(normal.runDir, "stopped"))).toBe(true)
    expect(readFileSync(join(normal.root, "ran-t3"), "utf8").trim()).toBe("t3")
    expect(readFileSync(join(normal.root, "ran-docker"), "utf8").trim()).toBe("docker")
    const log = readFileSync(join(normal.logDir, "sbx-stop.log"), "utf8")
    expect(log).toContain(" t3\n")
    expect(log).toContain(" docker\n")
    expect(log).toContain(" stopped\n")

    rmSync(join(normal.root, "ran-t3"))
    const second = spawnSync("bash", [join(normal.runDir, "stop.sh")], { encoding: "utf8", env: normal.env })
    expect({ status: second.status, stdout: second.stdout, stderr: second.stderr }).toEqual({ status: 0, stdout: "stopped\n", stderr: "" })
    expect(existsSync(join(normal.root, "ran-t3"))).toBe(false)

    const noSync = setupStopDir()
    const third = spawnSync("bash", [join(noSync.runDir, "stop.sh"), "--no-sync"], { encoding: "utf8", env: noSync.env })
    expect({ status: third.status, stderr: third.stderr }).toEqual({ status: 0, stderr: "" })
    expect(third.stdout.trim().split("\n")).toEqual(["S:t3", "S:docker", "stopped"])

    const rollback = setupStopDir()
    writeFileSync(join(rollback.runDir, "stop.d", "20-probe.sh"), `echo "NO_SYNC=\${SBX_STOP_NO_SYNC:-unset} ROLLBACK=\${SBX_STOP_ROLLBACK:-unset}" > '${rollback.root}/probe'\n`, { mode: 0o700 })
    const fourth = spawnSync("bash", [join(rollback.runDir, "stop.sh"), "--rollback"], { encoding: "utf8", env: rollback.env })
    expect({ status: fourth.status, stderr: fourth.stderr }).toEqual({ status: 0, stderr: "" })
    expect(fourth.stdout.trim().split("\n")).toEqual(["S:t3", "S:probe", "S:docker", "stopped"])
    expect(readFileSync(join(rollback.root, "probe"), "utf8").trim()).toBe("NO_SYNC=1 ROLLBACK=1")

    const rollbackEnv = setupStopDir()
    writeFileSync(join(rollbackEnv.runDir, "stop.d", "20-probe.sh"), `echo "NO_SYNC=\${SBX_STOP_NO_SYNC:-unset} ROLLBACK=\${SBX_STOP_ROLLBACK:-unset}" > '${rollbackEnv.root}/probe'\n`, { mode: 0o700 })
    const fifth = spawnSync("bash", [join(rollbackEnv.runDir, "stop.sh")], { encoding: "utf8", env: { ...rollbackEnv.env, SBX_STOP_ROLLBACK: "1" } })
    expect({ status: fifth.status, stderr: fifth.stderr }).toEqual({ status: 0, stderr: "" })
    expect(fifth.stdout.trim().split("\n")).toEqual(["S:t3", "S:probe", "S:docker", "stopped"])
    expect(readFileSync(join(rollbackEnv.root, "probe"), "utf8").trim()).toBe("NO_SYNC=1 ROLLBACK=1")
  })

  test.skipIf(process.platform !== "linux")("t3, rex, and tailscale stop.sh ignore unreaped zombie processes and exit quickly", () => {
    const py = `
import os, subprocess, sys, time
pid = os.fork()
if pid == 0:
    os._exit(0)
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    with open(f"/proc/{pid}/stat") as f:
        st = f.read().rsplit(") ", 1)[1].split()[0]
    if st == "Z":
        break
    time.sleep(0.01)
bin_dir = sys.argv[1]
with open(os.path.join(bin_dir, "pgrep"), "w") as f:
    f.write(f"#!/bin/sh\\necho {pid}\\n")
os.chmod(os.path.join(bin_dir, "pgrep"), 0o755)
with open(os.path.join(bin_dir, "pkill"), "w") as f:
    f.write("#!/bin/sh\\nexit 0\\n")
os.chmod(os.path.join(bin_dir, "pkill"), 0o755)
with open(os.path.join(bin_dir, "tailscale"), "w") as f:
    f.write("#!/bin/sh\\nexit 0\\n")
os.chmod(os.path.join(bin_dir, "tailscale"), 0o755)
env = dict(os.environ)
env["PATH"] = bin_dir + ":" + env.get("PATH", "")
env["SBX_T3_PIDFILE"] = os.path.join(bin_dir, "missing.pid")
for script in sys.argv[2:]:
    t0 = time.monotonic()
    r = subprocess.run(["bash", script], env=env, capture_output=True, text=True, timeout=5)
    dt = (time.monotonic() - t0) * 1000
    assert r.returncode == 0, f"{script} exited {r.returncode}: {r.stderr}"
    assert dt < 1000, f"{script} took {dt:.1f}ms on zombie pid {pid}"
os.waitpid(pid, 0)
`
    const binDir = join(newRoot(), "bin")
    mkdirSync(binDir, { recursive: true })
    const scripts = [
      join(import.meta.dir, "../src/plugins/t3/guest/stop.sh"),
      join(import.meta.dir, "../src/plugins/rex/guest/stop.sh"),
      join(import.meta.dir, "../src/plugins/tailscale/guest/stop.sh"),
    ]
    const res = spawnSync("python3", ["-c", py, binDir, ...scripts], { encoding: "utf8", timeout: 10_000 })
    expect({ status: res.status, stderr: res.stderr }).toEqual({ status: 0, stderr: "" })
  })

  test.skipIf(process.platform !== "linux")("rex panes.sh busy(), image clean.sh, and start run-start.sh ignore zombies and avoid 2s floor", () => {
    const dir = newRoot()
    const binDir = join(dir, "bin")
    const runDir = join(dir, "run")
    const varDir = join(dir, "var")
    mkdirSync(binDir, { recursive: true })
    mkdirSync(join(runDir, "start"), { recursive: true })
    mkdirSync(join(varDir, "lib/sbx/start"), { recursive: true })
    mkdirSync(join(varDir, "log"), { recursive: true })

    // 1. panes.sh busy() ignores unreaped zombie children reported by pgrep -P.
    const panesSrc = readFileSync(join(import.meta.dir, "../src/plugins/rex/guest/panes.sh"), "utf8")
    const busyFn = panesSrc.slice(panesSrc.indexOf("busy() {"), panesSrc.indexOf('\nif [ "$MODE" = stop ]'))
    const pyPanes = `
import os, subprocess, sys, time
bin_dir, busy_fn = sys.argv[1], sys.argv[2]
pid = os.fork()
if pid == 0:
    os._exit(0)
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    with open(f"/proc/{pid}/stat") as f:
        if f.read().rsplit(") ", 1)[1].split()[0] == "Z":
            break
    time.sleep(0.01)
with open(os.path.join(bin_dir, "rex"), "w") as f:
    f.write('#!/bin/sh\\necho "{\\\\"child\\\\":{\\\\"pid\\\\":123}}"\\n')
os.chmod(os.path.join(bin_dir, "rex"), 0o755)
with open(os.path.join(bin_dir, "pgrep"), "w") as f:
    f.write(f"#!/bin/sh\\necho {pid}\\n")
os.chmod(os.path.join(bin_dir, "pgrep"), 0o755)
env = dict(os.environ, PATH=bin_dir + ":" + os.environ.get("PATH", ""))
r = subprocess.run(["bash", "-c", busy_fn + "\\nbusy b1"], env=env, capture_output=True, text=True, timeout=5)
os.waitpid(pid, 0)
assert r.returncode == 1, f"expected busy() to return 1 on zombie pid {pid}, got {r.returncode}: {r.stderr}"
`
    const panesRes = spawnSync("python3", ["-c", pyPanes, binDir, busyFn], { encoding: "utf8", timeout: 10_000 })
    expect({ status: panesRes.status, stderr: panesRes.stderr }).toEqual({ status: 0, stderr: "" })

    // 2. image clean.sh git-fetch wait ignores unreaped zombie pids and exits immediately.
    const cleanSrc = readFileSync(join(import.meta.dir, "../src/plugins/image/guest/clean.sh"), "utf8")
    const cleanWait = cleanSrc.slice(cleanSrc.indexOf("alive_git_fetch() {"), cleanSrc.indexOf("# The commit author"))
      .replaceAll("/var/lib/sbx/unshallow-pending", join(dir, "unshallow-pending"))
    writeFileSync(join(dir, "unshallow-pending"), "/work/repo\n")
    const pyClean = `
import os, subprocess, sys, time
bin_dir, script = sys.argv[1], sys.argv[2]
pid = os.fork()
if pid == 0:
    os._exit(0)
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    with open(f"/proc/{pid}/stat") as f:
        if f.read().rsplit(") ", 1)[1].split()[0] == "Z":
            break
    time.sleep(0.01)
with open(os.path.join(bin_dir, "pgrep"), "w") as f:
    f.write(f"#!/bin/sh\\necho {pid}\\n")
os.chmod(os.path.join(bin_dir, "pgrep"), 0o755)
env = dict(os.environ, PATH=bin_dir + ":" + os.environ.get("PATH", ""))
t0 = time.monotonic()
r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=5)
dt = (time.monotonic() - t0) * 1000
os.waitpid(pid, 0)
assert r.returncode == 0, f"rc={r.returncode} err={r.stderr}"
assert dt < 1000, f"clean.sh wait took {dt:.1f}ms on zombie pid {pid}"
`
    const cleanRes = spawnSync("python3", ["-c", pyClean, binDir, cleanWait], { encoding: "utf8", timeout: 10_000 })
    expect({ status: cleanRes.status, stderr: cleanRes.stderr }).toEqual({ status: 0, stderr: "" })

    // 3. start run-start.sh exits <1000ms for a fast command with timeout=0 and timeout=60.
    const runStartSrc = readFileSync(join(import.meta.dir, "../src/plugins/start/guest/run-start.sh"), "utf8")
      .replaceAll("/var/lib/sbx/sbx.env", join(dir, "missing.env"))
      .replaceAll("/var/lib/sbx/start", join(varDir, "lib/sbx/start"))
      .replaceAll("/var/log/sbx-start.log", join(varDir, "log/sbx-start.log"))
      .replaceAll("/var/log/sbx-sleep.log", join(varDir, "log/sbx-sleep.log"))
      .replaceAll("/run/sbx/start", join(runDir, "start"))
    const runStartPath = join(dir, "run-start.sh")
    writeFileSync(runStartPath, runStartSrc, { mode: 0o700 })
    for (const lim of ["0", "60"]) {
      const t0 = performance.now()
      const rs = spawnSync("bash", [runStartPath], {
        encoding: "utf8",
        timeout: 5000,
        env: { ...process.env, SBX_WORKDIR: dir, SBX_START_COMMAND: "true", SBX_START_TIMEOUT_SECONDS: lim, SBX_START_UNATTENDED: "0", SBX_START_SKIP: "0" },
      })
      const dt = performance.now() - t0
      expect({ lim, status: rs.status, stderr: rs.stderr }).toEqual({ lim, status: 0, stderr: "" })
      expect(dt).toBeLessThan(1000)
    }
  })
})
