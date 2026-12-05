import { afterAll, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, Registry, SandboxContext } from "../src/core/plugin.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-work-perm-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")

const { bootFromStdin } = await import("../src/core/guest.ts")
const { ssh } = await import("../src/plugins/ssh/index.ts")
const { base } = await import("../src/plugins/base/index.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const registry = (): Registry => ({
  agents: [],
  mcpServers: [],
  lends: [],
  forwards: [],
  clientPorts: [{ name: "t3", port: 3773 }],
  edge: { domains: [], hosts: [], secrets: [] },
})

const makeSandboxContext = (): SandboxContext => ({
  profile: { name: "team", base: "team", dir: join(TMP, "profile") },
  settings: {
    cpu: 2,
    memoryMiB: 4096,
    timeoutHours: 24,
    idleMinutes: 30,
    keepSnapshots: 1,
    git: { name: "", email: "" },
    welcome: { enabled: false, prompt: "" },
    repos: [],
    repoPanes: {},
    image: [],
    ports: [],
    preview: {},
  },
  provider: {
    name: "fake",
    description: "Fake",
    app: "sbx",
    capabilities: new Set(),
    hasSecret: async () => false,
    putSecret: async () => {},
    readSecret: async () => ({}),
    identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
  },
  registry: registry(),
  say: () => {},
  sandbox: {
    name: "sbxctl-d3a4",
    repo: "https://github.com/alexjamesgodfrey/sbxctl",
    branch: null,
    workdir: "/work/sbxctl",
    repos: ["sbxctl"],
    firstBoot: false,
    kind: "dev",
    owner: "alice",
  },
  state: { get: () => ({}), set: () => {} },
  local: { get: () => ({}), set: () => {} },
  planning: true,
})

describe("SSH /work permissions and boot umask", () => {
  test("bootFromStdin restores os.umask(0o022) after writing private /run/sbx files and before execv", () => {
    const [, , script = ""] = bootFromStdin()
    const chmodIdx = script.indexOf("os.chmod(path,int(m.decode(),8))")
    const umaskIdx = script.indexOf("os.umask(0o022)")
    const execIdx = script.indexOf("os.execv(")

    expect(chmodIdx).toBeGreaterThan(-1)
    expect(umaskIdx).toBeGreaterThan(chmodIdx)
    expect(execIdx).toBeGreaterThan(umaskIdx)
  })

  test("runner.sh sets umask 022 immediately after set -uo pipefail", () => {
    const runnerSh = readFileSync(join(import.meta.dir, "../src/core/guest/runner.sh"), "utf8")
    expect(runnerSh).toContain("set -uo pipefail\numask 022\n")
  })

  test("ssh plugin schedules ssh-work-share after base repos clone step with explicit ACL mask m::rwX", async () => {
    const ctx = makeSandboxContext()
    const baseGuest = (await base().guest?.(ctx)) as GuestContribution | undefined
    const sshGuest = (await ssh().guest?.(ctx)) as GuestContribution | undefined

    const reposStep = baseGuest?.steps?.find((step) => step.kind === "boot" && step.name === "repos")
    const sshBootStep = sshGuest?.steps?.find((step) => step.kind === "boot" && step.name === "ssh")
    const shareWorkStep = sshGuest?.steps?.find(
      (step) => step.kind === "boot" && step.name === "ssh-work-share",
    )

    expect(reposStep).toBeDefined()
    expect(sshBootStep).toBeDefined()
    expect(shareWorkStep).toBeDefined()
    expect(shareWorkStep!.order!).toBeGreaterThan(reposStep!.order!)
    expect(sshBootStep!.script).toContain("setfacl -R -m g:sbx:rwX -m m::rwX -m d:g:sbx:rwX /work")
    expect(shareWorkStep!.script).toContain("setfacl -R -m g:sbx:rwX -m m::rwX -m d:g:sbx:rwX /work")
    expect(reposStep!.script).toContain("umask 002")
    expect(shareWorkStep!.script).toContain("stat -c '%G %A'")
  })
})
