/**
 * `sbx reserve` as the CLI gives it: a command of the nitro provider's own, there only in a
 * profile that says how much room may be held. Nothing here reaches AWS: what is tried stops
 * before a cluster is asked anything (test/nitro.test.ts has the rest, on a cluster in memory).
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-reserve-cli-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const CONFIG = `
default_profile = "work"

[defaults.ssh]
enabled = true

[profiles.work.modal]
profile = "m"

[profiles.aws.nitro]
region = "us-west-2"

[profiles.batch.nitro]
region = "us-west-2"
reserve = 6

[profiles.both]
provider = "modal"
[profiles.both.modal]
profile = "m"
[profiles.both.nitro]
region = "us-west-2"
reserve = 2
`
mkdirSync(join(TMP, "config"), { recursive: true })
writeFileSync(join(TMP, "config", "config.toml"), CONFIG)
const sbx = (...args: string[]) => {
  const r = spawnSync(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
    cwd: TMP,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: TMP, SBX_CONFIG_DIR: join(TMP, "config"), SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off" },
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

describe("sbx reserve", () => {
  test("is listed with a profile's commands only where the profile may hold room, as the nitro provider's", () => {
    const of = (profile: string) =>
      (JSON.parse(sbx("commands", "--json", "-p", profile).stdout).pluginCommands as Array<{ name: string; plugin: string; options: string[] }>).filter((c) => c.name.startsWith("reserve"))
    expect(of("work")).toEqual([])
    expect(of("aws")).toEqual([])
    expect(of("batch").map((c) => `${c.name} (${c.plugin})`)).toEqual(["reserve (nitro)", "reserve ls (nitro)", "reserve rm (nitro)"])
    expect(of("batch")[0]!.options).toEqual(["--count", "--ttl", "--wait", "--warm", "--no-scale", "--key", "--no-image", "--json"])
    // Also when nitro is not the profile's first provider.
    expect(of("both").map((c) => c.name)).toEqual(["reserve", "reserve ls", "reserve rm"])
  })

  test("validates --key on reserve commands and --reserve-key on up before touching AWS", () => {
    for (const args of [
      ["reserve", "--count", "1", "--key", "bad key!", "-p", "batch"],
      ["reserve", "ls", "--key", "bad/key", "-p", "batch"],
      ["reserve", "rm", "--key=-leading", "-p", "batch"],
      ["reserve", "rm", "--key", "bad$key", "-p", "batch"],
    ]) {
      const res = sbx(...args)
      expect(res.code).toBe(1)
      expect(res.stderr).toContain("must be 1–63 characters")
    }

    const withId = sbx("reserve", "rm", "abc", "--key", "eval-1", "-p", "batch")
    expect(withId.code).toBe(1)
    expect(withId.stderr).toContain("--key")

    const withAll = sbx("reserve", "rm", "--all", "--key", "eval-1", "-p", "batch")
    expect(withAll.code).toBe(1)
    expect(withAll.stderr).toContain("--key")

    const upBad = sbx("up", "api", "--reserve-key", "bad key!", "-p", "batch")
    expect(upBad.code).toBe(1)
    expect(upBad.stderr).toContain("--reserve-key")
  })

  test("where it is off, says what turns it on and whose decision that is; where there is no nitro, that", () => {
    const off = sbx("reserve", "--count", "2", "-p", "aws")
    expect(off.code).toBe(2)
    expect(off.stderr).toContain("`sbx reserve` comes with holding room ahead of time, which is off in profile aws: `sbx profile set aws nitro.reserve N (how many sandboxes' worth of room may be held at once)` turns it on, which is the person's decision")
    const none = sbx("reserve", "ls")
    expect(none.code).toBe(2)
    expect(none.stderr).toContain("`sbx reserve` is the nitro provider's, which profile work does not have (it is on modal)")
  })

  test("says how it is used, refuses an option it does not have, and runs on no other provider", () => {
    const help = sbx("reserve", "--help", "-p", "batch")
    expect(help.code).toBe(0)
    expect(help.stdout).toContain("usage: sbx reserve [--count COUNT] [--ttl TTL] [--wait] [--warm] [--no-scale] [--key KEY] [--no-image] [--json]")
    expect(help.stdout).toContain("Costs what the nodes cost until --ttl")
    expect(sbx("reserve", "ls", "--frob", "-p", "batch").code).toBe(2)
    const elsewhere = sbx("reserve", "ls", "-p", "both", "--provider", "modal")
    expect(elsewhere.code).toBe(1)
    expect(elsewhere.stderr).toContain("`sbx reserve ls` is the nitro provider's: it does not take --provider modal")
    // What is asked wrongly is said before anything is asked of AWS.
    const bare = sbx("reserve", "-p", "batch")
    expect(bare.code).toBe(1)
    expect(bare.stderr).toContain("--count is how many sandboxes to hold room for")
    const long = sbx("reserve", "--count", "2", "--ttl", "2d", "-p", "batch")
    expect(long.stderr).toContain("like 30m or 2h")
    const warmNoImg = sbx("reserve", "--count", "1", "--warm", "--no-image", "-p", "batch")
    expect(warmNoImg.code).toBe(1)
    expect(warmNoImg.stderr).toContain("--warm cannot be combined with --no-image")
  })

  test("the setting is one of the profile's, with what it is for and what it costs", () => {
    const shown = JSON.parse(sbx("profile", "settings", "batch", "--json").stdout) as { sections: Array<{ name: string; entries: Array<{ key: string; value: unknown; about?: string }> }> }
    const entry = shown.sections.find((s) => s.name === "nitro")!.entries.find((e) => e.key === "reserve")!
    expect(entry.value).toBe(6)
    expect(entry.about).toContain("Held room costs what its nodes cost")
    expect(sbx("profile", "set", "aws", "nitro.reserve", "3").code).toBe(0)
    expect(JSON.parse(sbx("commands", "--json", "-p", "aws").stdout).pluginCommands.some((c: { name: string }) => c.name === "reserve")).toBe(true)
    expect(sbx("config", "check").code).toBe(0)
    const wrong = sbx("profile", "set", "aws", "nitro.reserve", "lots")
    expect(sbx("profile", "ls").stdout + wrong.stderr).toContain("reserve is how many sandboxes' worth of room may be held ahead of time")
  })
})


describe("control plane forwarding for reserve, image, and up --reserve-key", () => {
  test("forwards reserve, reserve ls, reserve rm, image build/bake, and up --reserve-key via [control] url", async () => {
    const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs")
    const { tmpdir } = await import("node:os")
    const { join } = await import("node:path")
    const { serve } = await import("../src/control/server.ts")
    const { rootFromInput } = await import("../src/core/config.ts")
    const { nitro } = await import("../src/providers/nitro/index.ts")
    const { ssh } = await import("../src/plugins/ssh/index.ts")

    const recorded: Array<{ profile?: string; argv: string[] }> = []
    const stub = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url)
        if (url.pathname === "/v1") {
          return Response.json({ name: "sbxctl", version: "test", profiles: ["team"], defaultProfile: "team", signIn: null })
        }
        if (url.pathname === "/v1/me") {
          return Response.json({ person: "ada", email: "ada@example.com", admin: true, signedIn: false })
        }
        if (url.pathname === "/v1/run") {
          const body = (await req.json()) as { profile?: string; argv: string[] }
          recorded.push(body)
          const words = body.argv[0] === "--provider" ? body.argv.slice(2) : body.argv
          const head = words[0]
          let out = "{}"
          if (head === "_provider") {
            out = JSON.stringify({ name: "nitro", description: "AWS Nitro", app: "sbx", capabilities: ["snapshots", "secrets", "connectTokens", "sidecars"], lifetimeLimit: true })
          } else if (head === "_records") {
            out = JSON.stringify({ sandboxes: [] })
          } else if (head === "reserve" && words[1] === "ls") {
            out = JSON.stringify({ profile: "team", max: 16, held: 2, reservations: [{ id: "r1", key: "eval-1", slots: 2 }] })
          } else if (head === "reserve" && words[1] === "rm") {
            out = JSON.stringify({ removed: ["r1"], slots: 2 })
          } else if (head === "reserve") {
            out = JSON.stringify({ id: "r1", slots: 2, ready: 2, expires: "2030-01-01T00:00:00.000Z", cpu: 2, memoryMiB: 4096, image: "img", ttlSeconds: 1800, max: 16, warm: true, key: "eval-1" })
          } else if (head === "image") {
            out = JSON.stringify({ profile: "team", image: "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:tag" })
          } else if (head === "ls") {
            out = JSON.stringify({ sandboxes: [] })
          } else if (head === "up") {
            return new Response(`${JSON.stringify({ err: "captured up" })}\n${JSON.stringify({ exit: 1 })}\n`, { headers: { "content-type": "application/x-ndjson" } })
          }
          return new Response(`${JSON.stringify({ out: `${out}\n` })}\n${JSON.stringify({ exit: 0 })}\n`, { headers: { "content-type": "application/x-ndjson" } })
        }
        return new Response("not found", { status: 404 })
      },
    })

    const cfgDir = mkdtempSync(join(tmpdir(), "sbx-reserve-cp-cfg-"))
    const stateDir = mkdtempSync(join(tmpdir(), "sbx-reserve-cp-state-"))
    const srvCfgDir = mkdtempSync(join(tmpdir(), "sbx-reserve-srv-cfg-"))
    let stopReal: (() => void) | undefined
    try {
      // Client profile deliberately sets reserve = 0 so `reserve` isn't registered locally yet still forwards!
      writeFileSync(
        join(cfgDir, "config.toml"),
        [
          `default_profile = "team"`,
          `[defaults.ssh]`,
          `enabled = true`,
          `[profiles.team]`,
          `provider = "nitro"`,
          `[profiles.team.nitro]`,
          `region = "us-west-2"`,
          `reserve = 0`,
          `[profiles.team.image]`,
          `enabled = true`,
          `[profiles.team.control]`,
          `url = "http://127.0.0.1:${stub.port}"`,
          ``,
        ].join("\n"),
      )

      const runCli = async (...args: string[]) => {
        const proc = Bun.spawn(["bun", "src/cli.ts", ...args], {
          env: { ...process.env, HOME: cfgDir, SBX_CONFIG_DIR: cfgDir, SBX_STATE_DIR: stateDir, SBX_NO_PIN: "1", SBX_REPO: "off", SBX_TOKEN: "" },
          stdout: "pipe",
          stderr: "pipe",
        })
        const [code, stdout, stderr] = await Promise.all([proc.exited, new Response(proc.stdout).text(), new Response(proc.stderr).text()])
        return { code, stdout, stderr }
      }

      const resCreate = await runCli("reserve", "--count", "2", "--warm", "--key", "eval-1", "--json", "-p", "team")
      expect(resCreate.code).toBe(0)
      expect(JSON.parse(resCreate.stdout)).toMatchObject({ id: "r1", warm: true, key: "eval-1" })

      const resLs = await runCli("reserve", "ls", "--key", "eval-1", "--json", "-p", "team")
      expect(resLs.code).toBe(0)
      expect(JSON.parse(resLs.stdout)).toMatchObject({ held: 2 })

      const resRm = await runCli("reserve", "rm", "--key", "eval-1", "--json", "-p", "team")
      expect(resRm.code).toBe(0)
      expect(JSON.parse(resRm.stdout)).toMatchObject({ removed: ["r1"], slots: 2 })

      const imgBuild = await runCli("image", "build", "--json", "-p", "team")
      expect(imgBuild.code).toBe(0)
      const imgBake = await runCli("image", "bake", "--json", "-p", "team")
      expect(imgBake.code).toBe(0)

      // `up --reserve-key` forwards --reserve-key through the control plane.
      await runCli("up", "api", "--reserve-key", "eval-1", "--no-open", "--json", "-p", "team")

      expect(recorded.some((r) => r.profile === "team" && r.argv[0] === "reserve" && r.argv.includes("--warm") && r.argv.includes("--key") && r.argv.includes("eval-1"))).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "reserve" && r.argv[1] === "ls" && r.argv.includes("--key") && r.argv.includes("eval-1"))).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "reserve" && r.argv[1] === "rm" && r.argv.includes("--key") && r.argv.includes("eval-1"))).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "image" && r.argv[1] === "build")).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "image" && r.argv[1] === "bake")).toBe(true)
      const upCall = recorded.find((r) => r.argv[0] === "up")
      expect(upCall).toBeDefined()
      expect(upCall!.argv).toContain("--reserve-key")
      expect(upCall!.argv).toContain("eval-1")

      // Real serve() instance with nitro.reserve = 0 refuses forwarded `reserve` with clear HTTP 400 error.
      const root = rootFromInput(join(srvCfgDir, "config.ts"), {
        profiles: { team: { provider: nitro({ region: "us-west-2", reserve: 0 }), plugins: [ssh()], cpu: 2, memoryMiB: 4096 } },
      })
      const realSrv = serve({ root, host: "127.0.0.1", port: 0, say: () => {} })
      stopReal = realSrv.stop
      writeFileSync(
        join(cfgDir, "config.toml"),
        [
          `default_profile = "team"`,
          `[defaults.ssh]`,
          `enabled = true`,
          `[profiles.team]`,
          `provider = "nitro"`,
          `[profiles.team.nitro]`,
          `region = "us-west-2"`,
          `reserve = 0`,
          `[profiles.team.control]`,
          `url = "http://127.0.0.1:${realSrv.server.port}"`,
          ``,
        ].join("\n"),
      )
      const refusedRes = await runCli("reserve", "--count", "1", "-p", "team")
      expect(refusedRes.code).toBe(1)
      expect(refusedRes.stderr).toContain("[nitro] reserve = 0")
    } finally {
      stub.stop(true)
      stopReal?.()
      rmSync(cfgDir, { recursive: true, force: true })
      rmSync(stateDir, { recursive: true, force: true })
      rmSync(srvCfgDir, { recursive: true, force: true })
    }
  })
})
