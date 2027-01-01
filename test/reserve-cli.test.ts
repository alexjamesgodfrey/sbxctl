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
    expect(of("batch")[0]!.options).toEqual(["--count", "--ttl", "--wait", "--warm", "--no-scale", "--key", "--no-image", "--image-id", "--json"])
    // Also when nitro is not the profile's first provider.
    expect(of("both").map((c) => c.name)).toEqual(["reserve", "reserve ls", "reserve rm"])
  })

  test("validates --key on reserve commands and --reserve-key on up before touching AWS", () => {
    for (const [args, code, msg] of [
      [["reserve", "--count", "1", "--key", "bad key!", "-p", "batch"], 1, "must be 1–63 characters"],
      [["reserve", "ls", "--key", "bad/key", "-p", "batch"], 1, "must be 1–63 characters"],
      [["reserve", "rm", "--key=-leading", "-p", "batch"], 1, "must be 1–63 characters"],
      [["reserve", "rm", "--key", "bad$key", "-p", "batch"], 1, "must be 1–63 characters"],
      [["reserve", "rm", "abc", "--key", "eval-1", "-p", "batch"], 1, "--key"],
      [["reserve", "rm", "--all", "--key", "eval-1", "-p", "batch"], 1, "--key"],
      [["up", "api", "--reserve-key", "bad key!", "-p", "batch"], 1, "--reserve-key"],
    ] as const) {
      const res = sbx(...args)
      expect(res.code).toBe(code)
      expect(res.stderr).toContain(msg)
    }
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
    expect(help.stdout).toContain("usage: sbx reserve [--count COUNT] [--ttl TTL] [--wait] [--warm] [--no-scale] [--key KEY] [--no-image] [--image-id IMAGE-ID] [--json]")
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
    const recorded: Array<{ profile?: string; argv: string[] }> = []
    const stub = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        const { pathname } = new URL(req.url)
        if (pathname === "/v1") return Response.json({ name: "sbxctl", version: "test", profiles: ["team"], defaultProfile: "team", signIn: null })
        if (pathname === "/v1/me") return Response.json({ person: "ada", email: "ada@example.com", admin: true, signedIn: false })
        if (pathname !== "/v1/run") return new Response("not found", { status: 404 })
        const body = (await req.json()) as { profile?: string; argv: string[] }
        recorded.push(body)
        const words = body.argv[0] === "--provider" ? body.argv.slice(2) : body.argv
        const [head, sub] = words
        if (head === "up") return new Response(`${JSON.stringify({ err: "captured up" })}\n${JSON.stringify({ exit: 1 })}\n`, { headers: { "content-type": "application/x-ndjson" } })
        const out = head === "_provider"
          ? { name: "nitro", description: "AWS Nitro", app: "sbx", capabilities: ["snapshots", "secrets", "connectTokens", "sidecars"], lifetimeLimit: true }
          : head === "reserve" && sub === "ls"
            ? { profile: "team", max: 16, held: 2, reservations: [{ id: "r1", key: "eval-1", slots: 2 }] }
            : head === "reserve" && sub === "rm"
              ? { removed: ["r1"], slots: 2 }
              : head === "reserve"
                ? { id: "r1", slots: 2, ready: 2, expires: "2030-01-01T00:00:00.000Z", cpu: 2, memoryMiB: 4096, image: "img", ttlSeconds: 1800, max: 16, warm: true, key: "eval-1" }
                : head === "image"
                  ? { profile: "team", image: "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:tag" }
                  : { sandboxes: [] }
        return new Response(`${JSON.stringify({ out: `${JSON.stringify(out)}\n` })}\n${JSON.stringify({ exit: 0 })}\n`, { headers: { "content-type": "application/x-ndjson" } })
      },
    })

    const cpRoot = mkdtempSync(join(tmpdir(), "sbx-reserve-cp-"))
    const [cfgDir, stateDir] = [join(cpRoot, "cfg"), join(cpRoot, "state")]
    mkdirSync(cfgDir, { recursive: true })
    try {
      // Client profile deliberately sets reserve = 0 and omits [image] so neither is registered locally yet both still forward!
      writeFileSync(join(cfgDir, "config.toml"), `default_profile = "team"\n[defaults.ssh]\nenabled = true\n[profiles.team]\nprovider = "nitro"\n[profiles.team.nitro]\nregion = "us-west-2"\nreserve = 0\n[profiles.team.control]\nurl = "http://127.0.0.1:${stub.port}"\n[profiles.imglocal]\nprovider = "nitro"\n[profiles.imglocal.nitro]\nregion = "us-west-2"\n[profiles.imglocal.image]\nenabled = true\n[profiles.imglocal.control]\nurl = "http://127.0.0.1:${stub.port}"\n`)
      const runCli = async (...args: string[]) => {
        const proc = Bun.spawn([process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
          env: { ...process.env, HOME: cfgDir, SBX_CONFIG_DIR: cfgDir, SBX_STATE_DIR: stateDir, SBX_NO_PIN: "1", SBX_REPO: "off", SBX_TOKEN: "" },
          stdout: "pipe",
          stderr: "pipe",
        })
        const [code, stdout, stderr] = await Promise.all([proc.exited, new Response(proc.stdout).text(), new Response(proc.stderr).text()])
        return { code, stdout, stderr }
      }
      expect(JSON.parse((await runCli("reserve", "--count", "2", "--warm", "--key", "eval-1", "--json", "-p", "team")).stdout)).toMatchObject({ id: "r1", warm: true, key: "eval-1" })
      expect(JSON.parse((await runCli("reserve", "ls", "--key", "eval-1", "--json", "-p", "team")).stdout)).toMatchObject({ held: 2 })
      expect(JSON.parse((await runCli("reserve", "rm", "--key", "eval-1", "--json", "-p", "team")).stdout)).toMatchObject({ removed: ["r1"], slots: 2 })
      expect((await runCli("image", "build", "--json", "-p", "team")).code).toBe(0)
      expect((await runCli("image", "bake", "--json", "-p", "team")).code).toBe(0)
      expect((await runCli("image", "bake", "--provider", "nitro", "--json", "-p", "team")).code).toBe(0)
      await runCli("up", "api", "--reserve-key", "eval-1", "--no-open", "--json", "-p", "team")

      // When image IS enabled locally and the subcommand is missing, fail locally (exit 2) instead of forwarding.
      const beforeBare = recorded.length
      const bare = await runCli("image", "-p", "imglocal")
      expect(bare.code).toBe(2)
      expect(bare.stderr).toContain("image build")
      expect(bare.stderr).toContain("image bake")
      expect(recorded.length).toBe(beforeBare)

      expect(recorded.some((r) => r.profile === "team" && r.argv[0] === "reserve" && r.argv.includes("--warm") && r.argv.includes("eval-1"))).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "reserve" && r.argv[1] === "ls" && r.argv.includes("eval-1"))).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "reserve" && r.argv[1] === "rm" && r.argv.includes("eval-1"))).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "image" && r.argv[1] === "build")).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "image" && r.argv[1] === "bake")).toBe(true)
      expect(recorded.some((r) => r.argv[0] === "--provider" && r.argv[1] === "nitro" && r.argv[2] === "image" && r.argv[3] === "bake")).toBe(true)
      expect(recorded.find((r) => r.argv[0] === "up")?.argv).toEqual(expect.arrayContaining(["--reserve-key", "eval-1"]))
    } finally {
      stub.stop(true)
      rmSync(cpRoot, { recursive: true, force: true })
    }
  })
})
