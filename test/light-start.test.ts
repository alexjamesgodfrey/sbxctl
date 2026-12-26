/**
 * What the commands that do little load. Each starts for a Tab, a connection of ssh, a script that
 * asks for the version: one static import of the wrong file in what they share (core/pin.ts,
 * completion/sources.ts) makes every one of them load the configuration, the plugins and effect
 * again, some 700 files, and nothing else shows it. So this looks at the files, not at a time.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const ROOT = resolve(import.meta.dir, "..")
const world = realpathSync(mkdtempSync(join(tmpdir(), "sbx-light-")))
const loadedFile = join(world, "loaded")

/** Every file that `sbx ARGS` loads, from the repo's root; a package's as its name. */
const loadedBy = async (args: string[]) => {
  writeFileSync(loadedFile, "")
  const child = Bun.spawn([process.execPath, "--preload", join(ROOT, "test/helpers/record-modules.ts"), join(ROOT, "src/cli.ts"), ...args], {
    cwd: join(world, "repo"),
    env: { PATH: process.env.PATH ?? "", HOME: join(world, "home"), SBX_CONFIG_DIR: join(world, "config"), SBX_STATE_DIR: join(world, "state"), SBX_COMPLETION_NO_REFRESH: "1", SBX_TEST_LOADED: loadedFile },
    stdin: "pipe", // open until it ends: ssh-proxy is over when its input is
    stdout: "pipe",
    stderr: "pipe",
  })
  const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
  const paths = readFileSync(loadedFile, "utf8").split("\n").filter(Boolean)
  const files = [...new Set(paths.map((path) => (path.includes("/node_modules/") ? path.split("/node_modules/").pop()!.split("/").slice(0, path.includes("/node_modules/@") ? 2 : 1).join("/") : path.slice(ROOT.length + 1))))].sort()
  return { files, stdout, stderr, code }
}

/** What every command loads before it is known which it is. */
const ALWAYS = [
  "smol-toml",
  "src/cli-parse.ts",
  "src/cli.ts",
  "src/commands.ts",
  "src/core/build.ts",
  "src/core/context.ts",
  "src/core/flush.ts",
  "src/core/host.ts",
  "src/core/pin.ts",
  "src/core/repo.ts",
  "src/plugins/ssh/fast.ts",
]
/** What a command's --json has, which its --help says: descriptions, and nothing that runs. */
const SHAPES = ["src/control/api/command-docs.ts", "src/control/api/operation.ts", "src/control/api/shape.ts", "src/core/toml-literal.ts"]
const COMPLETION = ["src/completion/engine.ts", "src/completion/index.ts", "src/completion/install.ts", "src/completion/shells.ts", "src/completion/sources.ts", "src/core/found.ts", "src/core/settings-data.ts"]

describe("a command that does little loads little", () => {
  let server: Bun.Server<undefined>
  beforeAll(() => {
    // A repo with a config of its own, which every command looks for, and a profile to complete.
    for (const dir of ["home", "config", "state/ssh/tokens", "repo/.sbxctl"]) mkdirSync(join(world, dir), { recursive: true })
    writeFileSync(join(world, "config/config.toml"), 'default_profile = "work"\n[profiles.work]\nprovider = "modal"\n[profiles.work.modal]\nprofile = "acme"\n')
    writeFileSync(join(world, "repo/.sbxctl/config.toml"), '[profiles.app]\nextends = "work"\n')
    // What a sandbox's relay does for ssh-proxy: it takes the connection, says something, and ends it.
    server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (request, self) => (self.upgrade(request) ? undefined : new Response("no", { status: 400 })),
      websocket: { open: (ws) => { ws.send(Buffer.from("SSH-2.0-test\r\n")); setTimeout(() => ws.close(), 20) }, message() {} },
    })
    const token = `h.${Buffer.from(JSON.stringify({ exp: Date.now() / 1000 + 86_400 })).toString("base64url")}.s`
    writeFileSync(join(world, "state/ssh/tokens/box.json"), JSON.stringify({ instance: "i", url: `http://127.0.0.1:${server.port}`, token }))
  })
  afterAll(() => {
    server.stop(true)
    rmSync(world, { recursive: true, force: true })
  })

  for (const args of [["help"], ["--help"], ["ls", "--help"]])
    test(`sbx ${args.join(" ")}`, async () => {
      const { files, stdout, code } = await loadedBy(args)
      expect(code).toBe(0)
      expect(stdout).toContain("ls")
      expect(files).toEqual(args[0] === "ls" ? [...ALWAYS, ...SHAPES].sort() : ALWAYS)
    })

  test("sbx version", async () => {
    for (const args of [["--version"], ["version", "--json"]]) {
      const { files, stdout, code } = await loadedBy(args)
      expect(code).toBe(0)
      expect(stdout).toContain("sbxctl")
      expect(files).toEqual([...ALWAYS, "src/version.ts"].sort())
    }
  })

  test("a Tab", async () => {
    // A command, a profile (which reads the configurations), and an answer from this machine's own files.
    for (const [words, answer] of [[["sbx", ""], "ls"], [["sbx", "up", "-p", ""], "work"], [["sbx", "profile", "add", "x", "--aws-profile", ""], ":"]] as const) {
      const { files, stdout, code } = await loadedBy(["_complete", "--", ...words])
      expect(code).toBe(0)
      expect(stdout).toContain(answer)
      expect(files).toEqual([...ALWAYS, ...COMPLETION].sort())
    }
  })

  test("a connection of ssh that has its token", async () => {
    const { files, stdout, stderr, code } = await loadedBy(["ssh-proxy", "box"])
    expect(stderr).toBe("")
    expect(stdout).toBe("SSH-2.0-test\r\n")
    expect(code).toBe(0)
    expect(files).toEqual(ALWAYS)
  })
})
