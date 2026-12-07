/**
 * The TUI's real dependencies (src/tui/live.ts, src/core/inspect.ts), as far as they can be
 * tried without a sandbox: the script that reads one is run here with bash against a temp
 * directory and stand-in `t3` and `docker` commands, and the CLI is only ever asked for its help.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { INSPECT_SCRIPT, parseInspect } from "../src/core/inspect.ts"

// core/host.ts reads these when it is first imported: point them at a temp dir before that.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-tui-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { profilesOf, selfCommand, stream } = await import("../src/tui/live.ts")
const { rootFromInput } = await import("../src/core/config.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

// ---------------------------------------------------------------- a stand-in for the sandbox

let roots = 0
/** A fresh directory to play the sandbox's /run/sbx and /var/lib/sbx, and one for its commands. */
const sandbox = () => {
  const root = join(TMP, `sandbox-${++roots}`)
  for (const dir of ["run", "lib", "bin"]) mkdirSync(join(root, dir), { recursive: true })
  return root
}

const command = (root: string, name: string, script: string) => {
  writeFileSync(join(root, "bin", name), `#!/bin/sh\n${script}\n`)
  chmodSync(join(root, "bin", name), 0o755)
}

/** Run the script as the sandbox would, with its two directories moved under `root`. */
const inspect = (root: string) => {
  if (!root.startsWith(`${TMP}/`)) throw new Error(`refusing to run the script outside the test's temp dir: ${root}`)
  const script = INSPECT_SCRIPT.replaceAll("/run/sbx/", `${root}/run/`).replaceAll("/var/lib/sbx/", `${root}/lib/`)
  const result = spawnSync("bash", ["-c", script], { encoding: "utf8", env: { PATH: `${root}/bin:/usr/bin:/bin` } })
  expect(result.status).toBe(0)
  return result.stdout
}

describe("reading a sandbox", () => {
  test("the script moves cleanly, so the test runs what the sandbox runs", () => {
    expect(INSPECT_SCRIPT).toContain("cat /run/sbx/state")
    expect(INSPECT_SCRIPT).toContain("cat /var/lib/sbx/setup-status")
    expect(INSPECT_SCRIPT).toContain(". /var/lib/sbx/sbx.env")
    expect(INSPECT_SCRIPT).toContain('t3 thread list --json --project "${SBX_WORKDIR:-}" --base-dir /root/.t3')
    expect(INSPECT_SCRIPT).toContain("docker ps --format '{{json .}}'")
  })

  test("with nothing there to read, every part is absent and the script still answers", () => {
    const stdout = inspect(sandbox())
    expect(stdout.trim().split("\n")).toHaveLength(1)
    expect(parseInspect(stdout)).toEqual({ boot: null, setup: null, threads: null, containers: null })
  })

  test("reads the boot's state, the last setup, T3's threads and the containers", () => {
    const root = sandbox()
    writeFileSync(join(root, "run", "state"), "ready\n")
    writeFileSync(join(root, "lib", "setup-status"), "3 2026-12-02T16:02:00Z\n")
    writeFileSync(join(root, "lib", "sbx.env"), "SBX_NAME='api'\nSBX_WORKDIR='/work/api'\n")
    command(root, "timeout", 'shift; exec "$@"')
    // Answers only the question the script should ask, so a wrong one reads as "T3 did not answer".
    command(
      root,
      "t3",
      `[ "$*" = "thread list --json --project /work/api --base-dir /root/.t3" ] || exit 1
cat <<'JSON'
[{"threadId":"t1","title":"It's \\"quoted\\" & done","status":"running","updatedAt":"2026-12-02T17:59:00Z","archivedAt":null},
 {"threadId":"t2","status":"idle","archivedAt":"2026-12-01T10:00:00Z"}]
JSON`,
    )
    command(
      root,
      "docker",
      `[ "$1" = ps ] || exit 1
echo '{"Names":"api-postgres-1","Image":"postgres:16","Status":"Up 2 hours"}'
echo '{"Names":"api-redis-1","Image":"redis:7","Status":"Up 5 minutes (healthy)"}'`,
    )
    expect(parseInspect(inspect(root))).toEqual({
      boot: "ready",
      setup: { exitCode: 3, at: "2026-12-02T16:02:00Z" },
      threads: [
        { title: 'It\'s "quoted" & done', status: "running", updatedAt: "2026-12-02T17:59:00Z", archived: false },
        { title: "t2", status: "idle", updatedAt: null, archived: true },
      ],
      containers: [
        { name: "api-postgres-1", image: "postgres:16", status: "Up 2 hours" },
        { name: "api-redis-1", image: "redis:7", status: "Up 5 minutes (healthy)" },
      ],
    })
  })

  test("tolerates each part failing on its own", () => {
    const root = sandbox()
    writeFileSync(join(root, "run", "state"), "failed: could not clone the repo\n")
    command(root, "timeout", 'shift; exec "$@"')
    command(root, "t3", "echo 'error: server not running' >&2; exit 1")
    command(root, "docker", "echo 'Cannot connect to the Docker daemon' >&2; exit 1")
    expect(parseInspect(inspect(root))).toEqual({ boot: "failed: could not clone the repo", setup: null, threads: null, containers: [] })
    command(root, "t3", "echo 'warning: not json'")
    expect(parseInspect(inspect(root)).threads).toBeNull()
  })

  test("finds the answer among other output, and says so when there is none", () => {
    const answer = '{"state":"cmVhZHkK","setup":"","threads":"W10=","docker":false,"containers":""}'
    expect(parseInspect(`a line a boot step printed\n${answer}\n`)).toEqual({ boot: "ready", setup: null, threads: [], containers: null })
    expect(() => parseInspect("sbx: api is asleep\n")).toThrow("the sandbox did not answer the read")
    expect(() => parseInspect("")).toThrow("the sandbox did not answer the read")
  })

  test("merges threads across multiple per-person base dirs when SBX_T3_PER_PERSON=1", () => {
    const root = sandbox()
    const aliceBase = join(root, "home/alice/.t3")
    const bobBase = join(root, "home/bob/.t3")
    mkdirSync(aliceBase, { recursive: true })
    mkdirSync(bobBase, { recursive: true })
    writeFileSync(join(root, "run", "state"), "ready\n")
    writeFileSync(
      join(root, "lib", "sbx.env"),
      `SBX_NAME='api'\nSBX_WORKDIR='/work/api'\nSBX_T3_PER_PERSON='1'\nSBX_T3_BASE_DIRS='${aliceBase}:${bobBase}'\n`,
    )
    command(root, "timeout", 'shift; exec "$@"')
    command(
      root,
      "t3",
      `case "$*" in
  *"--base-dir ${aliceBase}"*) echo '[{"threadId":"t1","title":"Alice","status":"running","updatedAt":"2026-12-02T17:59:00Z","archivedAt":null}]' ;;
  *"--base-dir ${bobBase}"*) echo '[{"threadId":"t2","title":"Bob","status":"idle","archivedAt":"2026-12-01T10:00:00Z"}]' ;;
  *) exit 1 ;;
esac`,
    )
    expect(parseInspect(inspect(root))).toEqual({
      boot: "ready",
      setup: null,
      threads: [
        { title: "Alice", status: "running", updatedAt: "2026-12-02T17:59:00Z", archived: false },
        { title: "Bob", status: "idle", updatedAt: null, archived: true },
      ],
      containers: null,
    })
  })
})

describe("running the CLI", () => {
  test("is this same CLI: the script bun runs, or the compiled binary alone", () => {
    expect(selfCommand("/opt/sbxctl/src/cli.ts")).toEqual([process.execPath, "/opt/sbxctl/src/cli.ts"])
    expect(selfCommand("")).toEqual([process.execPath])
    expect(selfCommand("tui")).toEqual([process.execPath])
  })

  test("streams what a command prints on stdout and stderr, in the order it printed it", async () => {
    const lines: string[] = []
    const script = "echo 'sbx: waking api' >&2; echo result; echo 'sbx: api ready' >&2; printf 'no newline'; exit 3"
    for (let round = 0; round < 5; round++) {
      lines.length = 0
      expect(await stream(["sh", "-c", script], (line) => lines.push(line))).toBe(3)
      expect(lines).toEqual(["sbx: waking api", "result", "sbx: api ready", "no newline"])
    }
  })

  test("keeps blank lines, and of a line redrawn in place only its last state", async () => {
    const lines: string[] = []
    expect(await stream(["sh", "-c", "printf 'a\\n\\nb\\n10%%\\r50%%\\r100%%\\nc\\r\\n'"], (line) => lines.push(line))).toBe(0)
    expect(lines).toEqual(["a", "", "b", "100%", "c"])
  })

  test("reaches the real CLI", async () => {
    const lines: string[] = []
    const cli = join(import.meta.dir, "../src/cli.ts")
    // `help` is answered before the configuration or the state is read.
    expect(await stream([...selfCommand(cli), "help"], (line) => lines.push(line))).toBe(0)
    expect(lines.join("\n")).toContain("up NAME [--repo URL] [--branch B]")
  })
})

describe("the profiles", () => {
  // Only what `profilesOf` reads of them: nothing here starts a provider or runs a plugin.
  const provider = (description: string) => ({ kind: "provider", name: "fake", description, layer: undefined }) as never
  const plugin = (id: string) => ({ kind: "plugin", id }) as never

  test("come from the configuration, each resolved on its own", () => {
    const root = rootFromInput("/tmp/sbxctl.config.ts", {
      defaultProfile: "work",
      profiles: {
        personal: { provider: provider("Modal jdoe/main") },
        work: { provider: provider("Modal acme/dev"), repo: "acme/api", plugins: [plugin("tailscale"), false, plugin("t3")] },
        lab: {},
        "Not-A-Name": { provider: provider("Modal acme/dev") },
      },
    })
    expect(profilesOf(root)).toEqual({
      defaultProfile: "work",
      profiles: [
        { name: "personal", provider: "Modal jdoe/main", providers: [{ name: "fake", description: "Modal jdoe/main" }], plugins: [], defaultRepo: null },
        { name: "work", provider: "Modal acme/dev", providers: [{ name: "fake", description: "Modal acme/dev" }], plugins: ["tailscale", "t3"], defaultRepo: "acme/api" },
        { name: "lab", error: 'profile lab: needs a sandbox provider, e.g. provider: modal({ profile: "..." })' },
        { name: "Not-A-Name", error: "profile Not-A-Name: profile names are lowercase letters, digits and dashes (max 20)" },
      ],
    })
  })
})
