/**
 * The cron provider (src/core/cron-provider.ts, src/cron/modal.ts): what a profile's `[cron]`
 * stands for, what a cron is handed to run `sbx wake --due` somewhere else, and what the Modal
 * one deploys. Modal's own command is a script here that keeps what it was given.
 */
import { afterAll, beforeEach, describe, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parse } from "smol-toml"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-cron-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { CONFIG_DIR } = await import("../src/core/host.ts")
const { loadRoot } = await import("../src/core/config.ts")
const { cronJob } = await import("../src/core/cron-provider.ts")
const { modalCron, modalCronSubject } = await import("../src/cron/modal.ts")
afterAll(() => {
  rmSync(TMP, { recursive: true, force: true })
  delete process.env.SBX_REPO
  delete process.env.SBX_TRUST
})

const TEAM = `
[profiles.team.modal]
secret = "team/modal"
workspace = "acme"
environment = "dev"
aws_profile = "mine"

[profiles.team.ssh]
enabled = true

[profiles.team.state]
provider = "aws"

[profiles.team.models]
anthropic_base_url = "https://my-proxy.example/models"
key_secret = "my-key"
`
const CRON = `
[profiles.team.cron]
provider = "modal"
role_arn = "arn:aws:iam::123456789012:role/sbx-cron-team"
`
const OTHER = `
[profiles.solo.modal]
profile = "laptop"

[profiles.solo.ssh]
enabled = true
`

const config = (text: string) => {
  mkdirSync(CONFIG_DIR, { recursive: true })
  writeFileSync(join(CONFIG_DIR, "config.toml"), text)
}
beforeEach(() => {
  delete process.env.SBX_REPO
  delete process.env.SBX_TRUST
})

describe("[cron]", () => {
  test("is the profile's cron provider: a Modal app named after the profile, in [modal]'s environment", async () => {
    config(TEAM + CRON)
    const profile = (await loadRoot(TMP)).profile("team")
    expect(profile.cron).toMatchObject({ kind: "cron", name: "modal", description: "Modal app sbx-cron-team (acme/dev)" })
    expect((await loadRoot(TMP)).profile("team").shared).toBe(true)
  })

  test("needs the sandboxes kept where it can read them, and a Modal account to run in", async () => {
    config(TEAM.replace('[profiles.team.state]\nprovider = "aws"\n', "") + CRON)
    await expect(loadRoot(TMP).then((root) => root.profile("team"))).rejects.toThrow("[cron] needs the profile's sandboxes kept where it can read them: a state provider")
    config(TEAM + '[profiles.team.cron]\nprovider = "lambda"\n')
    await expect(loadRoot(TMP).then((root) => root.profile("team"))).rejects.toThrow('[cron] provider is "modal", not "lambda"')
  })
})

describe("what a cron is handed", () => {
  test("a profile of your own: your config.toml without your other profiles and your machine's sign-ins, as a person called cron with no apps", async () => {
    // Your AWS sign-in for every profile is this machine's too.
    config('aws_profile = "everywhere"\n' + TEAM + CRON + OTHER)
    const root = await loadRoot(TMP)
    const job = await cronJob(root, root.profile("team"))
    expect(job.profile).toBe("team")
    expect(job.args).toEqual(["-p", "team", "wake", "--due", "--json"])
    expect(job.env).toEqual({ SBX_CONFIG_DIR: "$ROOT/config", SBX_USER: "cron", SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" })
    expect(job.files.map((file) => file.path)).toEqual(["config/config.toml"])
    const file = parse(job.files[0]!.content) as { profiles: Record<string, Record<string, Record<string, unknown>>> }
    expect(Object.keys(file.profiles)).toEqual(["team"])
    expect(file).not.toHaveProperty("aws_profile")
    expect(file.profiles.team!.modal).toEqual({ secret: "team/modal", workspace: "acme", environment: "dev" })
    expect(file.profiles.team!.t3).toEqual({ app: false })
    expect(file.profiles.team!.rex).toEqual({ app: false })
    expect(file.profiles.team!.cron).toMatchObject({ provider: "modal" })
    // A checkout: its own sources are what runs there.
    expect(job.sbxctl).toMatchObject({ source: realpathSync(join(import.meta.dir, "..")), bun: Bun.version })
  })

  test("a repo's profile: the repo's .sbxctl/ as it is, and nothing of yours but that", async () => {
    const repo = join(TMP, "repo")
    mkdirSync(join(repo, ".sbxctl"), { recursive: true })
    writeFileSync(join(repo, ".sbxctl", "config.toml"), TEAM.replace('aws_profile = "mine"\n', "").replace(/\[profiles\.team\.models\][^[]*/, "") + CRON)
    writeFileSync(join(repo, ".sbxctl", "setup.sh"), "echo hello\n")
    // Yours, over the repo's: your sign-in and your model proxy.
    config('[profiles.team.modal]\naws_profile = "mine"\n[profiles.team.models]\nanthropic_base_url = "https://my-proxy.example/models"\n')
    process.env.SBX_REPO = repo
    process.env.SBX_TRUST = "1"
    const root = await loadRoot(repo)
    const profile = root.profile("team")
    expect(profile.repo).toBe(repo)
    const job = await cronJob(root, profile)
    expect(job.env).toMatchObject({ SBX_REPO: "$ROOT/repo", SBX_TRUST: "1", SBX_USER: "cron" })
    expect(job.files.map((file) => file.path).sort()).toEqual(["config/config.toml", "repo/.sbxctl/config.toml", "repo/.sbxctl/setup.sh"])
    const own = parse(job.files.find((file) => file.path === "config/config.toml")!.content)
    expect(own).toEqual({ profiles: { team: { t3: { app: false }, rex: { app: false } } } })
  })

  test("is refused where the cron could not wake anything, with what stands in the way", async () => {
    config(OTHER)
    const root = await loadRoot(TMP)
    await expect(cronJob(root, root.profile("solo"))).rejects.toThrow("keeps its sandboxes on this machine only")
    config(OTHER + '[profiles.solo.state]\nprovider = "aws"\n')
    const shared = await loadRoot(TMP)
    await expect(cronJob(shared, shared.profile("solo"))).rejects.toThrow("signs in to Modal with profile laptop in ~/.modal.toml, a file on this machine that the cron does not have")
  })
})

describe("a profile's own job", () => {
  test("is in what `sbx wake` and `sbx cron status` say is scheduled, though no sandbox has a schedule", async () => {
    const world = join(TMP, "own-job")
    mkdirSync(join(world, "config"), { recursive: true })
    writeFileSync(
      join(world, "config", "sbxctl.config.ts"),
      `import { defineConfig, dockerLocal, start } from "${join(import.meta.dir, "../src/index.ts")}"
export default defineConfig({ defaultProfile: "plain", profiles: {
  plain: { provider: dockerLocal() },
  jobs: { provider: dockerLocal(), plugins: [start({ command: "true" })], schedule: { cron: "0 3 * * *", tz: "UTC", owner: "ana" } },
} })`,
    )
    const sbx = async (...args: string[]) => {
      const run = Bun.spawn(["bun", join(import.meta.dir, "../src/cli.ts"), ...args], { env: { ...process.env, SBX_CONFIG_DIR: join(world, "config"), SBX_STATE_DIR: join(world, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" }, stdout: "pipe", stderr: "pipe" })
      const [out, err] = await Promise.all([new Response(run.stdout).text(), new Response(run.stderr).text()])
      expect(`${await run.exited} ${err}`).toStartWith("0 ")
      return out
    }
    const [list, text, own, none] = await Promise.all([sbx("wake", "--json"), sbx("wake"), sbx("cron", "status", "-p", "jobs", "--json"), sbx("cron", "status", "-p", "plain", "--json")])
    const job = { cron: "0 3 * * *", tz: "UTC", owner: "ana", next: expect.stringMatching(/T03:00:00/) }
    expect(JSON.parse(list)).toMatchObject({ wakes: [], schedules: [{ profile: "jobs", ...job }], profiles: [{ profile: "jobs", acting: false }] })
    expect(text).toContain("`sbx wake --run -p jobs`")
    expect(text).not.toContain("no sandbox wakes")
    expect(JSON.parse(own)).toMatchObject({ scheduled: 0, schedule: job })
    expect(JSON.parse(none).schedule).toBeNull()
  }, 60_000)
})

describe("the Modal cron", () => {
  /** A `modal` that keeps its arguments and what `deploy` was pointed at, and answers `app list`. */
  const fakeModal = (apps: string) => {
    const bin = join(TMP, `bin-${Math.random().toString(36).slice(2)}`)
    mkdirSync(bin)
    const seen = join(bin, "seen")
    writeFileSync(
      join(bin, "modal"),
      `#!/bin/sh
echo "$MODAL_TOKEN_ID $MODAL_ENVIRONMENT $*" >> ${seen}/calls
case "$1" in
  --version) echo "modal client version: 9.9.9" ;;
  deploy) cp -R . ${seen}/deployed; echo "✓ App deployed" ;;
  app) if [ "$2" = list ]; then cat ${seen}/apps.json; fi ;;
esac
`,
    )
    chmodSync(join(bin, "modal"), 0o755)
    mkdirSync(seen)
    writeFileSync(join(seen, "apps.json"), apps)
    return { bin, seen, calls: () => readFileSync(join(seen, "calls"), "utf8").trim().split("\n") }
  }
  const withPath = async <A>(bin: string, run: () => Promise<A>) => {
    const before = process.env.PATH
    process.env.PATH = `${bin}:${before}`
    try {
      return await run()
    } finally {
      process.env.PATH = before
    }
  }
  const cron = () => modalCron({ profile: "team", environment: "dev", workspace: "acme", token: async () => ({ tokenId: "ak-test", tokenSecret: "as-test" }), roleArn: "arn:aws:iam::123456789012:role/sbx-cron-team", region: "us-west-2", secret: "sbx-cron-env" })

  test("deploys one app that runs the job every minute, with the configuration beside it and no credential in it", async () => {
    const modal = fakeModal("[]")
    const said: string[] = []
    const done = await withPath(modal.bin, () =>
      cron().setup(
        { profile: "team", args: ["-p", "team", "wake", "--due", "--json"], files: [{ path: "config/config.toml", content: "x = 1\n" }], env: { SBX_CONFIG_DIR: "$ROOT/config" }, sbxctl: { version: "v0.6.0" } },
        (line) => said.push(line),
      ),
    )
    expect(done.said).toBe("Modal app sbx-cron-team (acme/dev) runs `sbx -p team wake --due --json` every minute")
    expect(said).toContain("✓ App deployed")
    expect(modal.calls().at(-1)).toBe("ak-test dev deploy sbx_cron.py")
    expect(readFileSync(join(modal.seen, "deployed", "bundle", "config", "config.toml"), "utf8")).toBe("x = 1\n")
    const source = readFileSync(join(modal.seen, "deployed", "sbx_cron.py"), "utf8")
    expect(source).toContain('schedule=modal.Cron("* * * * *")')
    expect(source).not.toContain("as-test")
    const job = JSON.parse(Buffer.from(/b64decode\("([A-Za-z0-9+/=]+)"\)/.exec(source)![1]!, "base64").toString())
    expect(job).toMatchObject({
      app: "sbx-cron-team",
      command: ["/opt/sbxctl/bin/sbx", "-p", "team", "wake", "--due", "--json"],
      env: { SBX_CONFIG_DIR: "$ROOT/config" },
      secrets: ["sbx-cron-env"],
      role_arn: "arn:aws:iam::123456789012:role/sbx-cron-team",
      region: "us-west-2",
    })
    expect(job.install.at(-1)).toContain("SBX_VERSION=v0.6.0")
    expect(JSON.stringify(job)).not.toContain("as-test")
  })

  test("a checkout runs its own sources there, with the Bun it runs with here", async () => {
    const modal = fakeModal("[]")
    await withPath(modal.bin, () => cron().setup({ profile: "team", args: ["wake", "--due"], files: [], env: {}, sbxctl: { source: "/src/sbxctl", bun: "1.4.4" } }, () => {}))
    const source = readFileSync(join(modal.seen, "deployed", "sbx_cron.py"), "utf8")
    const job = JSON.parse(Buffer.from(/b64decode\("([A-Za-z0-9+/=]+)"\)/.exec(source)![1]!, "base64").toString())
    expect(job).toMatchObject({ source: "/src/sbxctl", command: ["bun", "/opt/sbxctl/src/cli.ts", "wake", "--due"] })
    expect(job.install.at(-1)).toContain("bun-v1.4.4")
  })

  test("says whether it is deployed, and stops the app to take it away", async () => {
    const none = fakeModal("[]")
    expect(await withPath(none.bin, () => cron().status())).toEqual({ deployed: false, said: "Modal app sbx-cron-team (acme/dev) is not set up: `sbx cron setup`" })
    expect(await withPath(none.bin, () => cron().remove())).toMatchObject({ removed: false })
    const there = fakeModal(JSON.stringify([{ app_id: "ap-1", description: "sbx-cron-team", state: "deployed" }, { app_id: "ap-0", description: "sbx-cron-team", state: "stopped" }, { app_id: "ap-2", description: "sbx", state: "deployed" }]))
    expect(await withPath(there.bin, () => cron().status())).toEqual({ deployed: true, said: "Modal app sbx-cron-team (acme/dev) is deployed" })
    expect(await withPath(there.bin, () => cron().remove())).toMatchObject({ removed: true })
    expect(there.calls().at(-1)).toBe("ak-test dev app stop sbx-cron-team")
  })

  test("is, to AWS, the one function of that app in that environment", () => {
    expect(modalCronSubject("ac-123", "dev", "sbx-cron-team")).toBe("modal:workspace_id:ac-123:environment_name:dev:app_name:sbx-cron-team:function_name:tick:container_id:*")
  })

  test("the file it deploys is valid Python", () => {
    const python = Bun.spawnSync(["python3", "-m", "py_compile", join(import.meta.dir, "..", "src", "cron", "modal_app.py")], { env: { ...process.env, PYTHONPYCACHEPREFIX: join(TMP, "pyc") } })
    expect(python.stderr.toString()).toBe("")
    expect(existsSync(join(import.meta.dir, "..", "src", "cron", "modal_app.py"))).toBe(true)
  })
})
