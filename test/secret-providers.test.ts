/**
 * `sbx secret set|has|rm` act on every provider a profile makes sandboxes on, or the one
 * --provider names: a sandbox reads its secrets where it runs.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const TMP = mkdtempSync(join(tmpdir(), "sbx-secret-providers-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const CLI = resolve(import.meta.dir, "../src/cli.ts")
const helper = resolve(import.meta.dir, "bridge-local-provider.ts")
const cfg = join(TMP, "config")
mkdirSync(cfg, { recursive: true })
const dir = (name: string) => join(TMP, name)
writeFileSync(
  join(cfg, "sbxctl.config.ts"),
  `import { defineConfig } from "sbxctl"\n` +
    `import { localProvider } from ${JSON.stringify(helper)}\n` +
    `export default defineConfig({ profiles: { two: {\n` +
    `  provider: localProvider({ name: "one", baseDir: ${JSON.stringify(dir("one"))}, keepSecrets: true }),\n` +
    `  providers: [localProvider({ name: "one", baseDir: ${JSON.stringify(dir("one"))}, keepSecrets: true }), localProvider({ name: "other", baseDir: ${JSON.stringify(dir("other"))}, keepSecrets: true })],\n` +
    `  plugins: [],\n` +
    `} } })\n`,
)
const env = { ...process.env, SBX_CONFIG_DIR: cfg, SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", USER: "ada" }

const sbx = (args: string[], stdin = "") => {
  const run = Bun.spawnSync(["bun", CLI, "-p", "two", ...args], { env, stdin: new TextEncoder().encode(stdin) })
  return { code: run.exitCode, out: run.stdout.toString(), err: run.stderr.toString() }
}
const kept = (provider: string, name: string) => join(dir(provider), "secrets", name)

describe("sbx secret, on a profile with two providers", () => {
  test("set keeps it with both, has says where, rm takes it from both", () => {
    const set = sbx(["secret", "set", "linear", "--json"], "TOKEN=abc\n")
    expect(set.code).toBe(0)
    const secret = JSON.parse(set.out).secret as string
    expect(JSON.parse(set.out).providers).toEqual(["one", "other"])
    expect(JSON.parse(readFileSync(kept("one", secret), "utf8"))).toEqual({ TOKEN: "abc" })
    expect(JSON.parse(readFileSync(kept("other", secret), "utf8"))).toEqual({ TOKEN: "abc" })

    const has = sbx(["secret", "has", "linear", "--json"])
    expect(has.code).toBe(0)
    expect(JSON.parse(has.out)).toMatchObject({ has: true, providers: [{ provider: "one", has: true }, { provider: "other", has: true }] })

    // Kept with only one of them: not kept, and it says where it is missing.
    rmSync(kept("other", secret))
    const half = sbx(["secret", "has", "linear"])
    expect(half.code).toBe(1)
    expect(half.out).toContain("not with")

    const rm = sbx(["secret", "rm", "linear", "--json"])
    expect(JSON.parse(rm.out)).toMatchObject({ removed: true, providers: [{ provider: "one", removed: true }, { provider: "other", removed: false }] })
    expect(existsSync(kept("one", secret))).toBe(false)
  })

  test("--provider keeps it with that one alone, and a provider the profile lacks is refused", () => {
    const set = sbx(["--provider", "other", "secret", "set", "solo", "--json"], "K=v\n")
    expect(set.code).toBe(0)
    const secret = JSON.parse(set.out).secret as string
    expect(existsSync(kept("other", secret))).toBe(true)
    expect(existsSync(kept("one", secret))).toBe(false)

    const wrong = sbx(["--provider", "modal", "secret", "set", "solo"], "K=v\n")
    expect(wrong.code).toBe(1)
    expect(wrong.err).toContain('profile two has no provider called "modal"')
  })
})
