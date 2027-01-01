/** The release's version commit reaches main although others push meanwhile (scripts/push-version.sh). */
import { afterAll, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { replacePyprojectVersion, replacePythonVersion, semverToPep440 } from "../scripts/sync-sdk-version.ts"

const dir = mkdtempSync(join(tmpdir(), "sbx-push-version-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))
const env = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.com", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.com" }
const run = (cwd: string, ...argv: string[]) => {
  const done = Bun.spawnSync(argv, { cwd, env })
  return { code: done.exitCode, out: done.stdout.toString().trim(), err: done.stderr.toString() }
}
const git = (cwd: string, ...argv: string[]) => {
  const done = run(cwd, "git", ...argv)
  if (done.code !== 0) throw new Error(`git ${argv.join(" ")}: ${done.err}`)
  return done.out
}
const world = (name: string) => {
  const at = join(dir, name)
  git(dir, "init", "-q", "--bare", "-b", "main", at)
  const clone = (who: string) => (git(dir, "clone", "-q", at, `${at}-${who}`), `${at}-${who}`)
  const commit = (repo: string, file: string, text: string) => (writeFileSync(join(repo, file), text), git(repo, "add", "-A"), git(repo, "commit", "-qm", `${file}: ${text}`), git(repo, "rev-parse", "HEAD"))
  const first = clone("first")
  git(first, "checkout", "-q", "-B", "main")
  commit(first, "package.json", "1")
  git(first, "push", "-q", "origin", "main")
  return { at, clone, commit }
}
const script = join(import.meta.dir, "../scripts/push-version.sh")

test("with main as it was, or moved meanwhile: the released commit and the other's are both there", () => {
  const w = world("moved")
  const [release, other] = [w.clone("release"), w.clone("other")]
  const released = w.commit(release, "package.json", "2")
  const theirs = w.commit(other, "feature", "new")
  git(other, "push", "-q", "origin", "main")
  expect(run(release, "bash", script).code).toBe(0)
  for (const commit of [released, theirs]) expect(run(w.at, "git", "merge-base", "--is-ancestor", commit, "main").code).toBe(0)
  expect(git(w.at, "show", "main:package.json")).toBe("2")
  expect(git(w.at, "show", "main:feature")).toBe("new")
  // Nobody pushed: the commit itself is main.
  git(release, "pull", "-q", "origin", "main")
  const next = w.commit(release, "package.json", "3")
  expect(run(release, "bash", script).code).toBe(0)
  expect(git(w.at, "rev-parse", "main")).toBe(next)
}, 60_000)

test("a version someone set meanwhile stops it, with nothing pushed", () => {
  const w = world("conflict")
  const [release, other] = [w.clone("release"), w.clone("other")]
  w.commit(release, "package.json", "2")
  const theirs = w.commit(other, "package.json", "9")
  git(other, "push", "-q", "origin", "main")
  expect(run(release, "bash", script).code).not.toBe(0)
  expect(git(w.at, "rev-parse", "main")).toBe(theirs)
}, 60_000)

test("sync-sdk-version converts SemVer to PEP 440 and updates SDK files", () => {
  expect(semverToPep440("0.5.119")).toBe("0.5.119")
  expect(semverToPep440("v1.2.3-rc.1")).toBe("1.2.3rc1")
  expect(semverToPep440("0.6.0-alpha.2")).toBe("0.6.0a2")
  expect(semverToPep440("0.6.0-beta.3")).toBe("0.6.0b3")
  expect(semverToPep440("0.6.0-dev.4")).toBe("0.6.0.dev4")
  expect(() => semverToPep440("not-a-version")).toThrow(/unsupported semver/)

  expect(replacePyprojectVersion('[project]\nversion = "0.5.15"\n', "0.5.119")).toBe('[project]\nversion = "0.5.119"\n')
  expect(replacePythonVersion('__version__ = "0.5.15"\n', "0.5.119")).toBe('__version__ = "0.5.119"\n')

  const check = run(join(import.meta.dir, ".."), "bun", "scripts/sync-sdk-version.ts", "--check")
  expect(check.code).toBe(0)

  const checkExplicit = run(join(import.meta.dir, ".."), "bun", "scripts/sync-sdk-version.ts", "--version", "v9.9.9-rc.1", "--check")
  expect(checkExplicit.code).toBe(1)
  expect(checkExplicit.err).toContain("9.9.9rc1")

  const missingVal = run(join(import.meta.dir, ".."), "bun", "scripts/sync-sdk-version.ts", "--version")
  expect(missingVal.code).toBe(2)

  const badFlag = run(join(import.meta.dir, ".."), "bun", "scripts/sync-sdk-version.ts", "--bogus")
  expect(badFlag.code).toBe(2)
})
