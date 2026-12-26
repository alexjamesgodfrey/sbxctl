/**
 * A release proves its bytecode or goes without (scripts/build.ts, build-check.ts): the real
 * build script in a repo of its own, with a stand-in for `bun build` whose files with bytecode are
 * wrong in one way each. Whatever is wrong, the build is made, with not one of its files carrying bytecode.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { whyNotBytecode } from "../scripts/build-check.ts"

const ROOT = resolve(import.meta.dir, "..")
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-build-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
const TARGETS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64"]

const script = (path: string, text: string) => {
  writeFileSync(path, `#!/bin/sh\n${text}\n`)
  chmodSync(path, 0o755)
}

/** A stand-in for sbx: it answers each command, and is a TUI in a terminal. `wrong` comes before all that. */
const SBX = (kind: "plain" | "bytecode", wrong = "") => `# ${kind}
${wrong}
${kind === "bytecode" ? '[ -n "$BUN_JSC_verboseDiskCache" ] && echo "[Disk Cache] Cache hit for sourceCode" >&2' : ""}
case "$1 $2" in
  "ls --no-such-option") echo "sbx: no such option" >&2; exit 2 ;;
  "tui "*) stty raw -echo; echo "No sandboxes yet"; dd bs=1 count=1 2>/dev/null >&2; exit 0 ;;
  *) echo "answer to $*" ;;
esac
exit 0`

/** What can be wrong with a file, and what the build says of it. */
const WRONG: Record<string, readonly [string, RegExp]> = {
  "it does not start": ["kill -SEGV $$", /`sbx --version` ends with SIGSEGV/],
  "it is not a program": ["exit 126", /ends with exit 126/],
  "one command fails": ['[ "$1" = ls ] && { echo "TypeError: x" >&2; exit 1; }', /`sbx ls --local --json` ends with exit 1.*TypeError/],
  "one command says something else": ['[ "$1" = profile ] && { echo other; exit 0; }', /`sbx profile show work --json` prints something else/],
  "a failure is taken for a success": ['[ "$2" = --no-such-option ] && exit 0', /no-such-option` ends with exit 0/],
  "its bytecode is ignored": ["unset BUN_JSC_verboseDiskCache", /its bytecode is not used/],
  "the TUI does not draw": ['[ "$1" = tui ] && exit 0', /`sbx tui` never drew its first screen/],
  "the TUI ends badly": ['[ "$1" = tui ] && { stty raw; echo "No sandboxes yet"; dd bs=1 count=1 2>/dev/null >&2; exit 7; }', /`sbx tui` ended with exit 7/],
}

/** The build script run for all targets; `wrong` is what the files with bytecode do first, `refuse` a target Bun cannot make with it. */
const build = (name: string, wrong = "", refuse = "none") => {
  const dir = join(TMP, name.replaceAll(" ", "-"))
  for (const sub of ["scripts", "src", "bin", ...TARGETS.map((target) => `node_modules/@opentui/core-${target}`)]) mkdirSync(join(dir, sub), { recursive: true })
  for (const file of ["build.ts", "build-check.ts"]) cpSync(join(ROOT, "scripts", file), join(dir, "scripts", file))
  writeFileSync(join(dir, "plain"), `#!/bin/sh\n${SBX("plain")}\n`)
  writeFileSync(join(dir, "bytecode"), `#!/bin/sh\n${SBX("bytecode", wrong)}\n`)
  script(
    join(dir, "bin", "bun"),
    `kind=plain
for a in "$@"; do case "$a" in --bytecode) kind=bytecode ;; --target=bun-*) target=\${a#--target=bun-} ;; esac; out=$a; done
[ $kind = bytecode ] && [ $target = ${refuse} ] && { echo "error: no bytecode today" >&2; exit 1; }
mkdir -p "$(dirname "$out")" && cp "${dir}/$kind" "$out" && chmod 755 "$out"`,
  )
  script(join(dir, "bin", "codesign"), "exit 0")
  const git = (...args: string[]) => spawnSync("git", ["-C", dir, "-c", "user.name=a", "-c", "user.email=a@example.com", ...args])
  git("init", "-q")
  git("commit", "-q", "--allow-empty", "-m", "x")
  const r = spawnSync(process.execPath, [join(dir, "scripts", "build.ts")], { cwd: dir, encoding: "utf8", env: { ...process.env, PATH: `${join(dir, "bin")}:${process.env.PATH}`, GITHUB_ACTIONS: "true" } })
  const kinds = TARGETS.map((target) => {
    const file = join(dir, "dist", `sbx-${target}`)
    return existsSync(file) ? readFileSync(file, "utf8").split("\n")[1] : "none"
  })
  const sums = spawnSync("sh", ["-c", "sha256sum -c SHA256SUMS 2>/dev/null || shasum -a 256 -c SHA256SUMS"], { cwd: join(dir, "dist"), encoding: "utf8" })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, kinds, summed: sums.status === 0 ? sums.stdout.match(/: OK/g)?.length : sums.stdout + sums.stderr }
}

describe("a release with bytecode", () => {
  test("carries it in every file, once the one for this machine has shown it works", () => {
    const { code, stdout, stderr, kinds, summed } = build("good")
    expect(stderr).not.toContain("NO BYTECODE")
    expect(stdout).toBe("")
    expect({ code, kinds, summed }).toEqual({ code: 0, kinds: TARGETS.map(() => "# bytecode"), summed: 8 })
  })

  for (const [name, [wrong, said]] of Object.entries(WRONG))
    test(`goes without when ${name}`, () => {
      const { code, stdout, stderr, kinds, summed } = build(name, wrong)
      expect({ code, kinds, summed }).toEqual({ code: 0, kinds: TARGETS.map(() => "# plain"), summed: 8 })
      expect(stderr).toMatch(new RegExp(`NO BYTECODE.*${said.source}`))
      expect(stdout).toStartWith("::warning title=sbx is built without bytecode::")
    })

  test("goes without, in every file, when Bun cannot make one of them", () => {
    for (const target of TARGETS) {
      const { code, stderr, kinds, summed } = build(`refused ${target}`, "", target)
      expect({ code, kinds, summed }).toEqual({ code: 0, kinds: TARGETS.map(() => "# plain"), summed: 8 })
      expect(stderr).toContain(`Bun could not build sbx-${target} with it`)
    }
  })

  test("is refused when a Mac would not take its signature, and when the other file fails too", async () => {
    const [plain, bytecode, broken] = ["plain", "bytecode", "broken"].map((name) => join(TMP, `one-${name}`)) as [string, string, string]
    script(plain, SBX("plain"))
    script(bytecode, SBX("bytecode"))
    script(broken, "exit 1")
    expect(await whyNotBytecode(plain, bytecode, ["true"])).toBeUndefined()
    expect(await whyNotBytecode(plain, bytecode, ["sh", "-c", "echo invalid signature >&2; exit 1"])).toBe("its signature does not hold: invalid signature")
    expect(await whyNotBytecode(plain, bytecode, [join(TMP, "no-codesign")])).toContain("its signature does not hold")
    expect(await whyNotBytecode(broken, broken, undefined)).toContain("fails without bytecode too")
    expect(await whyNotBytecode(plain, join(TMP, "missing"), undefined)).toContain("ENOENT")
  })
})
