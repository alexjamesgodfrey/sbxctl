/**
 * Builds sbxctl as one file per platform, into dist/: sbx-darwin-arm64, sbx-darwin-x64,
 * sbx-linux-x64, sbx-linux-arm64, each gzipped beside it (sbx-linux-x64.gz, ...), and SHA256SUMS
 * for them all. These are what a release carries. install.sh (site/install.sh) downloads the .gz,
 * under half the size; the plain files are for install scripts from before the .gz. Each has the
 * commit it was built from in it, so a repo's pin (core/pin.ts) knows what it is.
 *
 * They carry their code compiled already, as bytecode, beside its source: `sbx` starts in a quarter
 * of the CPU, for 10 MB more to download. Bytecode is only for the Bun it was made by, which is
 * the one inside the same file; any other reads the source. It needs `--format=esm`: the TUI's
 * library awaits at its top level.
 *
 * The build tries it before it trusts it (build-check.ts): the file for this machine is run, beside
 * one without. When anything is wrong the whole build is made without bytecode, and says so.
 *
 *   bun install --os='*' --cpu='*'     # once: the TUI's native part for every platform
 *                                      # (on Linux with --libc='*' too)
 *   bun scripts/build.ts [TARGET...]   # all four, or the ones named (darwin-arm64, ...)
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { gzipSync } from "node:zlib"
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { whyNotBytecode } from "./build-check.ts"

const ROOT = resolve(import.meta.dir, "..")
const DIST = join(ROOT, "dist")
const TARGETS = ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64"]

const wanted = process.argv.slice(2)
for (const target of wanted) if (!TARGETS.includes(target)) throw new Error(`no target ${target}: one of ${TARGETS.join(", ")}`)
const targets = wanted.length ? wanted : TARGETS

const git = spawnSync("git", ["-C", ROOT, "rev-parse", "HEAD"], { encoding: "utf8" })
if (git.status !== 0) throw new Error("not a git checkout: the build needs the commit it is made from")
const commit = git.stdout.trim()
if (spawnSync("git", ["-C", ROOT, "diff", "--quiet", "HEAD"]).status !== 0) console.error(`build: the checkout has changes that are not committed; the files will say ${commit.slice(0, 12)} all the same`)

/** Compile sbx for a target; false when Bun could not. */
const compile = (target: string, out: string, bytecode: boolean) =>
  spawnSync(
    "bun",
    ["build", "--compile", `--target=bun-${target}`, "--minify-syntax", ...(bytecode ? ["--bytecode", "--format=esm"] : []), `--define=SBXCTL_BUILD_COMMIT=${JSON.stringify(commit)}`, join(ROOT, "src", "cli.ts"), "--outfile", out],
    { stdio: ["ignore", "ignore", "inherit"] },
  ).status === 0

/** Said so that nobody misses it: a release without bytecode works, and starts several times slower. */
const without = (why: string) => {
  console.error(`\nbuild: !!! NO BYTECODE in this build, so every sbx command starts several times slower: ${why}\n`)
  // A line of its own on the run's page.
  if (process.env.GITHUB_ACTIONS) console.log(`::warning title=sbx is built without bytecode::${why.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A")}`)
}

const own = `${process.platform}-${process.arch}`
const scratch = mkdtempSync(join(tmpdir(), "sbx-build-"))
/** The file for this machine as it was tried, which is the one that is released. */
let tried: string | undefined

/** Why this build is to be made without bytecode; undefined when it may have it. */
const refused = async (): Promise<string | undefined> => {
  if (!TARGETS.includes(own)) return `none of its files can be run on this machine (${own}) to try it`
  const [plain, bytecode] = ["plain", "bytecode"].map((dir) => join(scratch, dir, `sbx-${own}`)) as [string, string]
  if (!compile(own, plain, false)) return `sbx-${own} could not be built to try it`
  if (!compile(own, bytecode, true)) return `Bun could not build sbx-${own} with it`
  const why = await whyNotBytecode(plain, bytecode, process.platform === "darwin" ? ["codesign", "-v"] : undefined)
  if (why) return `sbx-${own}: ${why}`
  tried = bytecode
  return undefined
}

/** Every file; the target that could not be built, if one could not. */
const build = (bytecode: boolean): string | undefined => {
  rmSync(DIST, { recursive: true, force: true })
  mkdirSync(DIST, { recursive: true })
  const sums: string[] = []
  for (const target of targets) {
    const file = `sbx-${target}`
    const out = join(DIST, file)
    if (bytecode && target === own && tried) copyFileSync(tried, out)
    else if (!compile(target, out, bytecode)) return target
    const bytes = readFileSync(out)
    const gz = gzipSync(bytes, { level: 9 })
    writeFileSync(`${out}.gz`, gz)
    sums.push(`${createHash("sha256").update(bytes).digest("hex")}  ${file}`)
    sums.push(`${createHash("sha256").update(gz).digest("hex")}  ${file}.gz`)
    console.error(`build: ${file}`)
  }
  writeFileSync(join(DIST, "SHA256SUMS"), `${sums.join("\n")}\n`)
  return undefined
}

for (const target of targets) {
  const native = join(ROOT, "node_modules", "@opentui", `core-${target}`)
  if (!existsSync(native)) throw new Error(`${native} is missing: run \`bun install --os='*' --cpu='*'\` first`)
}
try {
  const why = await refused()
  let failed: string | undefined
  if (why) without(why)
  else {
    console.error(`build: with bytecode, which sbx-${own} was tried with`)
    failed = build(true)
    if (failed) without(`Bun could not build sbx-${failed} with it`)
  }
  if (why || failed) failed = build(false)
  if (failed) throw new Error(`building sbx-${failed} failed`)
} finally {
  rmSync(scratch, { recursive: true, force: true })
}
console.error(`build: ${DIST} (${commit.slice(0, 12)})`)
