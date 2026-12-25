/**
 * Builds sbxctl as one file per platform, into dist/: sbx-darwin-arm64, sbx-darwin-x64,
 * sbx-linux-x64, sbx-linux-arm64, each gzipped beside it (sbx-linux-x64.gz, ...), and SHA256SUMS
 * for them all. These are what a release carries. install.sh (site/install.sh) downloads the .gz,
 * under half the size; the plain files are for install scripts from before the .gz. Each has the
 * commit it was built from in it, so a repo's pin (core/pin.ts) knows what it is.
 *
 * They carry their code compiled already, as bytecode, beside its source: `sbx` starts in a quarter
 * of the CPU, for 10 MB more to download. Bytecode is only for the Bun it was made by, which is
 * the one inside the same file. It needs `--format=esm`: the TUI's library awaits at its top level.
 *
 *   bun install --os='*' --cpu='*'     # once: the TUI's native part for every platform
 *                                      # (on Linux with --libc='*' too)
 *   bun scripts/build.ts [TARGET...]   # all four, or the ones named (darwin-arm64, ...)
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { gzipSync } from "node:zlib"
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { join, resolve } from "node:path"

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

rmSync(DIST, { recursive: true, force: true })
mkdirSync(DIST, { recursive: true })
const sums: string[] = []
for (const target of targets) {
  const native = join(ROOT, "node_modules", "@opentui", `core-${target}`)
  if (!existsSync(native)) throw new Error(`${native} is missing: run \`bun install --os='*' --cpu='*'\` first`)
  const file = `sbx-${target}`
  const out = join(DIST, file)
  const r = spawnSync(
    "bun",
    ["build", "--compile", `--target=bun-${target}`, "--minify-syntax", "--bytecode", "--format=esm", `--define=SBXCTL_BUILD_COMMIT=${JSON.stringify(commit)}`, join(ROOT, "src", "cli.ts"), "--outfile", out],
    { stdio: ["ignore", "ignore", "inherit"] },
  )
  if (r.status !== 0) throw new Error(`building ${file} failed`)
  const bytes = readFileSync(out)
  const gz = gzipSync(bytes, { level: 9 })
  writeFileSync(`${out}.gz`, gz)
  sums.push(`${createHash("sha256").update(bytes).digest("hex")}  ${file}`)
  sums.push(`${createHash("sha256").update(gz).digest("hex")}  ${file}.gz`)
  console.error(`build: ${file}`)
}
writeFileSync(join(DIST, "SHA256SUMS"), `${sums.join("\n")}\n`)
console.error(`build: ${DIST} (${commit.slice(0, 12)})`)
