/**
 * The `sbx` a world runs: the checkout under test, whole, in one directory of a few files, with
 * `modal` answered by cloud.ts. In few files because an agent runs `sbx` some ten times a trial, and
 * opening the hundreds of files of its source is most of what each run takes on a busy Mac.
 *
 * What a source file reads next to itself (guest scripts, the package's version) it still reads from
 * the checkout: `import.meta.dir` and its like are written in as they were. The stand-in is built as
 * a file of that checkout, so another version runs with its own `effect` and its own errors.
 */
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { pathToFileURL } from "node:url"

/** Written before everything else of the bundle: each run is noted for the checks, in $EVAL_LOG. */
const NOTES = `
import { appendFileSync as __note } from "node:fs"
if (process.env.EVAL_LOG) {
  const at = Date.now(); let said = ""
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = (chunk, ...rest) => { said += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"); return write(chunk, ...rest) }
  process.on("exit", (code) => __note(process.env.EVAL_LOG, JSON.stringify({ at, argv: process.argv.slice(2), exit: code, stderr: said.slice(0, 20000) }) + "\\n"))
}
`

/**
 * `steps.js FILE`: several commands in one process, for making a world and for looking at it
 * afterwards, where starting sbx for each would take most of the time. FILE is a list of argument
 * lists; what each did is printed, as a list.
 */
const STEPS = `
import { readFileSync } from "node:fs"
import { runCliArgv } from "./cli-main.ts"
const done = []
const real = { stdout: process.stdout.write.bind(process.stdout), stderr: process.stderr.write.bind(process.stderr) }
for (const argv of JSON.parse(readFileSync(process.argv[2]!, "utf8"))) {
  const said = { stdout: "", stderr: "" }
  for (const name of ["stdout", "stderr"] as const) process[name].write = ((chunk: any) => { said[name] += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"); return true }) as any
  const [log, error] = [console.log, console.error]
  console.log = (...a) => { said.stdout += a.join(" ") + "\\n" }
  console.error = (...a) => { said.stderr += a.join(" ") + "\\n" }
  const exit = await runCliArgv(argv)
  console.log = log; console.error = error
  done.push({ argv, exit, ...said })
}
real.stdout(JSON.stringify(done) + "\\n", () => process.exit(0))
`

export const bundle = async (checkout: string, outdir: string): Promise<string> => {
  const root = realpathSync(checkout)
  const modal = join(root, "src/providers/modal/index.ts")
  const cloud = join(root, "src/providers/modal/eval-cloud.ts")
  const steps = join(root, "src/eval-steps.ts")
  mkdirSync(outdir, { recursive: true })
  const placed = (path: string, text: string) =>
    text
      // Source of a sandbox's own sbx, taken as text: a bundler makes a module of it.
      .replace(/import\("(\.[^"]+)", \{ with: \{ type: "text" \} \}\)/g, (_, from: string) => `Promise.resolve({ default: ${JSON.stringify(readFileSync(join(dirname(path), from), "utf8"))} })`)
      .replaceAll("import.meta.dirname", JSON.stringify(dirname(path))).replaceAll("import.meta.dir", JSON.stringify(dirname(path))).replaceAll("import.meta.url", JSON.stringify(pathToFileURL(path).href)).replaceAll("import.meta.path", JSON.stringify(path))
  const built = await Bun.build({
    entrypoints: [join(root, "src/cli.ts"), steps], outdir, target: "bun", splitting: true, external: ["@opentui/core", "@opentui/core/*", "@vercel/board", "@vercel/board/*"],
    plugins: [{
      name: "eval",
      setup(build) {
        build.onResolve({ filter: /eval-cloud\.ts$/ }, () => ({ path: cloud }))
        build.onResolve({ filter: /eval-steps\.ts$/ }, () => ({ path: steps }))
        build.onLoad({ filter: /\/src\/.*\.ts$/ }, ({ path }) => {
          if (!path.startsWith(`${root}/src/`)) return undefined
          if (path === cloud) return { loader: "ts", contents: readFileSync(join(import.meta.dir, "cloud.ts"), "utf8").replaceAll("../../../src/", `${root}/src/`) }
          if (path === steps) return { loader: "ts", contents: STEPS }
          const text = placed(path, readFileSync(path, "utf8"))
          if (path !== modal) return { loader: "ts", contents: text }
          if (!text.includes("export const modal = ")) throw new Error(`${modal} has no \`export const modal\`: teach test/agent/eval/bundle.ts where it went`)
          return { loader: "ts", contents: `${text.replace("export const modal = ", "export const modalForReal = ")}\nexport { modal } from "./eval-cloud.ts"\n` }
        })
      },
    }],
  })
  if (!built.success) throw new Error(`bundling ${root}: ${built.logs.map(String).join("\n")}`)
  const entry = join(outdir, "sbx.js")
  writeFileSync(entry, `${NOTES}\nawait import("./cli.js")\n`)
  writeFileSync(join(outdir, "steps.js"), `await import("./eval-steps.js")\n`)
  return entry
}
if (import.meta.main) console.log(await bundle(process.argv[2]!, process.argv[3]!))
