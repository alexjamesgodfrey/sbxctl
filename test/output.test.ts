/** What a command prints reaches whoever reads it, whole, however slowly they read (src/core/flush.ts). */
import { afterAll, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const dir = mkdtempSync(join(tmpdir(), "sbx-output-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))
const flush = join(import.meta.dir, "../src/core/flush.ts")
const script = (name: string, print: string) => {
  const path = join(dir, name)
  writeFileSync(path, `import { exitWith } from ${JSON.stringify(flush)}\nconst long = JSON.stringify({ rows: Array.from({ length: 40_000 }, (_, i) => "row " + i) })\n${print}\nawait exitWith(3)\n`)
  return path
}
const piped = async (path: string, reader: string) => {
  const child = Bun.spawn(["bash", "-c", `"$0" "$1" | { ${reader}; }; echo "exit \${PIPESTATUS[0]}"`, process.execPath, path], { stdout: "pipe", stderr: "pipe" })
  return new Response(child.stdout).text()
}

for (const [name, print] of [["stdout.ts", "process.stdout.write(long)"], ["console.ts", "console.log(long)"], ["pieces.ts", "for (let i = 0; i < long.length; i += 5000) process.stdout.write(long.slice(i, i + 5000))"], ["stderr.ts", "process.stderr.write(long)"]] as const) {
  test(`all of a long document reaches a slow reader (${name})`, async () => {
    const path = script(name, print)
    const child = Bun.spawn(["bash", "-c", `"$0" "$1" ${name === "stderr.ts" ? "2>&1 >/dev/null" : ""} | { sleep 0.3; cat; }`, process.execPath, path], { stdout: "pipe" })
    expect((JSON.parse(await new Response(child.stdout).text()) as { rows: string[] }).rows).toHaveLength(40_000)
  })
}

test("a reader that leaves early does not hold the command up, and its status is its own", async () => {
  expect(await piped(script("head.ts", "process.stdout.write(long)"), "head -c 10")).toMatch(/^\{"rows":\["\nexit (3|141)\n$|^\{"rows":\["exit (3|141)\n$/)
  expect(await piped(script("short.ts", 'process.stdout.write("{}")'), "cat")).toBe("{}exit 3\n")
})
