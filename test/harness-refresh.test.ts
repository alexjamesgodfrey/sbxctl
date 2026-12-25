/**
 * The first boot's refresh of the agents that come as one large file (post.d/*-refresh.sh): it
 * fetches a newer one, and leaves the one that is the latest alone.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = mkdtempSync(join(tmpdir(), "sbx-refresh-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

/** What the vendors answer. `silent`: nothing that says which release is the latest. */
const run = (plugin: "antigravity" | "opencode", installed: string, latest: string, silent = false) => {
  const root = mkdtempSync(join(TMP, `${plugin}-`))
  const [bin, stubs, run_] = [join(root, "bin"), join(root, "stubs"), join(root, "run")]
  for (const dir of [bin, stubs, run_]) mkdirSync(dir)
  const command = plugin === "antigravity" ? "agy" : "opencode"
  const says = (v: string) => `#!/bin/bash\necho '${plugin === "opencode" ? "opencode v" : ""}${v}'\n`
  const put = (path: string, text: string) => writeFileSync(path, text, { mode: 0o755 })
  put(join(bin, command), says(installed))
  put(join(root, "new"), says(latest))
  put(join(root, "install.sh"), `${silent ? "" : 'DOWNLOAD_BASE_URL="https://updates.test"\n'}while [ $# -gt 0 ]; do [ "$1" = --dir ] && d=$2; shift; done\necho download >> '${root}/fetched'\ncp '${root}/new' "$d/agy"\n`)
  put(
    join(stubs, "curl"),
    `#!/bin/bash
out=; url=; while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift ;; -w|--max-time) shift ;; http*) url=$1 ;; esac; shift; done
case "$url" in
  */install.sh) cp '${root}/install.sh' "$out" ;;
  https://updates.test/manifests/linux_*.json) echo '{ "version": "${latest}" }' ;;
  */releases/latest) ${silent ? "exit 22" : `printf 'https://github.com/x/y/releases/tag/v${latest}'`} ;;
  *.tar.gz) echo download >> '${root}/fetched'; mkdir -p '${root}/t'; cp '${root}/new' '${root}/t/opencode'; tar -czf "$out" -C '${root}/t' opencode ;;
  *) exit 6 ;;
esac
`,
  )
  // Every sandbox has `jq`; a machine these tests run on may not, and a Mac has no `timeout`.
  put(join(stubs, "jq"), `#!/bin/bash\nsed -n 's/.*"version": "\\([^"]*\\)".*/\\1/p'\n`)
  put(join(stubs, "timeout"), '#!/bin/bash\nshift; exec "$@"\n')
  const script = readFileSync(join(import.meta.dir, `../src/plugins/${plugin}/guest/post-refresh.sh`), "utf8").replaceAll("/usr/local/bin", bin).replaceAll("/var/log", root).replaceAll("/run/sbx", run_)
  const done = spawnSync("bash", ["-c", script], { encoding: "utf8", env: { PATH: `${stubs}:${bin}:${process.env.PATH}`, HOME: root, TMPDIR: root, SBX_FIRST_BOOT: "1", SBX_OPENCODE_VERSION: "latest", SBX_OPENCODE_RELEASE: "latest/download" } })
  return { code: done.status, fetched: existsSync(join(root, "fetched")), has: spawnSync(join(bin, command), { encoding: "utf8" }).stdout.trim().replace("opencode v", "") }
}

describe.each(["antigravity", "opencode"] as const)("%s on a first boot", (plugin) => {
  test("the latest is left as it is, with nothing fetched", () => {
    expect(run(plugin, "2.6.7", "2.6.7")).toEqual({ code: 0, fetched: false, has: "2.6.7" })
  })
  test("an older one is replaced", () => {
    expect(run(plugin, "2.6.3", "2.6.7")).toEqual({ code: 0, fetched: true, has: "2.6.7" })
  })
  test("when nothing says which is the latest, it is fetched as ever", () => {
    expect(run(plugin, "2.6.7", "2.6.7", true)).toEqual({ code: 0, fetched: true, has: "2.6.7" })
  })
})
