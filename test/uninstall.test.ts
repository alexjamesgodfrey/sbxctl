/** `sbx uninstall` (src/uninstall.ts), `sbx update` (src/update.ts), and a command that does not exist when there is no configuration. */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { uninstall, withoutPathLines } from "../src/uninstall.ts"

describe("sbx uninstall", () => {
  test("takes the install script's PATH lines out of a startup file, and nothing else", () => {
    const text = 'export FOO=1\n\n# sbxctl\nexport PATH="$HOME/.sbx/bin:$PATH"\n\n# other\nexport PATH="$HOME/.bun/bin:$PATH"\n'
    expect(withoutPathLines(text, "/Users/a/.sbx/bin", "/Users/a")).toBe('export FOO=1\n\n# other\nexport PATH="$HOME/.bun/bin:$PATH"\n')
    // Lines for another directory stay.
    expect(withoutPathLines(text, "/opt/sbx/bin", "/Users/a")).toBe(text)
  })

  test("removes the file, its link and the PATH lines; keeps the configuration", () => {
    const home = mkdtempSync(join(tmpdir(), "sbx-uninstall-"))
    const bin = join(home, ".sbx", "bin")
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(bin, "sbx"), "#!/bin/sh\n")
    chmodSync(join(bin, "sbx"), 0o755)
    symlinkSync("sbx", join(bin, "sbxctl"))
    writeFileSync(join(home, ".zshrc"), 'export FOO=1\n\n# sbxctl\nexport PATH="$HOME/.sbx/bin:$PATH"\n')
    const seen = uninstall({ dryRun: true, exe: join(bin, "sbx"), home })
    expect(seen.removed.length).toBe(3)
    expect(existsSync(join(bin, "sbx"))).toBe(true)
    const done = uninstall({ dryRun: false, exe: join(bin, "sbx"), home })
    expect(existsSync(join(home, ".sbx"))).toBe(false)
    expect(readFileSync(join(home, ".zshrc"), "utf8")).toBe("export FOO=1\n")
    expect(done.kept.join("\n")).toContain("your configuration")
  })
})

describe("without a configuration", () => {
  const home = mkdtempSync(join(tmpdir(), "sbx-noconfig-"))
  const sbx = (...args: string[]) =>
    spawnSync(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
      cwd: home, encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(home, "config"), SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" },
    })

  test("a command that does not exist is said to be unknown (exit 2), not that there is no configuration", () => {
    const r = sbx("uninstal")
    expect(r.status).toBe(2)
    expect(r.stderr).toContain('unknown command "uninstal". Did you mean uninstall?')
  })

  test("sbx's own commands still say there is no configuration", () => {
    const r = sbx("ls")
    expect(r.status).toBe(1)
    expect(r.stderr).toContain("no configuration")
  })

  test("uninstall from a checkout says how that one is taken off PATH", () => {
    const r = sbx("uninstall")
    expect(r.status).toBe(1)
    expect(r.stderr).toContain("bun unlink")
  })
})

describe("sbx update", () => {
  const home = mkdtempSync(join(tmpdir(), "sbx-update-"))
  const sbx = (...args: string[]) =>
    spawnSync(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
      cwd: home, encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(home, "config"), SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" },
    })

  test("is sbx's own command, and from a checkout says to use git", () => {
    const r = sbx("update")
    expect(r.status).toBe(1)
    expect(r.stderr).toContain("git pull")
  })

  test("takes no arguments, options it does not have, or --provider", () => {
    expect(sbx("update", "box").status).toBe(1)
    expect(sbx("update", "--force").status).toBe(2)
    expect(sbx("update", "--provider", "docker").status).toBe(2)
  })

  test("updates only a file where the install script puts sbx", async () => {
    const { installedAt, update } = await import("../src/update.ts")
    const bin = join(home, ".sbx", "bin")
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(bin, "sbx"), "")
    expect(installedAt(join(bin, "sbx"))).toBe(realpathSync(join(bin, "sbx")))
    writeFileSync(join(home, "elsewhere"), "")
    expect(() => installedAt(join(home, "elsewhere"))).toThrow("not where the install script puts sbx")
    const pkg = (await import("../package.json")).default
    const same = await update({ exe: join(bin, "sbx"), version: pkg.version, dryRun: false })
    expect(same).toMatchObject({ from: `v${pkg.version}`, to: `v${pkg.version}`, updated: false })
    const dry = await update({ exe: join(bin, "sbx"), version: "0.0.1", dryRun: true })
    expect(dry).toMatchObject({ to: "v0.0.1", updated: false, dryRun: true })
  })
})
