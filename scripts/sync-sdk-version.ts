#!/usr/bin/env bun
/**
 * Sync the Python SDK version (`sdk/python/pyproject.toml` and `sdk/python/src/sbxctl/_version.py`)
 * from `package.json`'s `version`, converting SemVer prereleases to PEP 440.
 *
 * Usage:
 *   bun scripts/sync-sdk-version.ts                    # write synced versions from package.json
 *   bun scripts/sync-sdk-version.ts --check            # exit 1 if out of sync
 *   bun scripts/sync-sdk-version.ts --version v1.2.3-rc.1  # sync to an explicit semver/tag
 */
import { readFileSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"

const REPO_ROOT = resolve(import.meta.dir, "..")
const PKG_JSON = resolve(REPO_ROOT, "package.json")
const PYPROJECT = resolve(REPO_ROOT, "sdk/python/pyproject.toml")
const VERSION_PY = resolve(REPO_ROOT, "sdk/python/src/sbxctl/_version.py")

export function semverToPep440(semver: string): string {
  const raw = semver.trim().replace(/^v/, "")
  const m = /^(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(raw)
  if (!m) throw new Error(`unsupported semver version: ${JSON.stringify(semver)}`)
  const [, base, pre] = m
  if (!pre) return base!
  const pm = /^(alpha|a|beta|b|rc|pre|dev)(?:\.?(\d+))?$/i.exec(pre)
  if (!pm) throw new Error(`unsupported semver prerelease tag for PEP 440: ${JSON.stringify(semver)}`)
  const tag = pm[1]!.toLowerCase()
  const num = pm[2] ?? "0"
  if (tag === "alpha" || tag === "a") return `${base}a${num}`
  if (tag === "beta" || tag === "b") return `${base}b${num}`
  if (tag === "rc" || tag === "pre") return `${base}rc${num}`
  if (tag === "dev") return `${base}.dev${num}`
  throw new Error(`unsupported prerelease tag: ${tag}`)
}

export function replacePyprojectVersion(content: string, pep440: string): string {
  let replaced = false
  const next = content.replace(/^version\s*=\s*"[^"]*"/m, () => {
    replaced = true
    return `version = "${pep440}"`
  })
  if (!replaced) throw new Error("could not find version = \"...\" in sdk/python/pyproject.toml")
  return next
}

export function replacePythonVersion(content: string, pep440: string): string {
  let replaced = false
  const next = content.replace(/^__version__\s*=\s*"[^"]*"/m, () => {
    replaced = true
    return `__version__ = "${pep440}"`
  })
  if (!replaced) throw new Error("could not find __version__ = \"...\" in sdk/python/src/sbxctl/_version.py")
  return next
}

if (import.meta.main) {
  const args = process.argv.slice(2)
  let check = false
  let versionOverride: string | undefined
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!
    if (a === "--check") {
      check = true
    } else if (a === "--version") {
      const next = args[i + 1]
      if (!next || next.startsWith("-")) {
        console.error("sync-sdk-version: --version requires a value")
        process.exit(2)
      }
      versionOverride = next
      i++
    } else if (a.startsWith("--version=")) {
      const val = a.slice("--version=".length)
      if (!val) {
        console.error("sync-sdk-version: --version requires a value")
        process.exit(2)
      }
      versionOverride = val
    } else {
      console.error(`sync-sdk-version: unknown option(s): ${a}`)
      process.exit(2)
    }
  }
  const sourceLabel = versionOverride !== undefined ? `--version (${versionOverride})` : `package.json (${(JSON.parse(readFileSync(PKG_JSON, "utf8")) as { version: string }).version})`
  const sourceVersion = versionOverride !== undefined ? versionOverride : (JSON.parse(readFileSync(PKG_JSON, "utf8")) as { version: string }).version
  const target = semverToPep440(sourceVersion)

  const pyprojBefore = readFileSync(PYPROJECT, "utf8")
  const pyprojAfter = replacePyprojectVersion(pyprojBefore, target)

  const verBefore = readFileSync(VERSION_PY, "utf8")
  const verAfter = replacePythonVersion(verBefore, target)

  const drift: string[] = []
  if (pyprojBefore !== pyprojAfter) drift.push("sdk/python/pyproject.toml")
  if (verBefore !== verAfter) drift.push("sdk/python/src/sbxctl/_version.py")

  if (check) {
    if (drift.length > 0) {
      console.error(`sync-sdk-version: out of sync with ${sourceLabel} -> ${target}: ${drift.join(", ")}. Run \`bun scripts/sync-sdk-version.ts${versionOverride !== undefined ? ` --version ${versionOverride}` : ""}\`.`)
      process.exit(1)
    }
    console.log(`sync-sdk-version: ok (${target})`)
  } else {
    if (pyprojBefore !== pyprojAfter) writeFileSync(PYPROJECT, pyprojAfter)
    if (verBefore !== verAfter) writeFileSync(VERSION_PY, verAfter)
    console.log(drift.length > 0 ? `sync-sdk-version: updated ${drift.join(", ")} to ${target}` : `sync-sdk-version: already at ${target}`)
  }
}
