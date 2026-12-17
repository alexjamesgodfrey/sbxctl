#!/usr/bin/env bun
/**
 * `bun run lint`: the rules that keep sbx's API one list (src/control/api/lint.ts), over every
 * operation there can be: the command table, the control plane's own, a board's, and every
 * plugin's and provider's commands. The typecheck runs after it (`bun run lint` in CI).
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

// sbx reads where its configuration is when it is first imported: a scratch one, here.
const scratch = mkdtempSync(join(tmpdir(), "sbx-lint-"))
process.env.SBX_CONFIG_DIR = scratch
process.env.SBX_STATE_DIR = join(scratch, "state")
const { createBoardHost } = await import("../src/control/board-host.ts")
const { operations } = await import("../src/control/api/index.ts")
const { lintApi } = await import("../src/control/api/lint.ts")
const { providersOf } = await import("../src/core/config.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { findOrganizationNames } = await import("./lint-names.ts")

/** Every command a plugin or provider adds: a profile with each of those that have any. */
const everyPluginCommand = () => {
  const path = join(scratch, "config.toml")
  writeFileSync(
    path,
    [
      'default_profile = "lint"',
      "[profiles.lint]",
      'provider = "modal"',
      "[profiles.lint.modal]",
      'profile = "lint"',
      "[profiles.lint.nitro]",
      'region = "us-west-2"',
      "reserve = 2",
      "[profiles.lint.ssh]",
      "enabled = true",
      "[profiles.lint.image]",
      "enabled = true",
      "[profiles.lint.board]",
      "enabled = true",
      "[profiles.lint.sessions]",
      "enabled = true",
      "[profiles.lint.telemetry]",
      "enabled = true",
      "[profiles.lint.start]",
      'command = "true"',
      "[profiles.lint.state]",
      'provider = "file"',
      `path = ${JSON.stringify(join(scratch, "state.json"))}`,
    ].join("\n"),
  )
  const profile = tomlRoot(path).profile("lint")
  return [
    ...profile.plugins.flatMap((plugin) => (plugin.commands ?? []).map((command) => ({ plugin: plugin.id, command, profiles: ["lint"] }))),
    ...providersOf(profile).flatMap((provider) => (provider.commands ?? []).map((command) => ({ plugin: provider.name, command, profiles: ["lint"] }))),
  ]
}

const root = join(import.meta.dir, "..")
const openapi = await (await createBoardHost({ memory: true }).handleRequest("_", new Request("http://127.0.0.1/v1/board/_/openapi.json"), { kind: "public" })).json()
const ops = [...operations({ signsIn: false, pluginCommands: everyPluginCommand(), boards: { profiles: ["_"], openapi } })]
const problems = lintApi(ops, Object.fromEntries(["src/control/server.ts", "src/control/gateway.ts"].map((file) => [file, readFileSync(join(root, file), "utf8")])))
rmSync(scratch, { recursive: true, force: true })
if (problems.length) {
  for (const problem of problems) console.error(`lint: ${problem}`)
  console.error(`lint: ${problems.length} problem${problems.length === 1 ? "" : "s"} with the API (src/control/api/lint.ts says what each rule is for)`)
  process.exit(1)
}
console.error(`lint: ${ops.length} operations, every route one of them or a way in that says why`)

// No organization that uses sbx is named in it (scripts/lint-names.ts says why).
const named = findOrganizationNames(root)
if (named.length) {
  for (const one of named) console.error(`lint: ${one}`)
  console.error(`lint: ${named.length} place${named.length === 1 ? "" : "s"} naming an organization (scripts/lint-names.ts says why)`)
  process.exit(1)
}
console.error("lint: no organization named")
