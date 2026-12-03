/**
 * A made-up setup for previews and tests: two profiles that resolve and one that does not, a
 * workspace in each state, and what the CLI would print for each command. Nothing here is read
 * from, or sent to, a real workspace.
 */
import type { Workspace } from "../core/state.ts"
import type { LiveDetails, Profiles } from "./state.ts"

export const NOW = Date.parse("2026-12-02T18:00:00Z")

const HOUR = 3600
/** The store keeps seconds. */
const ago = (hours: number) => NOW / 1000 - hours * HOUR
const iso = (hours: number) => new Date(NOW - hours * HOUR * 1000).toISOString()

const workspace = (overrides: Partial<Workspace> & Pick<Workspace, "name" | "profile">): Workspace => ({
  repo: `https://github.com/acme/${overrides.name}`,
  branch: null,
  workdir: `/work/${overrides.name}`,
status: "asleep",
  kind: "dev",
  owner: "",
  rev: 0,
  sandboxId: null,
  snapshotId: "im-01FIXTURE0SNAPSHOT00000001",
  snapshotHistory: ["im-01FIXTURE0SNAPSHOT00000000"],
  createdAt: ago(9 * 24),
  wokeAt: ago(30),
  sleptAt: ago(26),
  plugins: { tailscale: { registered: true, nodeId: `n${overrides.name}11CNTRL` } },
  ...overrides,
})

/** In the store's order: by name. */
export const workspaces = (): Workspace[] => [
  workspace({
    name: "api",
    profile: "work",
    status: "awake",
    sandboxId: "sb-01FIXTURE0SANDBOX000000001",
    wokeAt: ago(2),
    sleptAt: ago(20),
    plugins: { tailscale: { registered: true, nodeId: "napi11CNTRL" }, t3: { paired: true } },
  }),
  workspace({
    name: "blog",
    profile: "personal",
    repo: "git@github.com:jdoe/blog.git",
    createdAt: ago(40 * 24),
    wokeAt: ago(4 * 24 + 3),
    sleptAt: ago(4 * 24),
    plugins: { tailscale: { registered: true, nodeId: "nblog11CNTRL" }, "tailscale-ssh": { registered: true, nodeId: "nblog21CNTRL" } },
  }),
  workspace({
    name: "notes",
    profile: "personal",
    repo: null,
    workdir: "/work/work",
    status: "new",
    snapshotId: null,
    snapshotHistory: [],
    createdAt: ago(0.1),
    wokeAt: null,
    sleptAt: null,
    plugins: {},
  }),
  workspace({
    name: "render",
    profile: "work",
    repo: "https://github.com/acme/render-farm",
    workdir: "/work/render-farm",
    status: "crashed",
    snapshotId: null,
    snapshotHistory: [],
    createdAt: ago(3 * 24),
    wokeAt: ago(2 * 24),
    sleptAt: null,
  }),
  workspace({ name: "web", profile: "work", branch: "redesign", wokeAt: ago(7), sleptAt: ago(3) }),
]

export const BROKEN = 'profile lab: needs a sandbox provider, e.g. provider: modal({ profile: "..." })'

/** As configured: the default profile is not the first. */
export const profiles = (): Profiles => ({
  defaultProfile: "work",
  profiles: [
    { name: "personal", provider: "Modal jdoe/main", plugins: ["tailscale", "tailscale-ssh", "github", "codex", "nvim", "t3", "rex"], defaultRepo: null },
    {
      name: "work",
      provider: "Modal acme/dev",
      plugins: ["tailscale", "models", "github", "aws", "docker", "codex", "claude", "nvim", "t3", "rex"],
      defaultRepo: "acme/api",
    },
    { name: "lab", error: BROKEN },
  ],
})

export const liveDetails = (): LiveDetails => ({
  boot: "ready",
  setup: { exitCode: 0, at: iso(1.95) },
  threads: [
    { title: "Hello from Claude", status: "idle", updatedAt: iso(1.9), archived: false },
    { title: "🧪 Fix the flaky upload test", status: "running", updatedAt: iso(0.02), archived: false },
    { title: "Bump the dependencies", status: "idle", updatedAt: iso(30), archived: true },
  ],
  containers: [{ name: "api-postgres-1", image: "postgres:16", status: "Up 2 hours" }],
})

/** A workspace that has only just booted: nothing but the boot's state is there yet. */
export const bareDetails = (): LiveDetails => ({ boot: "booting", setup: null, threads: null, containers: null })

const BOOT_LOG = Array.from({ length: 48 }, (_, i) => `[sbx] 2026-12-02T16:00:${String(i).padStart(2, "0")}Z step ${i + 1} of 48`)

/** What the CLI prints for a command, and how it exits. */
export const scripted = (command: string[]): { lines: string[]; code: number } => {
  const [verb, ...rest] = command
  const name = rest.find((arg) => !arg.startsWith("-")) ?? ""
  const profile = rest[rest.indexOf("-p") + 1]
  switch (verb) {
    case "up":
      return {
        code: 0,
        lines: [
          `sbx: waking ${name}`,
          "sbx:   booting",
          "sbx:   ready",
          `sbx: ${name} ready in 21s`,
          "",
          `${name}: https://work-${name}.example.ts.net  (https://github.com/acme/${name} → /work/${name})`,
        ],
      }
    case "sleep":
      return { code: 0, lines: [`sbx: sleeping ${name}`, `sbx: ${name} asleep (snapshot im-01FIXTURE0SNAPSHOT00000002, 12s)`] }
    case "rm":
      return rest.includes("--force")
        ? { code: 0, lines: [`sbx: removed ${name}`, `sbx: transcripts kept in ~/.local/state/sbx/archive/${name}.`] }
        : {
            code: 1,
            lines: [
              `sbx: ${name} is asleep, so sbx can't check for unarchived threads. \`sbx up ${name}\`, archive its threads in T3, then \`sbx rm ${name}\` (or \`sbx rm --force ${name}\`).`,
            ],
          }
    case "logs":
      return { code: 0, lines: [...BOOT_LOG, "--- t3", "T3 server listening on 100.64.0.7:3773", "--- tailscaled", "magicsock: derp-1 connected"] }
    case "plan":
      return {
        code: 0,
        lines: [
          `${name} (profile work, Modal acme/dev)`,
          "  4 CPU, 8192 MiB, runtime vm, up to 24 h",
          "  image: python:3.12-slim-bookworm + base, tailscale, docker, t3",
          "  boot steps: repos tailscale docker t3",
        ],
      }
    case "setup":
      return {
        code: 0,
        lines: ["===== sbx setup 2026-12-02T18:00:04Z", "----- profile", "----- profile: exit 0", "===== exit 0", `sbx: setup on ${name} succeeded; full log: /var/log/sbx-setup.log`],
      }
    case "activity":
      return { code: 0, lines: [`${name}, awake 42m`, "  t3        in use", "  pane:dev  3m ago", "  claude    12m ago", "stays awake: in use (t3)"] }
    case "doctor":
      return {
        code: 1,
        lines: [
          `profile ${profile}: Modal acme/dev`,
          "  ok   Modal acme/dev: credentials work",
          "  FIX  github: secret sbx-github is missing",
          `         → sbx secret github -p ${profile}`,
          "  --   sleep: after 30m without use; sandboxes put themselves to sleep",
          "  --   sandbox: 4 CPU, 8192 MiB; plugins: workspace, tailscale, github, sleep",
          "",
          "not ready: fix the items above",
        ],
      }
    case "reap":
      return { code: 0, lines: ["sbx: sleeping api (idle 42m)", "sbx: api asleep (snapshot im-01FIXTURE0SNAPSHOT00000002, 11s)"] }
    default:
      return { code: 0, lines: ["sbx: done"] }
  }
}
