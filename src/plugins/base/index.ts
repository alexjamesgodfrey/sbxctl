/**
 * The base of every sandbox: the image every profile shares, the repos cloned into /work, and
 * the setup scripts. Always part of a profile; it uses the same plugin interface as the rest.
 *
 * Setup scripts run inside the sandbox on every boot, in this order:
 *   <profile dir>/setup.sh                 yours, on the broker host: in /root, every sandbox
 *   /work/<repo>/.sbxctl/setup.sh          the repo's own, as checked out in the sandbox
 *   <profile dir>/repos/<repo>/setup.sh    yours for that repo, on the broker host
 * A repo's own script is shared by everyone who uses the repo and follows the branch that is
 * checked out, which is what a preview of that branch needs.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { repoUrl } from "../../core/host.ts"
import type { Finding, GuestFile, ProfileContext, SandboxInfo, SandboxPlugin } from "../../core/plugin.ts"
import bake from "./guest/bake.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import postSetup from "./guest/post-setup.sh" with { type: "text" }
import postUnshallow from "./guest/post-unshallow.sh" with { type: "text" }
import runSetup from "./guest/run-setup.sh" with { type: "text" }

/** Your setup scripts that apply to a sandbox, with the runner (which also runs the repos' own). */
export const setupFiles = (ctx: ProfileContext, sandbox: SandboxInfo): GuestFile[] => {
  const files: GuestFile[] = [{ path: "/run/sbx/run-setup.sh", content: runSetup, mode: "700" }]
  const profile = join(ctx.profile.dir, "setup.sh")
  if (existsSync(profile)) files.push({ path: "/run/sbx/setup/profile.sh", content: readFileSync(profile, "utf8"), mode: "700" })
  for (const repo of sandbox.repos) {
    const script = join(ctx.profile.dir, "repos", repo, "setup.sh")
    if (existsSync(script)) files.push({ path: `/run/sbx/setup/repo/${repo}.sh`, content: readFileSync(script, "utf8"), mode: "700" })
  }
  return files
}

/** The oldest Node a base image may bring and keep: what the agents' CLIs and the T3 server run on. */
const MIN_NODE = 22

export const base = (): SandboxPlugin => ({
  id: "base",
  kind: "core",
  doctor: (ctx): Finding[] => {
    const profile = join(ctx.profile.dir, "setup.sh")
    const reposDir = join(ctx.profile.dir, "repos")
    const repos = existsSync(reposDir) ? readdirSync(reposDir).filter((r) => existsSync(join(reposDir, r, "setup.sh"))).sort() : []
    const panes = Object.entries(ctx.settings.repoPanes).filter(([, list]) => list.length)
    const own = ctx.profile.ownSetup
    return [
      ...(own ? [{ level: "info" as const, label: `setup: ${own}'s own .sbxctl/setup.sh, as checked out in each sandbox, runs on every boot` }] : []),
      { level: "info", label: `your own setup script (optional): ${existsSync(profile) ? profile : `none; ${profile} would run in every sandbox of the profile`}` },
      { level: "info", label: `your own repo setup scripts (optional): ${repos.join(", ") || `none; ${reposDir}/<repo>/setup.sh would run in that repo's checkout`}` },
      ...(ctx.settings.ports.length ? [{ level: "info" as const, label: `ports: ${ctx.settings.ports.map((p) => `${p.name} ${p.port}`).join(", ")}` }] : []),
      ...panes.map(([repo, list]): Finding => ({ level: "info", label: `repo panes: ${repo}: ${list.map((p) => p.label).join(", ")}` })),
    ]
  },
  // Generic: nothing about any particular repo. Project dependencies are installed by setup
  // scripts or agents, and the sandbox's snapshot keeps them.
  // With a base image of the profile's own (`ctx.settings.baseImage`), two things sbxctl's base
  // has can't be counted on: Python, which the boot itself and several plugins run, and which
  // Node there is. The layers then bring Python, and leave a Node that is new enough alone.
  image: (ctx) => [
    // The profile's own layer comes last, so changing it rebuilds nothing else.
    ...(ctx.settings.image.length ? [{ id: "profile", order: 90, commands: [...ctx.settings.image] }] : []),
    {
      id: "base", order: 10,
      commands: [
        "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends " +
          "git curl wget ca-certificates gnupg procps psmisc jq iproute2 dnsutils less vim-tiny openssh-client ripgrep fd-find " +
          `unzip zip build-essential pkg-config socat sqlite3 tmux lsof${ctx.settings.baseImage ? " python3 python3-pip python3-venv" : ""} && rm -rf /var/lib/apt/lists/*`,
        "RUN ln -sf /usr/bin/fdfind /usr/local/bin/fd && git config --system init.defaultBranch main && git config --system advice.detachedHead false",
      ],
    },
    {
      id: "node", order: 12,
      commands: [
        (ctx.settings.baseImage ? `RUN command -v node >/dev/null 2>&1 && [ "$(node -p 'parseInt(process.versions.node)')" -ge ${MIN_NODE} ] || ` : "RUN ") +
          "(curl -fsSL https://deb.nodesource.com/setup_24.x | bash - && apt-get install -y -qq nodejs && rm -rf /var/lib/apt/lists/*)",
      ],
    },
    {
      id: "cli-tools", order: 14,
      commands: [
        "RUN curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /usr/share/keyrings/githubcli-archive-keyring.gpg" +
          ' && echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list' +
          " && apt-get update -qq && apt-get install -y -qq gh && rm -rf /var/lib/apt/lists/*",
        "RUN curl -fsSL https://awscli.amazonaws.com/awscli-exe-linux-$(uname -m).zip -o /tmp/aws.zip && cd /tmp && unzip -q aws.zip && ./aws/install && rm -rf /tmp/aws /tmp/aws.zip",
        "RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh && curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash",
      ],
    },
  ],
  guest: (ctx) => {
    const setup = setupFiles(ctx, ctx.sandbox)
    return {
      env: {
        SBX_EXTRA_REPOS: ctx.settings.repos.map(repoUrl).join(" "),
        SBX_REPO_DIRS: ctx.sandbox.repos.map((r) => `/work/${r}`).join(" "),
        SBX_GIT_NAME: ctx.settings.git.name,
        SBX_GIT_EMAIL: ctx.settings.git.email,
      },
      files: setup,
      steps: [
        { kind: "boot", order: 60, name: "repos", script: boot },
        { kind: "post", order: 5, name: "unshallow", script: postUnshallow },
        { kind: "post", order: 10, name: "setup", script: postSetup },
        { kind: "bake", order: 10, name: "repos", script: bake },
      ],
    }
  },
})
