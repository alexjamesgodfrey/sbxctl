/**
 * The workspace itself: the base image every profile shares, the repos cloned into /work, and
 * the setup scripts. Always part of a profile; it uses the same plugin interface as the rest.
 *
 * Setup scripts live on the broker host and run inside the sandbox on every boot:
 *   <profile dir>/setup.sh                 in /root, for every workspace of the profile
 *   <profile dir>/repos/<repo>/setup.sh    in /work/<repo>, for workspaces that have that repo
 */
import { existsSync, readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { repoUrl } from "../../core/host.ts"
import type { Finding, GuestFile, ProfileContext, WorkspaceInfo, WorkspacePlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import postSetup from "./guest/post-setup.sh" with { type: "text" }
import runSetup from "./guest/run-setup.sh" with { type: "text" }

export const BASE_IMAGE = "python:3.12-slim-bookworm"

/** The setup scripts that apply to a workspace, with their runner; empty when there are none. */
export const setupFiles = (ctx: ProfileContext, workspace: WorkspaceInfo): GuestFile[] => {
  const files: GuestFile[] = []
  const profile = join(ctx.profile.dir, "setup.sh")
  if (existsSync(profile)) files.push({ path: "/run/sbx/setup/profile.sh", content: readFileSync(profile, "utf8"), mode: "700" })
  for (const repo of workspace.repos) {
    const script = join(ctx.profile.dir, "repos", repo, "setup.sh")
    if (existsSync(script)) files.push({ path: `/run/sbx/setup/repo/${repo}.sh`, content: readFileSync(script, "utf8"), mode: "700" })
  }
  return files.length ? [{ path: "/run/sbx/run-setup.sh", content: runSetup, mode: "700" }, ...files] : []
}

export const workspace = (): WorkspacePlugin => ({
  id: "workspace",
  kind: "feature",
  doctor: (ctx): Finding[] => {
    const profile = join(ctx.profile.dir, "setup.sh")
    const reposDir = join(ctx.profile.dir, "repos")
    const repos = existsSync(reposDir) ? readdirSync(reposDir).filter((r) => existsSync(join(reposDir, r, "setup.sh"))).sort() : []
    const panes = Object.entries(ctx.settings.repoPanes).filter(([, list]) => list.length)
    return [
      { level: "info", label: `setup script: ${existsSync(profile) ? profile : `none (create ${profile})`}` },
      { level: "info", label: `repo setup scripts: ${repos.join(", ") || "none"}  (${reposDir}/<repo>/setup.sh)` },
      ...panes.map(([repo, list]): Finding => ({ level: "info", label: `repo panes: ${repo}: ${list.map((p) => p.label).join(", ")}` })),
    ]
  },
  // Generic: nothing about any particular repo. Project dependencies are installed by setup
  // scripts or agents, and the workspace snapshot keeps them.
  image: () => [
    {
      id: "base", order: 10,
      commands: [
        "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends " +
          "git curl wget ca-certificates gnupg procps psmisc jq iproute2 dnsutils less vim-tiny openssh-client ripgrep fd-find " +
          "unzip zip build-essential pkg-config socat sqlite3 tmux lsof && rm -rf /var/lib/apt/lists/*",
        "RUN ln -sf /usr/bin/fdfind /usr/local/bin/fd && git config --system init.defaultBranch main && git config --system advice.detachedHead false",
      ],
    },
    {
      id: "node", order: 12,
      commands: ["RUN curl -fsSL https://deb.nodesource.com/setup_24.x | bash - && apt-get install -y -qq nodejs && rm -rf /var/lib/apt/lists/*"],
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
    const setup = setupFiles(ctx, ctx.workspace)
    return {
      env: {
        SBX_EXTRA_REPOS: ctx.settings.repos.map(repoUrl).join(" "),
        SBX_REPO_DIRS: ctx.workspace.repos.map((r) => `/work/${r}`).join(" "),
        SBX_GIT_NAME: ctx.settings.git.name,
        SBX_GIT_EMAIL: ctx.settings.git.email,
      },
      files: setup,
      steps: [
        { kind: "boot", order: 60, name: "workspace", script: boot },
        ...(setup.length ? [{ kind: "post" as const, order: 10, name: "setup", script: postSetup }] : []),
      ],
    }
  },
})
