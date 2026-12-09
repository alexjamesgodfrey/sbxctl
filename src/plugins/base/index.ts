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
import boot from "./guest/boot.sh" with { type: "text" }
import postSetup from "./guest/post-setup.sh" with { type: "text" }
import postUnshallow from "./guest/post-unshallow.sh" with { type: "text" }
import runSetup from "./guest/run-setup.sh" with { type: "text" }

export const BASE_IMAGE = "python:3.12-slim-bookworm"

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

export const base = (): SandboxPlugin => ({
  id: "base",
  kind: "core",
  doctor: (ctx): Finding[] => {
    const profile = join(ctx.profile.dir, "setup.sh")
    const reposDir = join(ctx.profile.dir, "repos")
    const repos = existsSync(reposDir) ? readdirSync(reposDir).filter((r) => existsSync(join(reposDir, r, "setup.sh"))).sort() : []
    const panes = Object.entries(ctx.settings.repoPanes).filter(([, list]) => list.length)
    return [
      { level: "info", label: `your setup script: ${existsSync(profile) ? profile : `none (create ${profile})`}` },
      { level: "info", label: `your repo setup scripts: ${repos.join(", ") || "none"}  (${reposDir}/<repo>/setup.sh); a repo's own is its .sbxctl/setup.sh` },
      ...(ctx.settings.ports.length ? [{ level: "info" as const, label: `ports: ${ctx.settings.ports.map((p) => `${p.name} ${p.port}`).join(", ")}` }] : []),
      ...panes.map(([repo, list]): Finding => ({ level: "info", label: `repo panes: ${repo}: ${list.map((p) => p.label).join(", ")}` })),
    ]
  },
  // Generic: nothing about any particular repo. Project dependencies are installed by setup
  // scripts or agents, and the sandbox's snapshot keeps them.
  image: (ctx) => [
    // The profile's own layer comes last, so changing it rebuilds nothing else.
    ...(ctx.settings.image.length ? [{ id: "profile", order: 90, commands: [...ctx.settings.image] }] : []),
    {
      id: "base", order: 10,
      commands: [
        "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends " +
          "git curl wget ca-certificates gnupg procps psmisc jq iproute2 dnsutils less vim-tiny openssh-client ripgrep fd-find " +
          "unzip zip build-essential pkg-config socat sqlite3 tmux lsof zstd btrfs-progs && rm -rf /var/lib/apt/lists/*",
        "RUN ln -sf /usr/bin/fdfind /usr/local/bin/fd && git config --system init.defaultBranch main && git config --system advice.detachedHead false",
      ],
    },
    ...(ctx.provider?.name === "nitro"
      ? [
          {
            id: "nydus",
            order: 85,
            commands: [
              'RUN tmp=$(mktemp -d) && trap \'rm -rf "$tmp"\' EXIT' +
                ' && arch=$(dpkg --print-architecture)' +
                ' && case "$arch" in' +
                ' amd64) sha="0647336102a9fb50490100a0bd1a6fd1ea31e063108333f3109d1881b64b08a4" ;;' +
                ' arm64) sha="c23f0e87aebda171f62feecb4ed94d908dcf731be52ed5b961b667318b617164" ;;' +
                ' *) echo "unsupported arch for nydus: $arch" >&2; exit 1 ;; esac' +
                ' && curl -fsSL "https://github.com/dragonflyoss/nydus/releases/download/v2.4.6/nydus-static-v2.4.6-linux-${arch}.tgz" -o "$tmp/nydus.tgz"' +
                ' && printf "%s  %s\\n" "$sha" "$tmp/nydus.tgz" | sha256sum -c -' +
                ' && tar -xzf "$tmp/nydus.tgz" -C "$tmp"' +
                ' && install -m 755 "$tmp/nydus-static/nydusd" /usr/local/bin/nydusd' +
                ' && install -m 755 "$tmp/nydus-static/nydus-image" /usr/local/bin/nydus-image' +
                ' && rm -rf "$tmp"',
            ],
          },
        ]
      : []),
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
      ],
    }
  },
})
