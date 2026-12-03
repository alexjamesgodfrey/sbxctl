/**
 * Previews: a workspace per branch, to look at the running app (`sbx preview`). This file is the
 * part outside the engine: which branch and pull request a preview is for, what it is called,
 * and the comment on the pull request that says where it is.
 */
import { createHash } from "node:crypto"
import { run } from "./host.ts"

/** `pr-123` for a pull request; otherwise `br-<branch>`, shortened to fit a workspace name. */
export const previewName = (branch: string, pr?: number): string => {
  if (pr) return `pr-${pr}`
  const slug = branch.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "branch"
  // Workspace names are at most 31 characters. A cut-off name gets a few characters of the
  // branch's hash, so that two long branches with the same beginning stay apart.
  return slug.length <= 28 ? `br-${slug}` : `br-${slug.slice(0, 23).replace(/-+$/, "")}-${createHash("sha1").update(branch).digest("hex").slice(0, 4)}`
}

const git = async (cwd: string, ...args: string[]) => {
  const r = await run("git", ["-C", cwd, ...args])
  return r.code === 0 ? r.stdout.trim() : ""
}

export const currentBranch = (cwd: string) => git(cwd, "branch", "--show-current")

/** The commit the branch has in the repo at `url`, or "" when it isn't there. */
export const remoteHead = async (url: string, branch: string) => {
  const r = await run("git", ["ls-remote", "--heads", "--", url, `refs/heads/${branch}`], { timeoutMs: 60_000 })
  return r.code === 0 ? (r.stdout.trim().split(/\s+/)[0] ?? "") : ""
}

export const localHead = (cwd: string) => git(cwd, "rev-parse", "HEAD")

export interface PullRequest {
  readonly number: number
  readonly url: string
  readonly state: string
}

/** The open pull request for a branch in `repo` ("owner/name"), if `gh` is there and knows one. */
export const pullRequestFor = async (repo: string, branch: string): Promise<PullRequest | null> => {
  const r = await run("gh", ["pr", "list", "--repo", repo, "--head", branch, "--state", "open", "--json", "number,url,state", "--limit", "1"])
  if (r.code !== 0) return null
  try {
    return (JSON.parse(r.stdout) as PullRequest[])[0] ?? null
  } catch {
    return null
  }
}

/** "OPEN", "CLOSED" or "MERGED"; "" when it can't be asked. */
export const pullRequestState = async (repo: string, number: number): Promise<string> => {
  const r = await run("gh", ["pr", "view", String(number), "--repo", repo, "--json", "state", "--jq", ".state"])
  return r.code === 0 ? r.stdout.trim() : ""
}

const MARKER = "<!-- sbxctl-preview -->"

export const commentBody = (preview: { name: string; branch: string; head: string; urls: ReadonlyArray<{ name: string; url: string }>; idleMinutes: number; wakeUrl?: string }) =>
  [
    MARKER,
    `**Preview** of \`${preview.branch}\` at ${preview.head.slice(0, 7)}, in the workspace \`${preview.name}\`:`,
    "",
    // Through the doorman a link works whether the preview is awake or not.
    ...(preview.wakeUrl ? [`- **open it**: ${preview.wakeUrl}/${preview.name} (wakes it if it is asleep)`] : []),
    ...preview.urls.map((u) => `- ${u.name}: ${u.url}`),
    "",
    `It sleeps after ${preview.idleMinutes} minutes without use and keeps its state. \`sbx up ${preview.name}\` wakes it as it was, ` +
      `\`sbx preview\` on the branch brings it to the branch's head, and \`sbx up ${preview.name} --pair\` adds it to your T3 Code and Rex to work in it.`,
  ].join("\n")

/** One comment per pull request: written the first time, edited after that. */
export const upsertComment = async (repo: string, number: number, body: string): Promise<string | null> => {
  const listed = await run("gh", ["api", `repos/${repo}/issues/${number}/comments`, "--paginate", "--jq", `.[] | select(.body | startswith("${MARKER}")) | .id`])
  if (listed.code !== 0) return listed.stderr.trim().split("\n").pop() || "gh could not list the comments"
  const id = listed.stdout.trim().split("\n")[0]
  const written = id
    ? await run("gh", ["api", "-X", "PATCH", `repos/${repo}/issues/comments/${id}`, "-f", `body=${body}`, "--silent"])
    : await run("gh", ["api", "-X", "POST", `repos/${repo}/issues/${number}/comments`, "-f", `body=${body}`, "--silent"])
  return written.code === 0 ? null : written.stderr.trim().split("\n").pop() || "gh could not write the comment"
}
