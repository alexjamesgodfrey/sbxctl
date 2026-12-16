/**
 * Lazy git helpers for inside a sandbox (`sbx git status`, `sbx git fetch`): inspect whether a repo
 * is shallow/blobless and fetch branches, commit history, tags, or blobs on demand.
 *
 * This file runs inside the sandbox with Bun and imports only node: modules and ./config.ts.
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { GuestError, readConfig } from "./config.ts"

export interface GitStatus {
  readonly dir: string
  readonly branch: string | null
  readonly head: string | null
  readonly headSha: string | null
  readonly shallow: boolean
  readonly promisor: boolean
  readonly partialFilter: string | null
  readonly commits: number
  readonly allBranches: boolean
  readonly fetchRefspecs: ReadonlyArray<string>
  readonly remoteBranches: ReadonlyArray<string>
  readonly tags: ReadonlyArray<string>
}

export interface GitFetchOptions {
  readonly dir?: string
  readonly branches?: ReadonlyArray<string>
  readonly deepen?: number
  readonly depth?: number
  readonly unshallow?: boolean
  readonly allBranches?: boolean
  readonly tags?: boolean
  readonly blobs?: boolean
  readonly checkout?: boolean
}

export interface GitFetchResult extends GitStatus {
  readonly fetchedBranches: ReadonlyArray<string>
  readonly checkedOut: string | null
  readonly actions: ReadonlyArray<string>
}

const runGit = (dir: string, args: ReadonlyArray<string>) => {
  const res = spawnSync("git", ["-C", dir, ...args], { encoding: "utf8" })
  return { code: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" }
}

const mustGit = (dir: string, args: ReadonlyArray<string>): string => {
  const res = runGit(dir, args)
  if (res.code !== 0) {
    const msg = res.stderr.trim() || res.stdout.trim() || `git ${args.join(" ")} failed (exit ${res.code})`
    throw new GuestError(msg)
  }
  return res.stdout
}

const gitTopLevel = (dir: string): string | null => {
  if (!dir || !existsSync(dir)) return null
  const res = runGit(dir, ["rev-parse", "--show-toplevel"])
  return res.code === 0 ? res.stdout.trim() : null
}

/** Resolve the target git repository: explicit `--dir`, current directory, or the sandbox's workdir. */
export const resolveGitDir = (dir?: string): string => {
  if (dir !== undefined) {
    const top = gitTopLevel(dir)
    if (!top) throw new GuestError(`${JSON.stringify(dir)} is not a git repository`)
    return top
  }
  const cwdTop = gitTopLevel(process.cwd())
  if (cwdTop) return cwdTop
  let fallback = process.env.SBX_WORKDIR
  if (!fallback) {
    try {
      fallback = readConfig().workdir
    } catch {
      fallback = undefined
    }
  }
  const workTop = fallback ? gitTopLevel(fallback) : null
  if (workTop) return workTop
  throw new GuestError("not inside a git repository (pass --dir PATH)")
}

const isShallow = (dir: string) => runGit(dir, ["rev-parse", "--is-shallow-repository"]).stdout.trim() === "true"
const getFetchRefspecs = (dir: string) =>
  runGit(dir, ["config", "--get-all", "remote.origin.fetch"])
    .stdout.split("\n")
    .map((line) => line.trim())
    .filter(Boolean)

/** Inspect a repository's current clone state inside the sandbox. */
export const gitStatus = (dir?: string): GitStatus => {
  const resolved = resolveGitDir(dir)
  const branchOut = runGit(resolved, ["symbolic-ref", "--short", "-q", "HEAD"])
  const branch = branchOut.code === 0 ? branchOut.stdout.trim() || null : null
  const headOut = runGit(resolved, ["rev-parse", "--verify", "HEAD"])
  const headSha = headOut.code === 0 ? headOut.stdout.trim() || null : null
  const head = headSha ? headSha.slice(0, 12) : null
  const shallow = isShallow(resolved)
  const promisor = runGit(resolved, ["config", "--bool", "remote.origin.promisor"]).stdout.trim() === "true"
  const filterOut = runGit(resolved, ["config", "--get", "remote.origin.partialclonefilter"])
  const partialFilter = filterOut.code === 0 ? filterOut.stdout.trim() || null : null
  const commits = headSha ? Number(runGit(resolved, ["rev-list", "--count", "HEAD"]).stdout.trim() || "0") : 0
  const fetchRefspecs = getFetchRefspecs(resolved)
  const allBranches = fetchRefspecs.includes("+refs/heads/*:refs/remotes/origin/*")
  const remoteBranches = runGit(resolved, ["for-each-ref", "--format=%(refname)", "refs/remotes/origin"])
    .stdout.split("\n")
    .map((line) => line.trim())
    .filter((line) => line && line !== "refs/remotes/origin/HEAD")
    .map((line) => (line.startsWith("refs/remotes/origin/") ? line.slice("refs/remotes/origin/".length) : line))
  const tags = runGit(resolved, ["tag", "-l"])
    .stdout.split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
  return {
    dir: resolved,
    branch,
    head,
    headSha,
    shallow,
    promisor,
    partialFilter,
    commits,
    allBranches,
    fetchRefspecs,
    remoteBranches,
    tags,
  }
}

export const formatGitStatus = (s: GitStatus): string => {
  const depthLabel = s.shallow ? "shallow" : "full history"
  const filterLabel = s.promisor ? `promisor (${s.partialFilter ?? "filtered"})` : "complete objects"
  const lines = [
    `${s.dir}: ${s.branch ?? "detached"}@${s.head ?? "unborn"} (${depthLabel}, ${filterLabel}, ${s.commits} commit${s.commits === 1 ? "" : "s"})`,
    `tracking: ${s.allBranches ? "all branches" : s.fetchRefspecs.join(", ") || "none"}`,
    `remote branches: ${s.remoteBranches.join(", ") || "none"}`,
    `tags: ${s.tags.length}`,
  ]
  return lines.join("\n")
}

/** Lazily fetch branches, history, tags, or missing blobs from `origin`. */
export const gitFetch = (opts: GitFetchOptions = {}): GitFetchResult => {
  const branches = opts.branches ?? []
  if (opts.deepen !== undefined && (!Number.isInteger(opts.deepen) || opts.deepen < 1)) {
    throw new GuestError(`--deepen must be a positive integer, got ${JSON.stringify(opts.deepen)}`)
  }
  if (opts.depth !== undefined && (!Number.isInteger(opts.depth) || opts.depth < 1)) {
    throw new GuestError(`--depth must be a positive integer, got ${JSON.stringify(opts.depth)}`)
  }
  if (opts.unshallow && (opts.deepen !== undefined || opts.depth !== undefined)) {
    throw new GuestError("cannot combine --unshallow with --deepen or --depth")
  }
  if (opts.allBranches && branches.length) {
    throw new GuestError("cannot pass branch names with --all-branches")
  }
  if (opts.checkout && branches.length !== 1) {
    throw new GuestError("--checkout requires exactly one branch name")
  }
  for (const branch of branches) {
    if (!branch.trim() || branch.startsWith("-") || /\s/.test(branch)) {
      throw new GuestError(`invalid branch name ${JSON.stringify(branch)}`)
    }
  }

  const resolved = resolveGitDir(opts.dir)
  if (runGit(resolved, ["remote", "get-url", "origin"]).code !== 0) {
    throw new GuestError(`${resolved} has no 'origin' remote`)
  }

  const actions: string[] = []
  const fetchedBranches: string[] = []
  let checkedOut: string | null = null
  const shallowBefore = isShallow(resolved)
  const tagFlag = opts.tags ? "--tags" : "--no-tags"

  if (opts.allBranches) {
    mustGit(resolved, ["remote", "set-branches", "origin", "*"])
    actions.push("set-branches *")
    const args = ["fetch", tagFlag]
    if (opts.unshallow && shallowBefore) args.push("--unshallow")
    else if (opts.depth !== undefined) args.push(`--depth=${opts.depth}`)
    else if (opts.deepen !== undefined && shallowBefore) args.push(`--deepen=${opts.deepen}`)
    else if (shallowBefore) args.push("--depth=1")
    args.push("origin")
    mustGit(resolved, args)
    actions.push(args.join(" "))
  } else if (branches.length) {
    for (const branch of branches) {
      const refspec = `+refs/heads/${branch}:refs/remotes/origin/${branch}`
      const fetchArgs = ["fetch", "--no-tags"]
      if (opts.depth !== undefined) fetchArgs.push(`--depth=${opts.depth}`)
      else if (!opts.unshallow && opts.deepen === undefined && shallowBefore) fetchArgs.push("--depth=1")
      fetchArgs.push("origin", refspec)
      // Fetch before mutating remote.origin.fetch so a missing branch leaves config untouched.
      mustGit(resolved, fetchArgs)
      actions.push(fetchArgs.join(" "))
      const refspecs = getFetchRefspecs(resolved)
      if (!refspecs.includes("+refs/heads/*:refs/remotes/origin/*") && !refspecs.includes(refspec)) {
        mustGit(resolved, ["remote", "set-branches", "--add", "origin", branch])
        actions.push(`set-branches --add ${branch}`)
      }
      fetchedBranches.push(branch)
    }
    const shallowNow = isShallow(resolved)
    if (opts.unshallow && shallowNow) {
      mustGit(resolved, ["fetch", tagFlag, "--unshallow", "origin"])
      actions.push(`fetch ${tagFlag} --unshallow origin`)
    } else if (opts.deepen !== undefined && shallowNow) {
      mustGit(resolved, ["fetch", tagFlag, `--deepen=${opts.deepen}`, "origin"])
      actions.push(`fetch ${tagFlag} --deepen=${opts.deepen} origin`)
    } else if (opts.tags) {
      mustGit(resolved, ["fetch", "--tags", "origin"])
      actions.push("fetch --tags origin")
    }
  } else if (opts.unshallow) {
    if (shallowBefore) {
      mustGit(resolved, ["fetch", tagFlag, "--unshallow", "origin"])
      actions.push(`fetch ${tagFlag} --unshallow origin`)
    } else if (opts.tags) {
      mustGit(resolved, ["fetch", "--tags", "origin"])
      actions.push("fetch --tags origin")
    }
  } else if (opts.deepen !== undefined) {
    if (shallowBefore) {
      mustGit(resolved, ["fetch", tagFlag, `--deepen=${opts.deepen}`, "origin"])
      actions.push(`fetch ${tagFlag} --deepen=${opts.deepen} origin`)
    } else if (opts.tags) {
      mustGit(resolved, ["fetch", "--tags", "origin"])
      actions.push("fetch --tags origin")
    }
  } else if (opts.depth !== undefined) {
    mustGit(resolved, ["fetch", tagFlag, `--depth=${opts.depth}`, "origin"])
    actions.push(`fetch ${tagFlag} --depth=${opts.depth} origin`)
  } else if (opts.tags) {
    mustGit(resolved, ["fetch", "--tags", "origin"])
    actions.push("fetch --tags origin")
  } else if (!opts.blobs) {
    mustGit(resolved, ["fetch", "--no-tags", "origin"])
    actions.push("fetch --no-tags origin")
  }

  if (opts.blobs) {
    const refetchArgs = ["fetch", "--refetch", "--no-filter", tagFlag, "origin"]
    mustGit(resolved, refetchArgs)
    actions.push(refetchArgs.join(" "))
  }

  if (opts.checkout && branches.length === 1) {
    const target = branches[0]!
    const hasLocal = runGit(resolved, ["show-ref", "--verify", "--quiet", `refs/heads/${target}`]).code === 0
    if (hasLocal) mustGit(resolved, ["checkout", target])
    else mustGit(resolved, ["checkout", "-b", target, "--track", `origin/${target}`])
    checkedOut = target
    actions.push(`checkout ${target}`)
  }

  const status = gitStatus(resolved)
  return {
    ...status,
    fetchedBranches,
    checkedOut,
    actions,
  }
}

export const formatGitFetch = (r: GitFetchResult): string =>
  `${formatGitStatus(r)}${r.checkedOut ? `\nchecked out: ${r.checkedOut}` : ""}`
