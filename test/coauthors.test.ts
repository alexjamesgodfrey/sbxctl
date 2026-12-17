/**
 * The coauthors plugin: what it adds to a sandbox, and its scripts.
 *
 * The scripts are run for real, under this machine's bash, with the real git in repos of a temp
 * directory that stands in for the sandbox's /opt/sbx, /run/sbx and people's homes. What they ask
 * the sandbox itself (whose commit is this, who is in group sbx, who owns an sshd process) is
 * answered by stand-ins on PATH for `id`, `getent` and `ps`. What the real ones say about real
 * ssh logins was checked in a container, by hand.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import type { GuestContribution, SandboxContext } from "../src/core/plugin.ts"
import { coauthors } from "../src/plugins/coauthors/index.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-coauthors-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const ctx = { sandbox: { name: "api" }, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } } } as unknown as SandboxContext
const plugin = coauthors()
const guest = plugin.guest!(ctx) as GuestContribution
/**
 * What the plugin's `git` gives a commit by the shared account (guest/git.sh). Most tests here give
 * it to every git command of theirs: that is the hooks as such a commit sees them. The tests of
 * that `git` itself don't, and go through it.
 */
const OVERRIDE = { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "include.path", GIT_CONFIG_VALUE_0: "/opt/sbx/coauthors/gitconfig" }
const step = (kind: string) => guest.steps!.find((s) => s.kind === kind)!
const HOOK = guest.files![0]!.content

// ---------------------------------------------------------------- the plugin

describe("the plugin", () => {
  test("a tool that needs the ssh network, and nothing of the image or the provider", () => {
    expect(plugin.id).toBe("coauthors")
    expect(plugin.kind).toBe("tool")
    expect(plugin.needs).toEqual(["ssh"])
    expect(plugin.requires).toBeUndefined()
    // No image layer: turning it on rebuilds nothing.
    expect(plugin.image).toBeUndefined()
  })

  test("nothing in the sandbox's environment: only a commit is given the plugin's hooks, by its `git`", () => {
    // Set for the whole sandbox, a hooks path misleads every tool that installs hooks.
    expect(plugin.sandbox).toBeUndefined()
    expect(guest.env).toBeUndefined()
    expect(guest.files!.find((f) => f.path.endsWith("git.sh"))!.content).toContain(`GIT_CONFIG_KEY_0=${OVERRIDE.GIT_CONFIG_KEY_0} GIT_CONFIG_VALUE_0="$config"`)
  })

  test("two files, a boot step before the repos are cloned, and a step for when it is turned off", () => {
    expect(guest.files!.map((f) => f.path)).toEqual(["/run/sbx/coauthors/hook.sh", "/run/sbx/coauthors/git.sh"])
    expect(guest.steps!.map((s) => [s.kind, s.name, s.order])).toEqual([["boot", "coauthors", 29], ["off", "coauthors", undefined]])
    // On its own, before the steps that run side by side (which it would otherwise hold up).
    expect(step("boot").script.startsWith("# sbx-parallel")).toBe(false)
  })
})

// ---------------------------------------------------------------- a stand-in for the sandbox

/** The stand-ins: each answers from files of the sandbox that $BOX names, which a test writes. */
const BIN = join(TMP, "bin")
mkdirSync(BIN)
for (const [name, body] of [
  ["id", '[ "$1" = -u ] && exec cat "$BOX/uid"\nexec /usr/bin/id "$@"'],
  ["getent", 'case "$1" in\n  group) [ "$2" = sbx ] && echo "sbx:x:1001:$(cat "$BOX/members")" ;;\n  passwd) echo "$2:x:1000:1000::$BOX/home/$2:/bin/bash" ;;\nesac'],
  // Each line an owner and the state of its process, as `ps -o user:32=,stat=` prints them.
  ["ps", 'echo "$*" > "$BOX/ps-asked"\ncat "$BOX/sshd"'],
] as const) {
  writeFileSync(join(BIN, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
}

/** git's own programs, which git puts first on PATH for the hooks it runs: the same for the ones a
 * test runs itself (on a Mac the `git` on PATH is a stand-in of Xcode's, twice as slow). */
const GIT_CORE = spawnSync("git", ["--exec-path"], { encoding: "utf8" }).stdout.trim()

/** The plugin's side of a sandbox whose /opt/sbx, /run/sbx and /usr/local/bin are under `root`,
 * and whose /usr/bin/git is this machine's git. */
const installAt = (root: string) => {
  const here = (script: string) =>
    script.replaceAll("/opt/sbx", `${root}/opt/sbx`).replaceAll("/run/sbx", `${root}/run/sbx`).replaceAll("/usr/local/bin", `${root}/usr/local/bin`).replaceAll("/usr/bin/git", join(GIT_CORE, "git"))
  // As in a sandbox, /usr/local/bin comes first on PATH.
  const bash = (script: string, path = `${root}/usr/local/bin:${process.env.PATH}`) => spawnSync("bash", ["-c", script], { cwd: root, encoding: "utf8", env: { PATH: path } })
  mkdirSync(join(root, "opt"), { recursive: true })
  // What the broker uploads for a boot.
  for (const file of guest.files!) {
    mkdirSync(dirname(root + file.path), { recursive: true })
    // The plugin's `git` names where things are in a sandbox: here they are under `root`.
    writeFileSync(root + file.path, file.path.endsWith("git.sh") ? here(file.content) : file.content, { mode: Number.parseInt(file.mode ?? "600", 8) })
  }
  return {
    root,
    hooks: join(root, "opt/sbx/coauthors/hooks"),
    /** Where the plugin's `git` is on PATH. */
    bin: join(root, "usr/local/bin"),
    /** The boot step, sourced as the runner sources it; what it prints last says the shell went on. */
    boot: (path?: string) => bash(`set -uo pipefail\n${here(step("boot").script)}\necho "went on in $PWD"`, path),
    off: () => bash(here(step("off").script)),
  }
}
type Install = ReturnType<typeof installAt>

/**
 * One install for the tests that leave it as it is. Two of its hooks are taken out again: the
 * ones git runs at every write of the index and of a ref, a dozen processes for one commit, which
 * on a Mac is most of what a commit here takes. No repo of these tests has either, but for the
 * test that says so, and that one has an install of its own.
 */
const EVERY_WRITE = ["post-index-change", "reference-transaction"]
let SHARED: Install
beforeAll(() => {
  SHARED = installAt(join(TMP, "shared"))
  expect(SHARED.boot()).toMatchObject({ status: 0, stdout: `went on in ${SHARED.root}\n`, stderr: "" })
  for (const name of EVERY_WRITE) rmSync(join(SHARED.hooks, name))
})

interface Person {
  readonly name?: string
  readonly email?: string
}
const ALICE = { name: "Alice Example", email: "alice@example.com" }
const BOB = { name: "Bob Example", email: "bob@example.com" }
const by = (person: Person) => `${person.name} <${person.email}>`

let made = 0
/** A sandbox of its own: accounts in group sbx (`people`), nobody connected, and one repo. */
const sandbox = (people: Readonly<Record<string, Person>> = { alice: ALICE, bob: BOB }, at: Install = SHARED) => {
  const box = join(TMP, `sandbox-${++made}`)
  const put = (path: string, content: string, mode = 0o644) => {
    mkdirSync(dirname(join(box, path)), { recursive: true })
    writeFileSync(join(box, path), content, { mode })
  }
  put("uid", "0\n")
  put("members", `${Object.keys(people).join(",")}\n`)
  // The shared account's own git config. (No housekeeping in the background of a test.)
  put("home/root/.gitconfig", "[user]\n\tname = Sandbox Owner\n\temail = owner@example.com\n[init]\n\tdefaultBranch = main\n[maintenance]\n\tauto = false\n")

  /** The sandbox's environment, with the plugin's part of it; /opt/sbx is under `at.root` here. */
  const env = {
    PATH: `${BIN}:${GIT_CORE}:${process.env.PATH}`,
    HOME: `${box}/home/root`,
    BOX: box,
    GIT_CONFIG_NOSYSTEM: "1",
    LC_ALL: "C",
    ...OVERRIDE,
    GIT_CONFIG_VALUE_0: at.root + OVERRIDE.GIT_CONFIG_VALUE_0,
  }
  const run = (cwd: string, command: string, args: ReadonlyArray<string>, more: { env?: Record<string, string>; input?: string } = {}) =>
    spawnSync(command, args, { cwd, env: { ...env, ...more.env }, encoding: "utf8", timeout: 20_000, ...(more.input !== undefined ? { input: more.input } : {}) })
  const git = (cwd: string, ...args: string[]) => run(cwd, "git", args)

  // Each person's own git config, as the ssh plugin leaves it in their account.
  for (const [account, person] of Object.entries(people)) {
    const lines = [person.name && `\tname = ${JSON.stringify(person.name)}\n`, person.email && `\temail = ${JSON.stringify(person.email)}\n`]
    put(`home/${account}/.gitconfig`, `[user]\n${lines.filter(Boolean).join("")}`)
  }

  /** Who owns an sshd process: sshd's own (root, also one per login) and each person connected. */
  const connected = (...accounts: string[]) => put("sshd", ["root", ...accounts.flatMap((account) => ["root", account])].map((user) => `${user} ${user === "root" ? "Ss" : "S"}\n`).join(""))
  connected()

  const dir = join(box, "work/app")
  git(box, "init", "-q", "--template=", dir)
  /** A hook of the repo's own, in the hooks directory of its clone unless told where. */
  const hook = (name: string, body: string, at = ".git/hooks") => {
    mkdirSync(join(dir, at), { recursive: true })
    writeFileSync(join(dir, at, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  }
  /** What a hook of the repo's left in a file of the sandbox, line by line. */
  const noted = (file: string) => (existsSync(join(box, file)) ? readFileSync(join(box, file), "utf8").trim().split("\n") : [])

  const change = (text: string, cwd = dir) => {
    appendFileSync(join(cwd, "file"), `${text}\n`)
    git(cwd, "add", "file")
  }
  const commit = (message: string, ...more: string[]) => {
    change(message)
    return git(dir, "commit", "-q", "-m", message, ...more)
  }
  const message = (cwd = dir) => git(cwd, "log", "-1", "--format=%B").stdout
  const coAuthors = (cwd = dir) => git(cwd, "log", "-1", "--format=%(trailers:key=Co-authored-by,valueonly)").stdout.split("\n").filter(Boolean)
  const subject = () => git(dir, "log", "-1", "--format=%s").stdout.trim()

  /** One of the plugin's hooks, run in the repo as git runs it. */
  const dispatch = (name: string, args: ReadonlyArray<string> = [], more: { env?: Record<string, string>; input?: string } = {}) => run(dir, join(at.hooks, name), args, more)
  /** What the commit-msg hook makes of a message. */
  const hooked = (text: string, more: Record<string, string> = {}) => {
    writeFileSync(join(dir, ".git/COMMIT_EDITMSG"), text)
    expect(dispatch("commit-msg", [".git/COMMIT_EDITMSG"], { env: more })).toMatchObject({ status: 0, stderr: "" })
    return readFileSync(join(dir, ".git/COMMIT_EDITMSG"), "utf8")
  }

  return { box, put, run, git, connected, dir, hook, noted, change, commit, message, coAuthors, subject, dispatch, hooked }
}

// ---------------------------------------------------------------- the boot step

describe("the boot step", () => {
  test("puts the one script under the name of each of git's hooks, for everyone to run, and the config file that names them", () => {
    const own = installAt(join(TMP, "boot-once"))
    expect(own.boot()).toMatchObject({ status: 0, stdout: `went on in ${own.root}\n`, stderr: "" })
    const names = readdirSync(own.hooks).sort()
    for (const name of ["commit-msg", "pre-commit", "prepare-commit-msg", "post-commit", "pre-push", "post-checkout", "post-merge", "pre-rebase", "post-rewrite", "pre-receive", ...EVERY_WRITE]) expect(names).toContain(name)
    // Where one of these exists, git leaves the checkout to it.
    expect(names).not.toContain("push-to-checkout")
    for (const name of names) {
      expect(readFileSync(join(own.hooks, name), "utf8")).toBe(HOOK)
      expect(statSync(join(own.hooks, name)).mode & 0o777).toBe(0o755)
    }
    // People's git reads these from their own accounts.
    for (const dir of ["opt/sbx", "opt/sbx/coauthors", "opt/sbx/coauthors/hooks"]) expect(statSync(join(own.root, dir)).mode & 0o777).toBe(0o755)
    expect(statSync(join(own.root, "opt/sbx/coauthors/gitconfig")).mode & 0o777).toBe(0o644)
    const box = sandbox({}, own)
    expect(box.git(box.dir, "config", "--get", "core.hooksPath").stdout.trim()).toBe(own.hooks)
    // And the plugin's `git`, ahead of the real one on PATH for everyone.
    expect(statSync(join(own.root, "opt/sbx/coauthors/git")).mode & 0o777).toBe(0o755)
    expect(realpathSync(join(own.bin, "git"))).toBe(join(own.root, "opt/sbx/coauthors/git"))
  })

  test("where another git comes first on PATH, it says so: the plugin's would never be the one that runs", () => {
    const own = installAt(join(TMP, "boot-path"))
    const done = own.boot(process.env.PATH)
    expect(done.stdout).toMatch(/^\[sbx\] co-authors: on this sandbox's PATH, \S+\/git comes before \S+\/usr\/local\/bin\/git\n\[sbx\] warning: co-authors could not be set up; commits get none\nwent on in /)
  })

  test("a git of the sandbox's own in /usr/local/bin is left as it is, and said so", () => {
    const own = installAt(join(TMP, "boot-own-git"))
    mkdirSync(own.bin, { recursive: true })
    writeFileSync(join(own.bin, "git"), "#!/bin/sh\necho theirs\n", { mode: 0o755 })
    expect(own.boot().stdout).toBe(
      `[sbx] co-authors: ${own.bin}/git is a git of this sandbox's own, and is left as it is\n[sbx] warning: co-authors could not be set up; commits get none\nwent on in ${own.root}\n`,
    )
    expect(readFileSync(join(own.bin, "git"), "utf8")).toBe("#!/bin/sh\necho theirs\n")
    // Nor is it taken away when the plugin is turned off.
    own.off()
    expect(existsSync(join(own.bin, "git"))).toBe(true)
  })

  test("makes the directory anew on every boot: what a tool wrote there doesn't stay", () => {
    const own = installAt(join(TMP, "boot-twice"))
    expect(own.boot().status).toBe(0)
    writeFileSync(join(own.hooks, "pre-commit"), "#!/bin/sh\nexit 1\n")
    writeFileSync(join(own.hooks, "left-behind"), "")
    expect(own.boot()).toMatchObject({ status: 0, stdout: `went on in ${own.root}\n`, stderr: "" })
    expect(readFileSync(join(own.hooks, "pre-commit"), "utf8")).toBe(HOOK)
    expect(existsSync(join(own.hooks, "left-behind"))).toBe(false)
  })

  test("is not fatal: without its script it warns, the boot goes on, and git is left as it was", () => {
    const own = installAt(join(TMP, "boot-without"))
    rmSync(join(own.root, "run/sbx/coauthors/hook.sh"))
    const done = own.boot()
    expect(done.stdout).toBe(`[sbx] warning: co-authors could not be set up; commits get none\nwent on in ${own.root}\n`)
    expect(existsSync(join(own.root, "opt/sbx/coauthors/gitconfig"))).toBe(false)
    const box = sandbox({ alice: ALICE }, own)
    box.connected("alice")
    expect(box.commit("Still commits")).toMatchObject({ status: 0, stderr: "" })
    expect(box.message()).toBe("Still commits\n\n")
  })
})

// ---------------------------------------------------------------- the trailers

describe("a commit by the shared account", () => {
  test("names each person connected right now, by their own account's git name and email", () => {
    const box = sandbox({ alice: ALICE, bob: BOB, carol: { name: "Carol Example", email: "carol@example.com" } })
    box.connected("alice", "bob")
    expect(box.commit("Add a thing")).toMatchObject({ status: 0, stderr: "" })
    expect(box.message()).toBe(`Add a thing\n\nCo-authored-by: ${by(ALICE)}\nCo-authored-by: ${by(BOB)}\n\n`)
    // Who owns an sshd process, with account names in full, whatever OpenSSH calls a login's process.
    expect(box.noted("ps-asked")).toEqual(["-o user:32=,stat= -C sshd,sshd-session"])
    // Once Bob's machine is gone, the next commit is Alice's alone.
    box.connected("alice")
    expect(box.hooked("Another thing\n")).toBe(`Another thing\n\nCo-authored-by: ${by(ALICE)}\n`)
  })

  test("only people count: accounts of group sbx, not whatever else owns an sshd process", () => {
    const box = sandbox()
    box.put("sshd", "root Ss\nsshd S\nroot Ss\nmallory S\nroot Ss\nalice S\nalice S\n")
    expect(box.hooked("Add a thing\n")).toBe(`Add a thing\n\nCo-authored-by: ${by(ALICE)}\n`)
  })

  test("a login that has ended is not a person connected, though its process is still listed", () => {
    // As seen on Modal: the first process there collects nobody, so an ended login stays, in state Z.
    const box = sandbox()
    box.put("sshd", "root Ss\nbob Z\nbob Z\nroot Ss\nalice S\nalice Z\n")
    expect(box.hooked("Add a thing\n")).toBe(`Add a thing\n\nCo-authored-by: ${by(ALICE)}\n`)
    box.put("sshd", "root Ss\nbob Z\nalice Z\n")
    expect(box.hooked("Add a thing\n")).toBe("Add a thing\n")
  })

  test("never the commit's own author, whatever the case of the email", () => {
    const box = sandbox()
    box.connected("alice", "bob")
    box.commit("By Alice", "--author=Alice Example <ALICE@Example.com>")
    expect(box.coAuthors()).toEqual([by(BOB)])
    // The shared account commits as whoever made the sandbox: connected, they are the author already.
    box.git(box.dir, "config", "user.email", "Bob@Example.com")
    expect(box.hooked("By the sandbox's own author\n")).toBe(`By the sandbox's own author\n\nCo-authored-by: ${by(ALICE)}\n`)
  })

  test("an account without a name or without an email is left out", () => {
    const box = sandbox({ alice: ALICE, noemail: { name: "No Email" }, noname: { email: "noname@example.com" }, nothing: {} })
    box.connected("alice", "noemail", "noname", "nothing")
    expect(box.hooked("Add a thing\n")).toBe(`Add a thing\n\nCo-authored-by: ${by(ALICE)}\n`)
  })

  test("a name is taken as it is written, never run", () => {
    const odd = { name: `Zoë "Zed" O'Neil $(touch pwned) \`touch pwned\``, email: "zoe@example.com" }
    const box = sandbox({ zoe: odd })
    box.connected("zoe")
    expect(box.hooked("Add a thing\n")).toBe(`Add a thing\n\nCo-authored-by: ${by(odd)}\n`)
    expect(existsSync(join(box.dir, "pwned"))).toBe(false)
  })

  test("nobody connected, or only the author: the message is left as it is", () => {
    const box = sandbox()
    expect(box.hooked("Alone\n\nWith a body.\n")).toBe("Alone\n\nWith a body.\n")
    box.connected("alice")
    expect(box.hooked("Alice alone\n", { GIT_AUTHOR_NAME: ALICE.name, GIT_AUTHOR_EMAIL: ALICE.email })).toBe("Alice alone\n")
  })

  test("a trailer that is there already is not added again", () => {
    const box = sandbox()
    box.connected("alice")
    box.commit("Base")
    expect(box.git(box.dir, "commit", "-q", "--amend", "--no-edit").status).toBe(0)
    expect(box.coAuthors()).toEqual([by(ALICE)])
    // Whoever joined since is added, once.
    box.connected("alice", "bob")
    box.git(box.dir, "commit", "-q", "--amend", "--no-edit")
    expect(box.coAuthors()).toEqual([by(ALICE), by(BOB)])
    // Also one that something else wrote, in its own case.
    expect(box.hooked("Signed elsewhere\n\nCo-Authored-By: alice example <ALICE@example.com>\n")).toBe(
      `Signed elsewhere\n\nCo-Authored-By: alice example <ALICE@example.com>\nCo-authored-by: ${by(BOB)}\n`,
    )
  })

  // A commit that conflicts when it is replayed: git stops, and finishes it with `git commit`.
  test.each([
    ["cherry-pick", ["cherry-pick", "side"]],
    ["rebase", ["rebase", "main", "side"]],
  ] as const)("nor by a %s that stopped at a conflict", (go, replay) => {
    const box = sandbox()
    box.connected("alice", "bob")
    const write = (text: string) => writeFileSync(join(box.dir, "file"), `${text}\n`)
    box.commit("Base", "--no-verify")
    box.git(box.dir, "checkout", "-q", "-b", "side")
    write("side")
    box.git(box.dir, "commit", "-q", "-am", "On the side")
    expect(box.coAuthors()).toEqual([by(ALICE), by(BOB)])
    box.git(box.dir, "checkout", "-q", "main")
    write("main")
    box.git(box.dir, "commit", "-q", "--no-verify", "-am", "On main")
    expect(box.git(box.dir, ...replay).status).not.toBe(0)
    write("both")
    box.git(box.dir, "add", "file")
    expect(box.run(box.dir, "git", [go, "--continue"], { env: { GIT_EDITOR: "true" } }).status).toBe(0)
    expect(box.message()).toBe(`On the side\n\nCo-authored-by: ${by(ALICE)}\nCo-authored-by: ${by(BOB)}\n\n`)
  })

  test("a message written in an editor gets them at its end, above what git cuts off", () => {
    const box = sandbox()
    box.connected("alice")
    box.put("editor", '#!/bin/sh\n{ printf "From the editor\\n\\nWith a body.\\n"; cat "$1"; } > "$1.new" && mv "$1.new" "$1"\n', 0o755)
    for (const flags of [[], ["-v"]]) {
      box.change(`edited ${flags.join("")}`)
      expect(box.run(box.dir, "git", ["commit", "-q", ...flags], { env: { GIT_EDITOR: join(box.box, "editor") } }).status).toBe(0)
      expect(box.message()).toBe(`From the editor\n\nWith a body.\n\nCo-authored-by: ${by(ALICE)}\n\n`)
    }
  })

  test("an empty message stays empty, so git still gives the commit up", () => {
    const box = sandbox()
    box.connected("alice", "bob")
    box.change("more")
    // The editor is closed with nothing written: plain, with a sign-off, and with the diff shown.
    for (const flags of [[], ["-s"], ["-v"]]) {
      const done = box.run(box.dir, "git", ["commit", ...flags], { env: { GIT_EDITOR: "true" } })
      expect(done.status).toBe(1)
      expect(done.stderr).toContain("Aborting commit due to empty commit message")
    }
    expect(box.subject()).toBe("")
  })

  test("--no-verify skips the hook, and with it the co-authors", () => {
    const box = sandbox()
    box.connected("alice")
    box.commit("Unverified", "--no-verify")
    expect(box.message()).toBe("Unverified\n\n")
  })
})

describe("a commit by a person from their own account", () => {
  test("gets no co-authors: it says who made it already", () => {
    const box = sandbox()
    box.connected("alice", "bob")
    box.put("uid", "1000\n")
    box.hook("pre-commit", 'echo ran >> "$BOX/ran"')
    expect(box.commit("By a person")).toMatchObject({ status: 0, stderr: "" })
    expect(box.message()).toBe("By a person\n\n")
    // Their repo's hooks run as for everyone.
    expect(box.noted("ran")).toEqual(["ran"])
  })
})

// ---------------------------------------------------------------- the repo's own hooks

describe("a repo's own hooks", () => {
  test("run as before: pre-commit, and commit-msg ahead of the co-authors", () => {
    const box = sandbox()
    box.connected("alice")
    box.hook("pre-commit", 'echo "pre-commit $#" >> "$BOX/ran"')
    box.hook("commit-msg", 'echo "commit-msg $1" >> "$BOX/ran"\necho "Reviewed-by: The Repo <repo@example.com>" >> "$1"')
    expect(box.commit("With hooks")).toMatchObject({ status: 0, stderr: "" })
    expect(box.noted("ran")).toEqual(["pre-commit 0", "commit-msg .git/COMMIT_EDITMSG"])
    expect(box.message()).toBe(`With hooks\nReviewed-by: The Repo <repo@example.com>\n\nCo-authored-by: ${by(ALICE)}\n\n`)
  })

  test("one that fails stops the commit, with its own exit status", () => {
    const box = sandbox()
    box.connected("alice")
    box.hook("pre-commit", "echo 'pre-commit says no' >&2; exit 1")
    const refused = box.commit("Refused")
    expect(refused.status).toBe(1)
    expect(refused.stderr).toContain("pre-commit says no")
    box.hook("pre-commit", "exit 0")
    box.hook("commit-msg", "echo 'commit-msg says no' >&2; exit 7")
    expect(box.commit("Refused again").stderr).toContain("commit-msg says no")
    expect(box.subject()).toBe("")
    // The status itself, and a message that a refusing hook leaves without co-authors.
    expect(box.dispatch("pre-commit").status).toBe(0)
    writeFileSync(join(box.dir, ".git/M"), "Refused\n")
    expect(box.dispatch("commit-msg", [".git/M"]).status).toBe(7)
    expect(readFileSync(join(box.dir, ".git/M"), "utf8")).toBe("Refused\n")
  })

  test("arguments and stdin reach it as they were given", () => {
    const box = sandbox()
    box.hook("pre-push", 'echo "args: $*" >> "$BOX/ran"\ncat >> "$BOX/ran"\nexit 3')
    const done = box.dispatch("pre-push", ["origin", "git@example.com:a/b.git"], { input: "refs/heads/main 1111 refs/heads/main 0000\n" })
    expect(done.status).toBe(3)
    expect(box.noted("ran")).toEqual(["args: origin git@example.com:a/b.git", "refs/heads/main 1111 refs/heads/main 0000"])
  })

  test("a husky-style core.hooksPath of the repo's own is the one that runs", () => {
    const box = sandbox()
    box.connected("alice")
    box.hook("pre-commit", 'echo wrong >> "$BOX/ran"')
    box.hook("pre-commit", 'echo husky >> "$BOX/ran"', ".husky/_")
    box.git(box.dir, "config", "core.hooksPath", ".husky/_")
    expect(box.commit("With husky")).toMatchObject({ status: 0, stderr: "" })
    expect(box.noted("ran")).toEqual(["husky"])
    expect(box.coAuthors()).toEqual([by(ALICE)])
    box.hook("pre-commit", "exit 1", ".husky/_")
    expect(box.commit("Refused").status).toBe(1)
    expect(box.subject()).toBe("With husky")
  })

  test("it sees git as it is without the plugin, and so does what it starts", () => {
    const box = sandbox()
    box.hook("pre-commit", '{ git rev-parse --git-path hooks; git config --get core.hooksPath || echo unset; echo "$GIT_CONFIG_COUNT $GIT_CONFIG_KEY_0 $GIT_CONFIG_VALUE_0"; } >> "$BOX/ran"')
    expect(box.dispatch("pre-commit").status).toBe(0)
    expect(box.noted("ran")).toEqual([".git/hooks", "unset", "1 include.path /dev/null"])
  })

  test("in a worktree, the clone's hooks run and the co-authors are added there too", () => {
    const box = sandbox()
    box.connected("alice")
    box.commit("Base")
    box.hook("pre-commit", 'echo "in $(basename "$PWD")" >> "$BOX/ran"')
    const tree = join(box.box, "work/tree")
    expect(box.git(box.dir, "worktree", "add", "-q", tree, "-b", "tree").status).toBe(0)
    box.change("in the worktree", tree)
    expect(box.git(tree, "commit", "-q", "-m", "In a worktree").status).toBe(0)
    expect(box.noted("ran")).toEqual(["in tree"])
    expect(box.coAuthors(tree)).toEqual([by(ALICE)])
  })

  test("hooks that git runs for other things are passed on as well", () => {
    const own = installAt(join(TMP, "every-write"))
    own.boot()
    const box = sandbox({}, own)
    box.hook("post-checkout", 'echo "post-checkout $3" >> "$BOX/ran"')
    box.hook("reference-transaction", '[ "$1" = committed ] && sed "s/.* /ref /" >> "$BOX/ran"; true')
    box.commit("Base")
    box.git(box.dir, "checkout", "-q", "-b", "other")
    expect(box.noted("ran")).toContain("post-checkout 1")
    expect(box.noted("ran")).toContain("ref refs/heads/main")
    expect(box.noted("ran")).toContain("ref refs/heads/other")
  })

  test("one that is not executable is left alone, as git leaves it", () => {
    const box = sandbox()
    box.hook("pre-commit", "exit 1")
    spawnSync("chmod", ["644", join(box.dir, ".git/hooks/pre-commit")])
    expect(box.dispatch("pre-commit")).toMatchObject({ status: 0, stdout: "", stderr: "" })
  })

  test("a repo whose own config names the plugin's directory doesn't go round in circles", () => {
    const box = sandbox()
    box.connected("alice")
    box.git(box.dir, "config", "core.hooksPath", SHARED.hooks)
    expect(box.dispatch("pre-commit")).toMatchObject({ status: 0, stdout: "", stderr: "" })
    expect(box.hooked("Once\n")).toBe(`Once\n\nCo-authored-by: ${by(ALICE)}\n`)
  })
})

// ---------------------------------------------------------------- the plugin's git

describe("the plugin's git, ahead of the real one on PATH", () => {
  /** A sandbox whose git commands go through the plugin's `git`, with nothing of it in the environment. */
  const through = (name: string, people: Readonly<Record<string, Person>> = { alice: ALICE, bob: BOB }) => {
    const own = installAt(join(TMP, name))
    expect(own.boot().status).toBe(0)
    for (const hook of EVERY_WRITE) rmSync(join(own.hooks, hook))
    const box = sandbox(people, own)
    const env = { PATH: `${own.bin}:${BIN}:${GIT_CORE}:${process.env.PATH}`, GIT_CONFIG_COUNT: "", GIT_CONFIG_KEY_0: "", GIT_CONFIG_VALUE_0: "" }
    const git = (...args: string[]) => box.run(box.dir, "git", args, { env })
    const commit = (message: string, ...before: string[]) => {
      box.change(message)
      return git(...before, "commit", "-q", "-m", message)
    }
    return { ...box, own, env, git, commit }
  }

  test("a commit by the shared account names who is connected; no other git command sees a hooks path that isn't the repo's", () => {
    const box = through("git-commit")
    box.connected("alice", "bob")
    box.hook("pre-commit", '{ git config --get core.hooksPath || echo unset; } >> "$BOX/ran"')
    expect(box.commit("Add a thing")).toMatchObject({ status: 0, stderr: "" })
    expect(box.coAuthors()).toEqual([by(ALICE), by(BOB)])
    // The repo's own hook ran, and saw git as it is without the plugin.
    expect(box.noted("ran")).toEqual(["unset"])
    // What a tool that installs hooks asks git: where do hooks go?
    expect(box.git("config", "--get", "core.hooksPath")).toMatchObject({ status: 1, stdout: "" })
    expect(box.git("rev-parse", "--git-path", "hooks").stdout.trim()).toBe(".git/hooks")
    expect(box.git("log", "-1", "--format=%s").stdout.trim()).toBe("Add a thing")
  })

  test("git's own options ahead of `commit` are stepped over, with the words they take", () => {
    const box = through("git-options")
    box.connected("alice")
    for (const before of [["-C", "."], ["-c", "user.name=Someone Else"], ["--no-pager", "-c", "core.abbrev=12", "-C", "."], ["--git-dir", ".git", "--work-tree", "."], ["--git-dir=.git"]]) {
      expect(box.commit(`With ${before.join(" ")}`, ...before)).toMatchObject({ status: 0, stderr: "" })
      expect(box.coAuthors()).toEqual([by(ALICE)])
    }
    // A word that is only an option's value, or comes after another command, is not the command.
    box.change("a branch called commit")
    expect(box.git("-c", "alias.x=commit", "stash", "push", "-q", "-m", "commit")).toMatchObject({ status: 0 })
    expect(box.git("-C", ".", "log", "-1", "--format=%s", "--grep", "commit").status).toBe(0)
  })

  test("a person's own commit goes straight to git: nothing is asked and nothing added", () => {
    const box = through("git-person")
    box.connected("alice", "bob")
    box.put("uid", "1000\n")
    box.hook("pre-commit", 'echo "count=${GIT_CONFIG_COUNT:-}" >> "$BOX/ran"')
    expect(box.commit("Alice's own")).toMatchObject({ status: 0, stderr: "" })
    expect(box.message()).toBe("Alice's own\n\n")
    expect(box.noted("ran")).toEqual(["count="])
    expect(box.noted("ps-asked")).toEqual([])
  })

  test("an environment that gives git config of its own is left as it is", () => {
    const box = through("git-env")
    box.connected("alice")
    box.change("theirs")
    const theirs = { ...box.env, GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "user.name", GIT_CONFIG_VALUE_0: "From The Environment" }
    expect(box.run(box.dir, "git", ["commit", "-q", "-m", "Theirs"], { env: theirs })).toMatchObject({ status: 0, stderr: "" })
    expect(box.git("log", "-1", "--format=%an|%(trailers:key=Co-authored-by,valueonly)").stdout.trim()).toBe("From The Environment|")
  })

  test("with the plugin's config file gone, it is git and nothing else", () => {
    const box = through("git-off")
    box.connected("alice")
    rmSync(join(box.own.root, "opt/sbx/coauthors/gitconfig"))
    expect(box.commit("Without")).toMatchObject({ status: 0, stderr: "" })
    expect(box.message()).toBe("Without\n\n")
  })
})

// ---------------------------------------------------------------- turning it off

describe("turned off", () => {
  test("the off step removes all of it, and leaves what other plugins keep next to it", () => {
    const own = installAt(join(TMP, "off-alone"))
    own.boot()
    expect(existsSync(join(own.bin, "git"))).toBe(true)
    expect(own.off()).toMatchObject({ status: 0, stdout: "", stderr: "" })
    expect(existsSync(join(own.root, "opt/sbx"))).toBe(false)
    // Its `git` is off PATH again, so the real one is the next found.
    expect(existsSync(join(own.bin, "git"))).toBe(false)
    // A second time, with nothing there, is as quiet.
    expect(own.off()).toMatchObject({ status: 0, stdout: "", stderr: "" })

    const shared = installAt(join(TMP, "off-shared"))
    shared.boot()
    mkdirSync(join(shared.root, "opt/sbx/disabled"))
    expect(shared.off().status).toBe(0)
    expect(readdirSync(join(shared.root, "opt/sbx"))).toEqual(["disabled"])
  })

  test("git is as it was before, also where the environment still names the plugin's file", () => {
    const own = installAt(join(TMP, "off-git"))
    own.boot()
    const box = sandbox({ alice: ALICE, bob: BOB }, own)
    box.connected("alice", "bob")
    box.hook("pre-commit", 'echo ran >> "$BOX/ran"')
    box.commit("Before")
    expect(box.coAuthors()).toEqual([by(ALICE), by(BOB)])
    own.off()
    expect(box.commit("After")).toMatchObject({ status: 0, stderr: "" })
    expect(box.message()).toBe("After\n\n")
    expect(box.noted("ran")).toEqual(["ran", "ran"])
    expect(box.git(box.dir, "config", "--get", "core.hooksPath").stdout).toBe("")
  })
})
