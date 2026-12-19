/**
 * A sandbox given to another person (`sbx team merge`): as it boots, the account its maker had in
 * it before becomes theirs (person.sh --reown), with its home, its group, its sudo and what other
 * steps kept for it. Run against a stand-in root: getent, usermod, groupmod and useradd are small
 * scripts over a passwd and a group file of the test's own.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, SandboxContext } from "../src/core/plugin.ts"
import { ssh } from "../src/plugins/ssh/index.ts"

let dir = ""
const at = (...parts: string[]) => join(dir, ...parts)

/** person.sh, with the root's places moved into the test's directory. */
const script = () => {
  const text = readFileSync(join(import.meta.dir, "../src/plugins/ssh/guest/person.sh"), "utf8")
    .replaceAll("/etc/sudoers.d", at("etc/sudoers.d"))
    .replaceAll("/run/sbx/ssh/people", at("people"))
    .replaceAll("/run/sbx/ssh/environment", at("ssh-env"))
    .replaceAll("/run/sbx/person.d", at("person.d"))
    .replaceAll('"/home/$person"', `"${at("home")}/$person"`)
  const path = at("person.sh")
  writeFileSync(path, text, { mode: 0o755 })
  return path
}

const stub = (name: string, body: string) => writeFileSync(at("bin", name), `#!/usr/bin/env bash\nset -eu\nP=${at("passwd")}\nG=${at("group")}\n${body}\n`, { mode: 0o755 })

const run = (...args: string[]) => {
  const result = spawnSync("bash", [script(), ...args], { env: { ...process.env, PATH: `${at("bin")}:${process.env.PATH}` }, encoding: "utf8", input: "" })
  return { status: result.status, stdout: result.stdout, stderr: result.stderr }
}

const passwd = () => readFileSync(at("passwd"), "utf8")
const group = () => readFileSync(at("group"), "utf8")

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "sbx-reown-"))
  for (const sub of ["bin", "etc/sudoers.d", "people", "home", "person.d"]) mkdirSync(at(sub), { recursive: true })
  writeFileSync(at("ssh-env"), "")
  // What the base image has: an account of the person's old name, with a group of its own.
  writeFileSync(at("passwd"), `root:x:0:0::/root:/bin/bash\nkim-l:x:1000:1000::${at("home/kim-l")}:/bin/bash\n`)
  writeFileSync(at("group"), "root:x:0:\nkim-l:x:1000:\nsbx:x:1001:kim-l\ndocker:x:1002:kim-l\n")
  mkdirSync(at("home/kim-l/.ssh"), { recursive: true })
  writeFileSync(at("home/kim-l/notes.md"), "where I left off\n")
  writeFileSync(at("etc/sudoers.d/sbx-kim-l"), "kim-l ALL=(ALL) NOPASSWD:ALL\n")
  writeFileSync(at("people/kim-l.env"), "GH_TOKEN=sbx-gh-kim-l\n")
  // getent: a line of the passwd or group file by name.
  stub("getent", 'f=$P; [ "$1" = group ] && f=$G; grep -m1 "^$2:" "$f" || exit 2')
  // usermod -l NEW OLD (with the groups it is in), usermod -d HOME -m USER, usermod -aG GROUP USER.
  stub(
    "usermod",
    [
      'if [ "$1" = -l ]; then',
      '  sed -i "s/^$3:/$2:/" "$P"',
      '  sed -i -E "s/([:,])$3(,|\\$)/\\1$2\\2/g" "$G"',
      'elif [ "$1" = -d ]; then',
      '  old=$(grep "^$4:" "$P" | cut -d: -f6); mv "$old" "$2"',
      '  awk -F: -v OFS=: -v u="$4" -v h="$2" \'$1 == u { $6 = h } { print }\' "$P" > "$P.new" && mv "$P.new" "$P"',
      "fi",
    ].join("\n"),
  )
  stub("groupmod", '[ "$1" = -n ] && sed -i "s/^$3:/$2:/" "$G"')
  stub("useradd", 'u=${@: -1}; mkdir -p "' + at("home") + '/$u"; echo "$u:x:2000:2000::' + at("home") + '/$u:/bin/bash" >> "$P"')
  stub("groupadd", "true")
  stub("id", 'echo "$1 sbx"')
  stub("chown", "true")
  stub("install", 'mkdir -p "${@: -1}"')
})

afterEach(() => rmSync(dir, { recursive: true, force: true }))

// The script runs in Linux sandboxes and uses GNU sed (`sed -i EXPR FILE`); BSD sed, on a Mac
// (the release runner), reads EXPR as -i's backup suffix. Linux CI runs these.
describe.skipIf(process.platform !== "linux")("a sandbox given to another person", () => {
  test("the account its maker had becomes theirs: name, group, home and its files, sudo, what other steps kept", () => {
    const done = run("kim", "--reown", "kim-l")
    expect({ status: done.status, stderr: done.stderr }).toEqual({ status: 0, stderr: "" })
    expect(done.stdout.trim()).toBe(`[sbx] the account kim-l is now kim's, in ${at("home/kim")}`)
    expect(passwd()).toContain(`\nkim:x:1000:1000::${at("home/kim")}:/bin/bash\n`)
    expect(passwd()).not.toContain("kim-l:")
    // Its own group goes with it, and it stays in the others.
    expect(group()).toContain("\nkim:x:1000:\n")
    expect(group()).toContain("\nsbx:x:1001:kim\n")
    expect(group()).toContain("\ndocker:x:1002:kim\n")
    expect(readFileSync(at("home/kim/notes.md"), "utf8")).toBe("where I left off\n")
    // What has the old path in it still finds the home.
    expect(lstatSync(at("home/kim-l")).isSymbolicLink()).toBe(true)
    expect(readlinkSync(at("home/kim-l"))).toBe(at("home/kim"))
    expect(readFileSync(at("etc/sudoers.d/sbx-kim"), "utf8")).toBe("kim ALL=(ALL) NOPASSWD:ALL\n")
    expect(existsSync(at("etc/sudoers.d/sbx-kim-l"))).toBe(false)
    expect(readFileSync(at("people/kim.env"), "utf8")).toBe("GH_TOKEN=sbx-gh-kim-l\n")
    expect(existsSync(at("people/kim-l.env"))).toBe(false)
  })

  test("run again on the next boot, it finds nothing to do", () => {
    expect(run("kim", "--reown", "kim-l").status).toBe(0)
    const before = { passwd: passwd(), group: group() }
    const again = run("kim", "--reown", "kim-l")
    expect(again).toEqual({ status: 0, stdout: "", stderr: "" })
    expect({ passwd: passwd(), group: group() }).toEqual(before)
  })

  test("of the names its maker had, the one still here is renamed; names it never had here are passed over", () => {
    const done = run("kim", "--reown", "cc", "kim-l")
    expect(done.status).toBe(0)
    expect(done.stdout).toContain("the account kim-l is now kim's")
    expect(passwd()).toContain("\nkim:x:1000:")
  })

  test("where they had an account under both names, both are left as they are", () => {
    writeFileSync(at("passwd"), `${passwd()}kim:x:1001:1001::${at("home/kim")}:/bin/bash\n`)
    mkdirSync(at("home/kim"))
    const before = passwd()
    const done = run("kim", "--reown", "kim-l")
    expect(done.status).toBe(0)
    expect(done.stdout.trim()).toBe(`[sbx] kim and kim-l both have an account here: kim-l's is left as it is, in ${at("home/kim-l")}`)
    expect(passwd()).toBe(before)
    expect(existsSync(at("home/kim-l/notes.md"))).toBe(true)
  })

  test("a group of the old name that is not the account's own is not renamed", () => {
    writeFileSync(at("group"), group().replace("kim-l:x:1000:", "kim-l:x:1500:"))
    expect(run("kim", "--reown", "kim-l").status).toBe(0)
    expect(group()).toContain("\nkim-l:x:1500:\n")
    expect(group()).not.toContain("\nkim:x:")
  })

  test("a name that is not an account's is refused, and root is never one", () => {
    expect(run("Kim!", "--reown", "kim-l").status).toBe(2)
    expect(run("kim", "--reown", "root")).toEqual({ status: 0, stdout: "", stderr: "" })
    expect(passwd()).toContain("kim-l:")
  })

  test("the link left at the old home is never someone new's home", () => {
    expect(run("kim", "--reown", "kim-l").status).toBe(0)
    // Someone new who would be called by the old name gets a home of their own.
    const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForReownOnly x@host"
    const made = spawnSync("bash", [script(), "kim-l", "--account-only"], { env: { ...process.env, PATH: `${at("bin")}:${process.env.PATH}` }, encoding: "utf8", input: `${key}\n\n\n` })
    expect({ status: made.status, stderr: made.stderr }).toEqual({ status: 0, stderr: "" })
    expect(lstatSync(at("home/kim-l")).isDirectory()).toBe(true)
    expect(lstatSync(at("home/kim-l")).isSymbolicLink()).toBe(false)
    expect(readFileSync(at("home/kim/notes.md"), "utf8")).toBe("where I left off\n")
  })
})

describe("the ssh plugin", () => {
  const context = (owner: string) =>
    ({
      settings: { ports: [], preview: {} },
      registry: { lends: [] },
      sandbox: { name: "api", repo: null, branch: null, workdir: "/work/app", repos: [], extraRepos: [], firstBoot: false, kind: "dev", owner },
      planning: true,
    }) as unknown as SandboxContext

  test("tells the boot whose account the sandbox's maker has", async () => {
    const guest = (await ssh({}).guest!(context("Kim.L"))) as GuestContribution
    expect(guest.env!.SBX_SSH_OWNER).toBe("kim-l")
    const none = (await ssh({}).guest!(context(""))) as GuestContribution
    expect(none.env!.SBX_SSH_OWNER).toBeUndefined()
  })

  test("the boot renames the old account before anyone's account is made", async () => {
    const guest = (await ssh({}).guest!(context("kim"))) as GuestContribution
    const step = guest.steps!.find((s) => s.kind === "boot" && s.name === "ssh")!.script
    const reown = step.indexOf('person.sh "$SBX_SSH_OWNER" --reown $SBX_OWNER_WAS')
    expect(reown).toBeGreaterThan(-1)
    expect(step.indexOf("/run/sbx/ssh/init-person")).toBeGreaterThan(reown)
    expect(step.indexOf("getent group sbx | cut")).toBeGreaterThan(reown)
  })
})
