import { describe, expect, test } from "bun:test"
import { validateExecUser, wrapExecArgv, wrapExecShell } from "../src/core/exec.ts"

describe("exec extras wrapper and validation", () => {
  test("wrapExecArgv with env and no user runs cleanly without stray --", () => {
    const argv = wrapExecArgv(["bash", "-c", 'printf "%s" "$FOO"'], { env: { FOO: "bar" } })
    expect(argv).toEqual(["env", "FOO=bar", "bash", "-c", 'printf "%s" "$FOO"'])
    const done = Bun.spawnSync(argv)
    expect(done.exitCode).toBe(0)
    expect(done.stdout.toString()).toBe("bar")

    const shellCmd = wrapExecShell('printf "%s" "$FOO"', { env: { FOO: "baz" } })
    const doneShell = Bun.spawnSync(["bash", "-c", shellCmd])
    expect(doneShell.exitCode).toBe(0)
    expect(doneShell.stdout.toString()).toBe("baz")
  })

  test("wrapExecArgv falls back to python3 -I for leading-dash command or user switching", () => {
    const dashArgv = wrapExecArgv(["-cmd"], { env: { FOO: "1" } })
    expect(dashArgv.slice(0, 3)).toEqual(["python3", "-I", "-c"])

    const isRoot = typeof process.getuid === "function" && process.getuid() === 0
    const targetUser = isRoot ? "65534:65534" : `${process.getuid?.() ?? 0}:${process.getgid?.() ?? 0}`
    const userArgv = wrapExecArgv(["bash", "-c", 'printf "%s:%s:%s" "$FOO" "$HOME" "${USER:-none}"'], {
      user: targetUser,
      env: { FOO: "ok", PATH: "/nonexistent" },
    })
    expect(userArgv.slice(0, 3)).toEqual(["python3", "-I", "-c"])
    const done = Bun.spawnSync(userArgv)
    expect(done.exitCode, done.stderr.toString()).toBe(0)
    expect(done.stdout.toString().startsWith("ok:")).toBe(true)
    if (!isRoot) {
      const denied = Bun.spawnSync(wrapExecArgv(["bash", "-c", "echo hi"], { user: "65534:65534" }))
      expect(denied.exitCode).toBe(126)
      expect(denied.stderr.toString()).toContain("cannot switch to user")
    }
  })

  test("validateExecUser rejects leading dashes", () => {
    expect(validateExecUser("nobody")).toBe("nobody")
    expect(validateExecUser("1000:1000")).toBe("1000:1000")
    expect(validateExecUser("_apt")).toBe("_apt")
    expect(() => validateExecUser("-1")).toThrow(/invalid user/)
    expect(() => validateExecUser("root:-1")).toThrow(/invalid user/)
    expect(() => validateExecUser("-foo")).toThrow(/invalid user/)
  })
})
