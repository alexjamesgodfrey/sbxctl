/**
 * Programs a plugin may run on a person's machine (`run("gh", …)` and the like). In the lifecycle
 * tier each is a stub first on PATH that notes it was run and does nothing (run.ts makes them).
 */
export const STUBS: ReadonlyArray<string> = [
  "gh", "ssh", "curl", "open", "osascript", "defaults", "swiftc", "pgrep", "aws", "tailscale",
  "t3", "rex", "codex", "claude", "op", "security", "kubectl", "docker",
]
