/**
 * The sandbox's own sbx (src/guest), put into every sandbox on every boot: the same release as
 * the sbx that boots it, so what runs inside never lags what runs outside.
 *
 *   /usr/local/lib/sbx/*.ts   its source, run by the image's Bun (the base plugin installs it)
 *   /usr/local/bin/sbx        what agents and people type: `sbx sessions search`, `sbx status`, ...
 *   /run/sbx/guest.json       who the sandbox is, and where its control plane is
 *   /run/sbx/token            the sandbox's sign-in there, for this boot (control/sandbox-token.ts):
 *                             readable by root and the sbx group, never put in the environment
 *   `sbx daemon`              started once the sandbox is ready, when a plugin asked for it
 *                             (/run/sbx/guest.d), stopped before the sleep snapshot
 *
 * Other plugins say what they ask of it with a file of their own in /run/sbx/guest.d. This one
 * knows none of them.
 */
import { randomBytes } from "node:crypto"
import pkg from "../../../package.json" with { type: "json" }
import { signSandboxToken } from "../../control/sandbox-token.ts"
import type { SandboxPlugin } from "../../core/plugin.ts"
import { BUILD_COMMIT } from "../../core/build.ts"
import { guestFilesSync } from "./files.ts"

const LIB = "/usr/local/lib/sbx"

const WRAPPER = `#!/bin/sh
# The sandbox's own sbx (sbxctl's src/guest), run by Bun.
for bun in /usr/local/bin/bun /usr/bin/bun "$HOME/.bun/bin/bun" /root/.bun/bin/bun; do
  [ -x "$bun" ] && exec "$bun" ${LIB}/main.ts "$@"
done
echo "sbx: this sandbox has no Bun, which the sandbox's own sbx runs on (the profile's image is built without sbxctl's base)" >&2
exit 1
`

/** Every boot: the token where only root and the sbx group read it, and the command on PATH. */
const BOOT = `getent group sbx >/dev/null || groupadd sbx
rm -f /run/sbx/token
if [ -n "\${GUEST_TOKEN:-}" ]; then
  ( umask 027; printf '%s\\n' "$GUEST_TOKEN" > /run/sbx/token )
  chgrp sbx /run/sbx/token && chmod 640 /run/sbx/token
fi
unset GUEST_TOKEN
mkdir -p /var/lib/sbx/guest /run/sbx/guest.d
chmod 755 /run/sbx /usr/local/lib/sbx /run/sbx/guest.d
`

/** Whether a process runs: one that has ended is a zombie until it is reaped, which nothing in a
 * sandbox may do (the boot runner is its first process), and `kill -0` takes it for alive. */
const ALIVE = `alive() { local state; state=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null); [ -n "$state" ] && [ "$state" != Z ] && [ "$state" != X ]; }`

/** Once ready: the daemon, when something asked for it. Detached from the boot runner. */
const POST = `[ -n "$(ls /run/sbx/guest.d/*.json 2>/dev/null)" ] || exit 0
${ALIVE}
pid=$(cat /run/sbx/daemon.pid 2>/dev/null || true)
if [ -n "$pid" ] && alive "$pid"; then exit 0; fi
setsid nohup /usr/local/bin/sbx daemon >>/var/log/sbx-daemon.log 2>&1 < /dev/null &
`

/** Before the snapshot: the daemon says its last (telemetry's final sample, a last push of sessions). */
const STOP = `${ALIVE}
pid=$(cat /run/sbx/daemon.pid 2>/dev/null || true)
if [ -n "$pid" ] && alive "$pid"; then
  kill -TERM "$pid" 2>/dev/null || true
  if [ "\${SBX_STOP_ROLLBACK:-0}" != "1" ]; then
    for _ in $(seq 1 500); do alive "$pid" || break; sleep 0.05; done
    alive "$pid" && kill -KILL "$pid" 2>/dev/null || true
  fi
fi
rm -f /run/sbx/daemon.pid
`

export const guest = (): SandboxPlugin => ({
  id: "guest",
  kind: "core",
  guest: (ctx) => {
    const url = ctx.profile.sandboxUrl ?? ""
    const bootId = ctx.planning ? "<boot-id>" : randomBytes(12).toString("hex")
    // Long enough for the longest the provider lets an instance run; a new one at every wake.
    const ttlSeconds = ctx.provider.lifetimeLimit === false ? 7 * 86_400 : Math.max(ctx.settings.timeoutHours, 24) * 3600 + 3600
    const token = url ? (ctx.planning ? "<the sandbox's token for this boot>" : signSandboxToken({ profile: ctx.profile.name, sandbox: ctx.sandbox.name, owner: ctx.sandbox.owner, bootId, ttlSeconds })) : ""
    const config = {
      v: 1,
      version: pkg.version,
      commit: BUILD_COMMIT ?? "",
      profile: ctx.profile.name,
      sandbox: ctx.sandbox.name,
      owner: ctx.sandbox.owner,
      bootId,
      repo: ctx.sandbox.repo,
      branch: ctx.sandbox.branch,
      workdir: ctx.sandbox.workdir,
      api: url,
      ...(ctx.settings.selfResize === true ? { selfResize: true } : {}),
    }
    const files = guestFilesSync()
    return {
      ...(token ? { secretEnv: { GUEST_TOKEN: token } } : {}),
      files: [
        ...Object.entries(files).map(([name, content]) => ({ path: `${LIB}/${name}`, content, mode: "644" })),
        { path: "/usr/local/bin/sbx", content: WRAPPER, mode: "755" },
        { path: "/run/sbx/guest.json", content: `${JSON.stringify(config, null, 2)}\n`, mode: "644" },
      ],
      steps: [
        { kind: "boot", order: 3, name: "guest", script: BOOT },
        { kind: "post", order: 1, name: "guest", script: POST },
        { kind: "stop", order: 5, name: "guest", script: STOP },
      ],
    }
  },
})
