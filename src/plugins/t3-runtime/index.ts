/**
 * Baked headless T3 Code server runtime (`t3-runtime`) for direct SSH Desktop connections:
 * - Bakes the pinned `t3` standalone runtime into `/opt/t3/runtime/versions/<version>` in the
 *   sandbox image, optionally stripped of 163 MB of `client/assets/*` (keeping a minimal 32-byte
 *   `client/index.html` so `GET /` continues answering `200 OK` for SSH readiness probes).
 * - Bakes a pre-migrated empty `/opt/t3/template/statev2-<version>.sqlite` so first boot skips
 *   all 119 SQLite migrations.
 * - On sandbox boot, seeds `statev2.sqlite` and pre-starts `t3 serve` as the SSH user in parallel
 *   with repo cloning so `t3code`'s SSH launcher adopts an already-warm server on connect.
 *
 * Uses plugin id `"t3-runtime"` (distinct from `"t3"`) so `t3code`'s `hasT3Plugin` stays false
 * and direct SSH transport remains selected.
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { expandHome } from "../../core/host.ts"
import type { ImageStep, SandboxPlugin } from "../../core/plugin.ts"
import launchPy from "./guest/launch.py" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }

export interface T3RuntimeOptions {
  /** `"auto"`: match `~/.t3/bin/t3 --version` on the broker host, or an exact release semver. */
  readonly version?: string
  /** Strip `client/assets/*` and keep a minimal `client/index.html` stub for `GET /` probes (default: true). */
  readonly stripClient?: boolean
  /** Pre-start `t3 serve` for each SSH user during sandbox boot so Desktop adopts it on connect (default: true). */
  readonly prestart?: boolean
  /** Override release download base URL (defaults to `T3CODE_RELEASE_BASE_URL` or GitHub releases). */
  readonly releaseBaseUrl?: string
}

export interface T3RuntimeOverrides {
  readonly desktopVersion?: () => string
}

const DEFAULT_RELEASE_BASE_URL = "https://github.com/pingdotgg/t3code/releases/download"

const desktopVersion = () => {
  const bin = expandHome("~/.t3/bin/t3")
  if (!existsSync(bin)) return ""
  const r = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 60_000 })
  return r.status === 0 && r.stdout ? r.stdout.trim().split(/\s+/).pop()!.replace(/^v/, "") : ""
}

const normalizeVersion = (raw: string) => {
  const cleaned = raw.trim().replace(/^v/, "")
  if (!cleaned) return ""
  if (!/^[A-Za-z0-9._-]+$/.test(cleaned)) {
    throw new Error(`t3-runtime: invalid version "${raw}"`)
  }
  return cleaned
}

const normalizeReleaseBaseUrl = (raw: string) => {
  const base = (raw.trim() || DEFAULT_RELEASE_BASE_URL).replace(/\/+$/, "")
  if (/['\s]/.test(base)) {
    throw new Error(`t3-runtime: invalid releaseBaseUrl "${raw}"`)
  }
  return base
}

export const buildT3RuntimeImageStep = (options: {
  readonly version: string
  readonly stripClient: boolean
  readonly releaseBaseUrl: string
}): ImageStep => {
  const ver = normalizeVersion(options.version)
  const base = normalizeReleaseBaseUrl(options.releaseBaseUrl)
  const tarName = `t3-${ver}-\${plat}.tar.gz`
  const stripClientCmd = options.stripClient
    ? 'rm -rf "$dest/client"; mkdir -p "$dest/client"; printf "<!doctype html><title>t3</title>\\n" > "$dest/client/index.html"; '
    : ""
  const script =
    'arch=$(uname -m); case "$arch" in x86_64|amd64) plat=linux-x64 ;; aarch64|arm64) plat=linux-arm64 ;; *) echo "unsupported arch: $arch" >&2; exit 1 ;; esac; ' +
    'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT; ' +
    `tar="${tarName}"; ` +
    `curl -fsSL "${base}/v${ver}/SHA256SUMS" -o "$tmp/SHA256SUMS"; ` +
    'expected=$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\\*?${tar}$" "$tmp/SHA256SUMS" | head -n1 | cut -d" " -f1); ' +
    '[ -n "$expected" ] || { echo "checksum missing for $tar" >&2; exit 1; }; ' +
    `curl -fsSL "${base}/v${ver}/$tar" -o "$tmp/$tar"; ` +
    'printf "%s  %s\\n" "$expected" "$tmp/$tar" | sha256sum -c -; ' +
    `dest="/opt/t3/runtime/versions/${ver}"; ` +
    'rm -rf "$dest"; mkdir -p "$dest"; ' +
    'tar -xzf "$tmp/$tar" -C "$dest" --strip-components=1; ' +
    stripClientCmd +
    `printf "%s\\n" "${ver}" > "$dest/.install-complete"; ` +
    '"$dest/t3" --version; ' +
    'mkdir -p /opt/t3/template "$tmp/tpl"; ' +
    'T3CODE_NO_BROWSER=1 "$dest/t3" auth session list --base-dir "$tmp/tpl" >/dev/null; ' +
    'command -v sqlite3 >/dev/null 2>&1 && sqlite3 "$tmp/tpl/userdata/statev2.sqlite" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true; ' +
    `cp "$tmp/tpl/userdata/statev2.sqlite" "/opt/t3/template/statev2-${ver}.sqlite"; ` +
    `chmod 644 "/opt/t3/template/statev2-${ver}.sqlite"; ` +
    "chmod -R a+rX /opt/t3"

  return {
    id: "t3-runtime",
    order: 87,
    commands: [`RUN bash -euo pipefail -c '${script}'`],
  }
}

export const t3Runtime = (
  options: T3RuntimeOptions = {},
  overrides: T3RuntimeOverrides = {},
): SandboxPlugin => {
  const stripClient = options.stripClient ?? true
  const prestart = options.prestart ?? true
  const releaseBaseUrl = normalizeReleaseBaseUrl(
    options.releaseBaseUrl ?? process.env.T3CODE_RELEASE_BASE_URL ?? DEFAULT_RELEASE_BASE_URL,
  )
  let version: string | undefined
  const pinned = () =>
    (version ??= normalizeVersion(
      (options.version ?? "auto") === "auto"
        ? (overrides.desktopVersion ?? desktopVersion)()
        : options.version!,
    ))

  return {
    id: "t3-runtime",
    kind: "tool",
    requires: [],
    needs: ["ssh"],
    image: () => {
      const ver = pinned()
      return ver ? [buildT3RuntimeImageStep({ version: ver, stripClient, releaseBaseUrl })] : []
    },
    guest: () => {
      const ver = pinned()
      return {
        env: {
          ...(ver ? { SBX_T3_RUNTIME_VERSION: ver } : {}),
          SBX_T3_RUNTIME_PRESTART: prestart ? "1" : "0",
        },
        files: [
          { path: "/run/sbx/t3-runtime/launch.py", content: launchPy, mode: "755" },
          // `zz-` runs after agent/github person.d steps so provider settings and tokens are in env/settings.
          { path: "/run/sbx/person.d/zz-t3-runtime.sh", content: person },
        ],
        steps: [{ kind: "stop", order: 10, name: "t3-runtime", script: stop }],
      }
    },
  }
}
