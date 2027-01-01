/**
 * Shared validation and privilege/env wrapper helpers for `exec` and `file.*` operations.
 *
 * Keeps `env` values and `user` names out of shell interpolation across providers without native
 * `user` / `env` argv flags.
 */
import { SbxError } from "./provider.ts"

export const EXEC_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
export const EXEC_USER_SEG_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/

export interface ExecExtras {
  readonly env?: Readonly<Record<string, string>>
  readonly user?: string
  readonly stdin?: string | Uint8Array
}

/** Validate an `env` map for exec: valid POSIX identifier keys, never `SBX_AGENT_*`, no NUL bytes. */
export const validateExecEnv = (env: Readonly<Record<string, string>> | undefined): Record<string, string> | undefined => {
  if (!env) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(env)) {
    if (!EXEC_ENV_KEY_RE.test(k) || k.startsWith("SBX_AGENT_")) {
      throw new SbxError({ message: `invalid env key ${JSON.stringify(k)}: must match [A-Za-z_][A-Za-z0-9_]* and not start with SBX_AGENT_` })
    }
    if (typeof v !== "string" || v.includes("\0")) {
      throw new SbxError({ message: `invalid env value for ${k}: must be a string without NUL bytes` })
    }
    out[k] = v
  }
  return Object.keys(out).length ? out : undefined
}

/** Validate a `user` spec (`user`, `uid`, `user:group`, or `uid:gid`). */
export const validateExecUser = (user: string | undefined): string | undefined => {
  if (user === undefined) return undefined
  const parts = user.split(":")
  if (parts.length < 1 || parts.length > 2 || parts.some((p) => !EXEC_USER_SEG_RE.test(p))) {
    throw new SbxError({ message: `invalid user ${JSON.stringify(user)}: expected user, uid, user:group, or uid:gid` })
  }
  return user
}

/** Parse one `--env KEY=VALUE` CLI flag into `[key, value]`. */
export const parseEnvFlag = (raw: string): readonly [string, string] => {
  const eq = raw.indexOf("=")
  if (eq <= 0) {
    throw new SbxError({ message: `--env expects KEY=VALUE, not ${JSON.stringify(raw)}` })
  }
  const key = raw.slice(0, eq)
  const value = raw.slice(eq + 1)
  validateExecEnv({ [key]: value })
  return [key, value] as const
}

/** Convert string or raw bytes stdin into a `Uint8Array`. */
export const stdinToBytes = (stdin: string | Uint8Array): Uint8Array =>
  typeof stdin === "string" ? new TextEncoder().encode(stdin) : stdin

const PYTHON_EXEC_WRAPPER = [
  "import base64, grp, json, os, pwd, shutil, sys",
  "cfg = json.loads(base64.b64decode(sys.argv[1]).decode('utf-8'))",
  "argv = cfg['argv']",
  "orig_path = os.environ.get('PATH')",
  "env = dict(os.environ)",
  "user = cfg.get('user')",
  "if user:",
  "    parts = user.split(':', 1)",
  "    u_part = parts[0]",
  "    g_part = parts[1] if len(parts) > 1 else None",
  "    pw = None",
  "    try:",
  "        uid = int(u_part)",
  "        try:",
  "            pw = pwd.getpwuid(uid)",
  "        except KeyError:",
  "            pw = None",
  "    except ValueError:",
  "        try:",
  "            pw = pwd.getpwnam(u_part)",
  "        except KeyError:",
  "            sys.stderr.write(f'sbx: unknown user: {u_part}\\n')",
  "            sys.exit(126)",
  "        uid = pw.pw_uid",
  "    if g_part is not None:",
  "        try:",
  "            gid = int(g_part)",
  "        except ValueError:",
  "            try:",
  "                gid = grp.getgrnam(g_part).gr_gid",
  "            except KeyError:",
  "                sys.stderr.write(f'sbx: unknown group: {g_part}\\n')",
  "                sys.exit(126)",
  "    elif pw is not None:",
  "        gid = pw.pw_gid",
  "    else:",
  "        gid = uid",
  "    if uid < 0 or gid < 0:",
  "        sys.stderr.write(f'sbx: invalid negative uid/gid for user {user}\\n')",
  "        sys.exit(126)",
  "    if os.geteuid() == 0:",
  "        if g_part is not None or pw is None:",
  "            os.setgroups([gid])",
  "        else:",
  "            try:",
  "                os.initgroups(pw.pw_name, gid)",
  "            except OSError:",
  "                os.setgroups([gid])",
  "        os.setgid(gid)",
  "        os.setuid(uid)",
  "    elif uid != os.getuid() or (g_part is not None and gid != os.getgid()):",
  "        sys.stderr.write(f'sbx: cannot switch to user {user} without root privileges\\n')",
  "        sys.exit(126)",
  "    if pw is not None:",
  "        env['USER'] = pw.pw_name",
  "        env['LOGNAME'] = pw.pw_name",
  "        env['HOME'] = pw.pw_dir",
  "    else:",
  "        env.pop('USER', None)",
  "        env.pop('LOGNAME', None)",
  "        env['HOME'] = '/'",
  "for k, v in (cfg.get('env') or {}).items():",
  "    env[k] = v",
  "exe = shutil.which(argv[0], path=orig_path) if argv and os.sep not in argv[0] else argv[0]",
  "os.execvpe(exe or argv[0], argv, env)",
].join("\n")

/**
 * Wrap `argv` in a python3 launcher that drops privileges to `user` (resolving `/etc/passwd` and
 * `/etc/group` inside the sandbox) and overlays `env` without shell interpolation.
 */
export const wrapExecArgv = (
  argv: ReadonlyArray<string>,
  opts: { readonly user?: string; readonly env?: Readonly<Record<string, string>> },
): string[] => {
  const user = validateExecUser(opts.user)
  const env = validateExecEnv(opts.env)
  if (!user && !env) return [...argv]
  if (!user && env && argv[0] && !argv[0].startsWith("-") && !argv[0].includes("=")) {
    return ["env", ...Object.entries(env).map(([k, v]) => `${k}=${v}`), ...argv]
  }
  const payload = Buffer.from(JSON.stringify({ argv, ...(user ? { user } : {}), ...(env ? { env } : {}) }), "utf8").toString("base64")
  return ["python3", "-I", "-c", PYTHON_EXEC_WRAPPER, payload]
}

/** Encode a command + optional env/user as a single `bash -c` invocation for shell-only transports (SSH). */
export const wrapExecShell = (
  command: string,
  opts: { readonly user?: string; readonly env?: Readonly<Record<string, string>> },
): string => {
  const user = validateExecUser(opts.user)
  const env = validateExecEnv(opts.env)
  if (!user && !env) return command
  const argv = wrapExecArgv(["bash", "-c", command], { ...(user ? { user } : {}), ...(env ? { env } : {}) })
  const sq = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`
  return `exec ${argv.map(sq).join(" ")}`
}
