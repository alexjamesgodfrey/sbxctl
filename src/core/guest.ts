/**
 * The guest bundle: everything uploaded to /run/sbx for one boot. It is the runner, the stop
 * script, the boot environment, and the files and steps the plugins contribute.
 */
import { gzipSync } from "node:zlib"
import type { GitCloneMode, GuestContribution } from "./plugin.ts"
import { sq } from "./host.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import runner from "./guest/runner.sh" with { type: "text" }
import sleep from "./guest/sleep.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }

export interface GuestBundle {
  /** path -> content and mode */
  readonly files: ReadonlyMap<string, { readonly content: string; readonly mode: string }>
  /** The settings steps see (without the one-shot secrets). */
  readonly env: Readonly<Record<string, string>>
  readonly secretNames: ReadonlyArray<string>
}

const UNORDERED = new Set(["off", "activity"])
const stepPath = (step: { kind: string; order?: number; name: string }) =>
  UNORDERED.has(step.kind) ? `/run/sbx/${step.kind}.d/${step.name}.sh` : `/run/sbx/${step.kind}.d/${String(step.order ?? 50).padStart(2, "0")}-${step.name}.sh`

export const assemble = (coreEnv: Readonly<Record<string, string>>, contributions: ReadonlyArray<{ plugin: string; guest: GuestContribution }>): GuestBundle => {
  const files = new Map<string, { content: string; mode: string }>()
  const env: Record<string, string> = { ...coreEnv }
  const secrets: Record<string, string> = {}
  const RESERVED = new Set(["/run/sbx/boot.sh", "/run/sbx/stop.sh", "/run/sbx/sleep.sh", "/run/sbx/activity.sh", "/run/sbx/env"])
  const put = (plugin: string, path: string, content: string, mode: string) => {
    if (plugin !== "core" && RESERVED.has(path)) throw new Error(`${plugin}: ${path} belongs to sbxctl itself`)
    if (files.has(path)) throw new Error(`${plugin}: ${path} is already provided by another plugin`)
    files.set(path, { content, mode })
  }
  put("core", "/run/sbx/boot.sh", runner, "700")
  put("core", "/run/sbx/stop.sh", stop, "700")
  put("core", "/run/sbx/sleep.sh", sleep, "700")
  put("core", "/run/sbx/activity.sh", activity, "700")
  for (const { plugin, guest } of contributions) {
    Object.assign(env, guest.env)
    for (const [name, value] of Object.entries(guest.secretEnv ?? {})) {
      if (name.startsWith("SBX_")) throw new Error(`${plugin}: one-shot value ${name} must not be named SBX_* (those are kept in the snapshot)`)
      secrets[name] = value
    }
    for (const file of guest.files ?? []) put(plugin, file.path, file.content, file.mode ?? "600")
    for (const step of guest.steps ?? []) {
      // The runner orders steps by their two-digit prefix.
      if (!UNORDERED.has(step.kind) && step.order !== undefined && !(Number.isInteger(step.order) && step.order >= 0 && step.order <= 99)) {
        throw new Error(`${plugin}: step ${step.name} has order ${step.order}; orders are whole numbers from 0 to 99`)
      }
      put(plugin, stepPath(step), step.script, "700")
    }
  }
  // The names (only) of the one-shot values, so that steps which pass the environment on (to
  // people's ssh sessions, say) can leave them out.
  if (Object.keys(secrets).length) env.SBX_ONE_SHOT = Object.keys(secrets).join(" ")
  put("core", "/run/sbx/env", Object.entries({ ...env, ...secrets }).map(([k, v]) => `${k}=${sq(v)}\n`).join(""), "600")
  return { files, env, secretNames: Object.keys(secrets) }
}

/**
 * A shell script that writes `files` in one round trip. With `boot`, /run/sbx is cleared first
 * and the flag the instance's main process waits for is created last.
 */
export const uploadScript = (files: ReadonlyMap<string, { content: string; mode: string }>, boot?: { flag: string }) => {
  const lines = ["set -e", "umask 077"]
  if (boot) lines.push("rm -rf /run/sbx/* 2>/dev/null || true", "mkdir -p /run/sbx")
  for (const [path, { content, mode }] of files) {
    lines.push(
      `mkdir -p ${sq(path.slice(0, path.lastIndexOf("/")) || "/")}`,
      `base64 -d > ${sq(path)} <<'SBX_B64'`,
      Buffer.from(content).toString("base64"),
      "SBX_B64",
      `chmod ${mode} ${sq(path)}`,
    )
  }
  if (boot) lines.push(`touch ${sq(boot.flag)}`)
  return lines.join("\n") + "\n"
}

/** Encode `files` into a gzip+base64 payload for `bootFromStdin` and `uploadCompact`. */
export const encodeCompactPayload = (files: ReadonlyMap<string, { readonly content: string; readonly mode: string }>) => {
  const payload = [...files.entries()]
    .map(([path, { content, mode }]) => `${path}\0${mode}\0${Buffer.from(content).toString("base64")}`)
    .join("\n")
  return gzipSync(Buffer.from(payload, "utf8")).toString("base64")
}

/** Shell lines that unpack a payload of `encodeCompactPayload`. */
export const unpackCompact = (payload: string): string[] => [
  "python3 -c 'import sys,gzip,base64,os",
  'data=gzip.decompress(base64.b64decode(sys.stdin.read())).split(b"\\n")',
  "for line in data:",
  " if not line: continue",
  ' p,m,b=line.split(b"\\x00",2)',
  " path=p.decode()",
  ' d=os.path.dirname(path) or "/"',
  " os.makedirs(d,0o700,exist_ok=True)",
  ' with open(path,"wb") as f: f.write(base64.b64decode(b))',
  " os.chmod(path,int(m.decode(),8))",
  "' <<'SBX_GZ'",
  payload,
  "SBX_GZ",
]

/** Shell lines that print a boot's states (`S:`) and events (`E:`) as they come, and end the
 * script once it is ready or has failed. */
export const WATCH_BOOT: ReadonlyArray<string> = [
  "set +e",
  "last=''; ev_n=0",
  "i=0",
  'while [ "$i" -lt 9000 ]; do',
  "  if [ -f /run/sbx/events ]; then",
  "    ev_i=0",
  '    while IFS= read -r ev || [ -n "$ev" ]; do',
  '      if [ "$ev_i" -ge "$ev_n" ] && [ -n "$ev" ]; then',
  '        printf \'E:%s\\n\' "$ev"',
  "        ev_n=$((ev_i + 1))",
  "      fi",
  "      ev_i=$((ev_i + 1))",
  "    done < /run/sbx/events",
  "  fi",
  "  if [ -s /run/sbx/t3-pair-url ]; then",
  '    _p=""; { IFS= read -r _p < /run/sbx/t3-pair-url || true; } 2>/dev/null',
  "    rm -f /run/sbx/t3-pair-url",
  '    if [ -n "$_p" ]; then printf \'E:t3:pair-url:%s\\n\' "$_p"; fi',
  "  fi",
  '  s=""; if [ -f /run/sbx/state ]; then { IFS= read -r s < /run/sbx/state || true; } 2>/dev/null; fi',
  '  if [ -n "$s" ] && [ "$s" != "$last" ]; then',
  "    printf 'S:%s\\n' \"$s\"",
  '    last="$s"',
  "  fi",
  '  if [ "$s" = ready ] || [ "${s#failed}" != "$s" ]; then exit 0; fi',
  "  i=$((i + 1))",
  "  sleep 0.01",
  "done",
]

/**
 * A compressed single-process uploader (`gzip` + `python3`) for providers with Python in the
 * base image. Writes the same bundle as `uploadScript` in roughly half the bytes and time.
 */
export const uploadCompact = (files: ReadonlyMap<string, { content: string; mode: string }>, boot?: { flag: string; watch?: boolean }) => {
  const gzB64 = encodeCompactPayload(files)
  const lines = ["set -e", "umask 077"]
  if (boot) lines.push("rm -rf /run/sbx/* 2>/dev/null || true", "mkdir -p /run/sbx")
  lines.push(...unpackCompact(gzB64))
  if (boot) lines.push(`touch ${sq(boot.flag)}`)
  if (boot?.watch) {
    lines.push("printf '__SBX_UPLOADED__\\n'", ...WATCH_BOOT)
  }
  return lines.join("\n") + "\n"
}

/** The instance's main command: wait for the broker to upload the bundle, then run it.
 * The per-boot flag keeps a leftover from an earlier boot from starting things early. */
export const waitThenBoot = (bootId: string) => [
  "bash", "-c",
  `mkdir -p /run/sbx; _w=""; for _p in /opt/t3/runtime/versions/*/t3; do [ -r "$_p" ] && _w="$_p"; done; if [ -z "$_w" ]; then for _p in /root/.t3/runtime/versions/*/t3; do [ -r "$_p" ] && _w="$_p"; done; fi; [ -n "$_w" ] && (python3 -c 'import os,sys,concurrent.futures as cf\np=sys.argv[1]; sz=os.path.getsize(p); fd=os.open(p,os.O_RDONLY); c=4<<20\nwith cf.ThreadPoolExecutor(16) as ex: list(ex.map(lambda o: os.pread(fd,min(c,sz-o),o), range(0,sz,c)))\nos.close(fd)' "$_w" </dev/null >/dev/null 2>&1 &); while [ ! -e /run/sbx/go-${bootId} ]; do sleep 0.01; done; exec bash /run/sbx/boot.sh`,
]

/** Files for `bootFromStdin`, gzip+base64. The contents are compressed as they are: the compact
 * payload has each in base64 first, which makes it half as large again, and on Modal every round
 * trip of it is time (0.4 s of a boot, measured 2026-12-24). */
export const encodeBootPayload = (files: ReadonlyMap<string, { readonly content: string; readonly mode: string }>) => gzipSync(Buffer.from(JSON.stringify([...files].map(([path, { content, mode }]) => [path, mode, content])), "utf8")).toString("base64")

/** The repo a new sandbox clones, for `bootFromStdin` to start on by itself. */
export interface EarlyClone {
  readonly repo: string
  readonly workdir: string
  readonly branch: string | null
  readonly mode: GitCloneMode
}

/** How `git clone` is told each mode. The base plugin's repos step (guest/boot.sh) says the same. */
const CLONE_OPTIONS: Readonly<Record<GitCloneMode, string>> = {
  full: "--depth=1 --single-branch --no-tags",
  thin: "--depth=1 --single-branch --no-tags",
  blobless: "--single-branch --no-tags --filter=blob:none",
}

/**
 * The clone, begun before the boot files have come. On Modal a new instance waits 0.3 to 1 s for
 * them (each has an address of its own, whose first TLS handshake is slow: measured 2026-12-24),
 * and cloning needs nothing of them for a repo anyone may read. It is made apart from /work, and
 * the repos step takes it from there. One that fails, as a private repo's does without its
 * credentials, is as none: the repos step then clones as it always did.
 *
 * Nothing for a URL with a password in it: an instance's command is not a place for one.
 */
export const earlyCloneScript = (clone: EarlyClone): string | null =>
  !/^https:\/\/[^/@\s]+\//.test(clone.repo)
    ? null
    : [
        `[ -e ${sq(`${clone.workdir}/.git`)} ] && exit 0`,
        "umask 022",
        "rm -rf /var/lib/sbx/early-clone; mkdir -p /var/lib/sbx",
        `GIT_TERMINAL_PROMPT=0 git clone ${CLONE_OPTIONS[clone.mode]} ${clone.branch ? `--branch ${sq(clone.branch)} ` : ""}-- ${sq(clone.repo)} /var/lib/sbx/early-clone && touch /run/sbx/early-clone.ok`,
      ].join("\n")

/** PID 1 command for stdin-capable providers: pre-warms T3 binary in parallel with reading the
 * gzip+base64 guest bundle from stdin, dup2s original stdout to SBX_STREAM_FD, redirects logs
 * to /var/log/sbx-boot.log, and execs /run/sbx/boot.sh directly with zero extra exec RPCs. */
export const bootFromStdin = (clone?: EarlyClone) => {
  const early = clone ? earlyCloneScript(clone) : null
  const warmPy =
    "import os,sys,concurrent.futures as cf\ndef warm(p):\n try:\n  sz=os.path.getsize(p);fd=os.open(p,os.O_RDONLY);c=4<<20\n  with cf.ThreadPoolExecutor(4) as ex:list(ex.map(lambda o:os.pread(fd,min(c,sz-o),o),range(0,sz,c)))\n  os.close(fd)\n except OSError:pass\nfor a in sys.argv[1:]:warm(a)"
  const py = [
    "import os,sys,gzip,base64,json,glob,shutil,subprocess,signal",
    "os.umask(0o077)",
    "bins=sorted(glob.glob('/opt/t3/runtime/versions/*/t3')) or sorted(glob.glob('/root/.t3/runtime/versions/*/t3'))",
    "cache=glob.glob('/opt/t3/compile-cache/**/*',recursive=True)",
    "warm_targets=([bins[-1]] if bins else [])+[p for p in cache if os.path.isfile(p)][:16]",
    `warm_targets and subprocess.Popen(['python3','-c',${JSON.stringify(warmPy)},*warm_targets],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True)`,
    "os.makedirs('/run/sbx',0o700,exist_ok=True)",
    "for e in os.listdir('/run/sbx'):\n ep=os.path.join('/run/sbx',e)\n shutil.rmtree(ep,True) if os.path.isdir(ep) else os.unlink(ep)",
    // The lock is the clone's for as long as it runs, however it ends: what waits for it, waits on that.
    ...(early
      ? [
          "import fcntl",
          "lk=os.open('/run/sbx/early-clone.lock',os.O_WRONLY|os.O_CREAT,0o600);fcntl.flock(lk,fcntl.LOCK_EX)",
          "cl=open('/run/sbx/early-clone.log','wb')",
          `subprocess.Popen(['bash','-c',${JSON.stringify(early)}],stdin=subprocess.DEVNULL,stdout=cl,stderr=cl,pass_fds=(lk,),start_new_session=True)`,
          "os.close(lk);cl.close()",
        ]
      : []),
    "signal.alarm(90)",
    "raw=sys.stdin.read()",
    "signal.alarm(0)",
    "if not raw.strip(): sys.exit(1)",
    "for path,m,c in json.loads(gzip.decompress(base64.b64decode(raw))):",
    " os.makedirs(os.path.dirname(path) or '/',0o700,exist_ok=True)",
    " with open(path,'wb') as f: f.write(c.encode('utf-8','surrogatepass'))",
    " os.chmod(path,int(m,8))",
    // The tight umask is for the bundle only. What boots from here (the clone, T3, the agents)
    // gets the usual one back, as with a provider whose main command is a plain shell.
    "os.umask(0o022)",
    "os.makedirs('/var/log',0o755,exist_ok=True)",
    "sys.stdout.flush();sys.stderr.flush()",
    "sfd=os.dup(1);os.set_inheritable(sfd,True)",
    "lfd=os.open('/var/log/sbx-boot.log',os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o644)",
    "os.dup2(lfd,1);os.dup2(lfd,2);os.close(lfd)",
    "os.environ['SBX_STREAM_FD']=str(sfd)",
    "os.execv('/bin/bash',['bash','/run/sbx/boot.sh'])",
  ].join("\n")
  return ["python3", "-c", py]
}
