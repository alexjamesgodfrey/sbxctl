/**
 * Pre-sleep T3 thread status reporter, run from `/run/sbx/stop.d/10-t3.sh` right before `t3 serve`
 * stops so the control plane knows each top-level thread's status even when the sandbox sleeps on
 * its own. Best-effort: failures never delay or block sleep.
 */
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { ask, reachable } from "./api.ts"
import { readConfig, type GuestConfig } from "./config.ts"

const DEFAULT_SCRIPT = "/run/sbx/t3/sleep-status.py"
const DEFAULT_DB = "/root/.t3/userdata/statev2.sqlite"

export interface ReportT3SleepStatusDeps {
  readonly config?: () => GuestConfig
  readonly reachable?: typeof reachable
  readonly ask?: typeof ask
  readonly exists?: (path: string) => boolean
  readonly runScript?: (scriptPath: string) => { readonly ok: boolean; readonly stdout: string }
  readonly scriptPath?: string
  readonly dbPath?: string
}

export const reportT3SleepStatus = async (deps: ReportT3SleepStatusDeps = {}): Promise<void> => {
  try {
    const config = (deps.config ?? readConfig)()
    if (!(deps.reachable ?? reachable)(config).ok) return
    const exists = deps.exists ?? existsSync
    const scriptPath = deps.scriptPath ?? DEFAULT_SCRIPT
    const dbPath = deps.dbPath ?? DEFAULT_DB
    if (!exists(scriptPath) || !exists(dbPath)) return
    const ran = (
      deps.runScript ??
      ((path) => {
        const res = spawnSync("python3", [path], { encoding: "utf8", timeout: 5_000 })
        return { ok: res.status === 0, stdout: res.stdout ?? "" }
      })
    )(scriptPath)
    if (!ran.ok || !ran.stdout.trim()) return
    const threads = JSON.parse(ran.stdout) as unknown
    if (!Array.isArray(threads)) return
    await (deps.ask ?? ask)(config, "t3 _sleep-status", [], {}, JSON.stringify({ threads }))
  } catch {
    // Best-effort pre-sleep telemetry: never delay or fail stop.sh.
  }
}
