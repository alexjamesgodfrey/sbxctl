/**
 * What the sandbox's sbx does in the background, as one process started at boot
 * (plugins/guest): what each plugin asked of it, in /run/sbx/guest.d.
 *
 *   telemetry.json  sample hardware and agents' status, report every few seconds (telemetry.ts)
 *   sessions.json   push what is new in the sessions every few minutes (sessions.ts)
 *
 * On SIGTERM (the stop step, before a sleep's snapshot) each says its last: telemetry its final
 * sample, sessions a last push, within a bound so a sleep never waits long on a control plane
 * that does not answer. sbx's own sync at sleep and wake does not depend on this one.
 */
import { appendFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import { startBoardWatcher, type BoardPart } from "./board.ts"
import { paths, readConfig, readPart } from "./config.ts"
import { reachable } from "./api.ts"
import { sessionsPush, type SessionsPart } from "./sessions.ts"
import { startTelemetry, type TelemetryPart } from "./telemetry.ts"

const FINAL_PUSH_MS = 20_000

export const daemon = async (options: { readonly once?: boolean } = {}): Promise<number> => {
  const config = readConfig()
  const where = paths()
  const log = (line: string) => {
    const stamped = `${new Date().toISOString()} ${line}\n`
    try {
      appendFileSync(where.log, stamped)
    } catch {
      process.stderr.write(stamped)
    }
  }
  const telemetryPart = readPart<TelemetryPart>("telemetry")
  const sessionsPart = readPart<SessionsPart>("sessions")
  const boardPart = readPart<BoardPart>("board")
  const pushEvery = sessionsPart && sessionsPart.pushSeconds > 0 && reachable(config).ok ? sessionsPart.pushSeconds : 0

  const push = async (why: string) => {
    try {
      const done = await sessionsPush(log)
      if (done.sent || done.warnings.length) log(`sessions (${why}): stored ${done.sent}, ${done.skipped} unchanged${done.warnings.length ? `; ${done.warnings.join("; ")}` : ""}`)
    } catch (cause) {
      log(`sessions (${why}): ${cause instanceof Error ? cause.message : String(cause)}`)
    }
  }

  if (options.once) {
    const telemetry = telemetryPart ? startTelemetry(config, telemetryPart, log) : undefined
    if (sessionsPart) await push("once")
    await telemetry?.stop()
    return 0
  }

  if (!telemetryPart && !pushEvery && !boardPart) {
    log(`sbx daemon ${config.version} for ${config.sandbox}: nothing to do${sessionsPart && !reachable(config).ok ? ` (sessions: ${(reachable(config) as { why: string }).why})` : ""}`)
    return 0
  }
  // Told to stop before it says it runs: a stop that comes at once is not lost.
  let stopping: Promise<void> | undefined
  let stop: () => Promise<void> = async () => {}
  const stopped = new Promise<void>((resolve) => {
    const onSignal = () => {
      stopping ??= stop().finally(resolve)
    }
    process.on("SIGTERM", onSignal)
    process.on("SIGINT", onSignal)
  })
  mkdirSync(dirname(where.pid), { recursive: true })
  writeFileSync(where.pid, `${process.pid}\n`)
  log(`sbx daemon ${config.version} for ${config.sandbox}: ${[telemetryPart && `telemetry every ${telemetryPart.intervalSeconds}s`, pushEvery && `sessions every ${pushEvery}s`, boardPart && `board watcher (${boardPart.steerTarget ?? "latest"})`].filter(Boolean).join(", ")}`)
  const telemetry = telemetryPart ? startTelemetry(config, telemetryPart, log) : undefined
  const boardWatcher = boardPart ? startBoardWatcher(config, boardPart, log) : undefined

  let pushing: Promise<void> | undefined
  const timer = pushEvery
    ? setInterval(() => {
        pushing ??= push("every few minutes").finally(() => (pushing = undefined))
      }, pushEvery * 1000)
    : setInterval(() => {}, 1 << 30)
  stop = async () => {
    clearInterval(timer)
    const last = Promise.all([telemetry?.stop(), boardWatcher?.stop(), pushEvery ? (pushing ?? push("before sleep")) : undefined])
    await Promise.race([last, Bun.sleep(FINAL_PUSH_MS)])
    rmSync(where.pid, { force: true })
  }
  await stopped
  return 0
}
