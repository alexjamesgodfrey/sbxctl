/**
 * The sandbox's own sbx, as source: every file of src/guest, by its name there. Read as text so
 * the files travel inside the sbx binary too, and written into each sandbox at boot, where the
 * image's Bun runs them (plugins/guest). A file added to src/guest is added here.
 */
const text = async (load: Promise<unknown>) => ((await load) as { default: string }).default

const FILES: Record<string, string> = await (async () => {
  const [mainTs, configTs, apiTs, daemonTs, gitTs, s3Ts, sessionsTs, mcpTs, telemetryTs, hardwareTs, pspTs, boardTs] = await Promise.all([
    text(import("../../guest/main.ts", { with: { type: "text" } })),
    text(import("../../guest/config.ts", { with: { type: "text" } })),
    text(import("../../guest/api.ts", { with: { type: "text" } })),
    text(import("../../guest/daemon.ts", { with: { type: "text" } })),
    text(import("../../guest/git.ts", { with: { type: "text" } })),
    text(import("../../guest/s3.ts", { with: { type: "text" } })),
    text(import("../../guest/sessions.ts", { with: { type: "text" } })),
    text(import("../../guest/mcp.ts", { with: { type: "text" } })),
    text(import("../../guest/telemetry.ts", { with: { type: "text" } })),
    text(import("../../guest/hardware.ts", { with: { type: "text" } })),
    text(import("../../guest/psp.ts", { with: { type: "text" } })),
    text(import("../../guest/board.ts", { with: { type: "text" } })),
  ])
  return {
    "main.ts": mainTs,
    "config.ts": configTs,
    "api.ts": apiTs,
    "daemon.ts": daemonTs,
    "git.ts": gitTs,
    "s3.ts": s3Ts,
    "sessions.ts": sessionsTs,
    "mcp.ts": mcpTs,
    "telemetry.ts": telemetryTs,
    "hardware.ts": hardwareTs,
    "psp.ts": pspTs,
    "board.ts": boardTs,
  }
})()

export const guestFilesSync = (): Record<string, string> => FILES

export const guestFiles = async (): Promise<Record<string, string>> => FILES
