/**
 * The sandbox's own sbx, as source: every file of src/guest, by its name there. Read as text so
 * the files travel inside the sbx binary too, and written into each sandbox at boot, where the
 * image's Bun runs them (plugins/guest). A file added to src/guest is added here.
 */
const text = async (load: Promise<unknown>) => ((await load) as { default: string }).default

export const guestFiles = async (): Promise<Record<string, string>> => ({
  "main.ts": await text(import("../../guest/main.ts", { with: { type: "text" } })),
  "config.ts": await text(import("../../guest/config.ts", { with: { type: "text" } })),
  "api.ts": await text(import("../../guest/api.ts", { with: { type: "text" } })),
  "daemon.ts": await text(import("../../guest/daemon.ts", { with: { type: "text" } })),
  "s3.ts": await text(import("../../guest/s3.ts", { with: { type: "text" } })),
  "sessions.ts": await text(import("../../guest/sessions.ts", { with: { type: "text" } })),
  "mcp.ts": await text(import("../../guest/mcp.ts", { with: { type: "text" } })),
  "telemetry.ts": await text(import("../../guest/telemetry.ts", { with: { type: "text" } })),
  "t3.ts": await text(import("../../guest/t3.ts", { with: { type: "text" } })),
  "hardware.ts": await text(import("../../guest/hardware.ts", { with: { type: "text" } })),
  "psp.ts": await text(import("../../guest/psp.ts", { with: { type: "text" } })),
  "board.ts": await text(import("../../guest/board.ts", { with: { type: "text" } })),
})
