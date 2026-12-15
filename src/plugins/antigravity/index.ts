/**
 * Google Antigravity as an agent: Google's own client (`agy`), unmodified, installed with
 * Google's install script. T3 runs it over the agent client protocol; in a terminal it is `agy`.
 *
 * It is the one agent sbx gives no credentials, and nothing of it goes through a model proxy:
 * a person signs in to it themselves, inside the sandbox, with their own Google account (in T3:
 * the environment's provider settings; in a terminal: `agy` asks). Both show a Google link and
 * take the code Google's page gives back, so no browser is needed in the sandbox.
 *
 * That login then lives in the sandbox, and in its snapshots. Google's terms let one person use
 * their plan this way and forbid sharing it among several, so sign in only in a sandbox that is
 * yours alone. sbx does not check this: it is left to the person.
 */
import type { SandboxPlugin } from "../../core/plugin.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import postRefresh from "./guest/post-refresh.sh" with { type: "text" }
import mcp from "./guest/mcp.sh" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import sessions from "./guest/sessions.py" with { type: "text" }

/** Google's installer, with a home of its own: it would otherwise add lines to root's shell
 * profile, and leave an installation id behind that every sandbox of the image would share. */
export const INSTALL =
  "h=$(mktemp -d) && curl -fsSL https://antigravity.google/cli/install.sh | HOME=$h bash -s -- --dir /usr/local/bin; rm -rf $h; test -x /usr/local/bin/agy"

export const antigravity = (): SandboxPlugin => ({
  id: "antigravity",
  kind: "harness",
  register: (ctx) => {
    // `agy` at a terminal asks for the sign-in first; the welcome prompt is its first message.
    ctx.registry.sessionSources.push({ harness: "antigravity", command: "python3 /run/sbx/sessions.d/antigravity.py" })
    ctx.registry.agents.push({ id: "antigravity", name: "Antigravity", command: "agy --prompt-interactive", signIn: true })
  },
  image: () => [{ id: "antigravity", order: 48, commands: [`RUN ${INSTALL}`] }],
  guest: () => ({
    files: [
      // For people's own accounts (plugins/ssh).
      { path: "/run/sbx/person.d/antigravity.sh", content: person },
      { path: "/run/sbx/sessions.d/antigravity.py", content: sessions },
      // The registry's MCP servers into one account's ~/.gemini (the boot step and the per-person step run it).
      { path: "/run/sbx/antigravity/mcp.sh", content: mcp, mode: "700" },
    ],
    steps: [
      { kind: "boot", order: 28, name: "antigravity", script: boot },
      { kind: "post", order: 83, name: "antigravity-refresh", script: postRefresh },
      { kind: "off", name: "antigravity", script: off },
      { kind: "activity", name: "antigravity", script: activity },
    ],
  }),
  // sbx cannot sign in for anyone, so a new sandbox says where the person does.
  ready: (ctx) => {
    if (!ctx.sandbox.firstBoot || ctx.sandbox.kind !== "dev") return
    const label = ctx.registry.network?.hostname(ctx.sandbox.name) ?? ctx.sandbox.name
    ctx.say(
      `Antigravity is installed but not signed in. If ${ctx.sandbox.name} is yours alone, sign in with your Google account: ` +
        `in T3 Code, in the provider settings of ${label}; in a terminal there, \`agy\`. Otherwise leave it.`,
    )
  },
})
