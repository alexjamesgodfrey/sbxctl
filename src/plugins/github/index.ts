/**
 * GitHub as you, without a token in the sandbox: the provider replaces the Authorization header
 * on HTTPS requests to GitHub's hosts with a token it holds as a secret. `git` and `gh` work
 * with no credential helper; `GH_TOKEN` inside is a placeholder.
 */
import { self } from "../../core/self.ts"
import type { Finding, WorkspacePlugin } from "../../core/plugin.ts"

export interface GithubOptions {
  /** The provider secret holding GITHUB_TOKEN and GITHUB_BASIC (`sbx secret github`). */
  readonly secret?: string
}

export const github = (options: GithubOptions = {}): WorkspacePlugin => {
  const secret = options.secret ?? "sbx-github"
  return {
    id: "github",
    kind: "credential",
    requires: ["egress.headerInjection", "secrets"],
    doctor: async (ctx): Promise<Finding[]> =>
      (await ctx.provider.hasSecret(secret))
        ? [{ level: "ok", label: "GitHub token" }]
        : [{ level: "fix", label: "GitHub token", fix: `sbx secret github -p ${ctx.profile.name}   (token on stdin, or --from-profile OTHER)` }],
    commands: [
      {
        name: "secret github",
        summary: "store your GitHub token (on stdin, or --from-profile P to copy another profile's)",
        options: { "from-profile": { type: "string", description: "copy the token another profile already has" } },
        run: async (ctx, { values }) => {
          let token: string
          const from = values["from-profile"]
          if (typeof from === "string") {
            const out = await self(["-p", from, "_export-secret", secret])
            if (out.code !== 0) throw new Error(`could not read the token from profile ${from}: ${out.stderr.trim().slice(-300)}`)
            token = (JSON.parse(out.stdout) as Record<string, string>).GITHUB_TOKEN ?? ""
          } else {
            token = (await Bun.stdin.text()).trim()
          }
          if (!token) throw new Error("no token given")
          const user = await fetch("https://api.github.com/user", { headers: { Authorization: `Bearer ${token}`, "User-Agent": "sbxctl" } })
          if (!user.ok) throw new Error(`GitHub rejected the token (HTTP ${user.status}); nothing stored`)
          const login = ((await user.json()) as { login: string }).login
          // git over HTTPS wants Basic user:token; the API and raw content take the token directly.
          await ctx.provider.putSecret(secret, { GITHUB_TOKEN: token, GITHUB_BASIC: Buffer.from(`${login}:${token}`).toString("base64"), GITHUB_LOGIN: login })
          ctx.say(`stored the token of ${login} (scopes: ${user.headers.get("x-oauth-scopes") || "fine-grained"}) as ${ctx.provider.description} secret ${secret}`)
        },
      },
    ],
    sandbox: () => ({
      env: { GH_TOKEN: "sbx-placeholder" },
      egress: [
        { domain: "github.com", secret, headers: { Authorization: "Basic $GITHUB_BASIC" } },
        { domain: "api.github.com", secret, headers: { Authorization: "Bearer $GITHUB_TOKEN" } },
        { domain: "uploads.github.com", secret, headers: { Authorization: "Bearer $GITHUB_TOKEN" } },
        { domain: "raw.githubusercontent.com", secret, headers: { Authorization: "Bearer $GITHUB_TOKEN" } },
      ],
    }),
  }
}
