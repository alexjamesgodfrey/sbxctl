/**
 * The Modal cron provider: a Modal app with one function on a schedule, which runs `sbx wake
 * --due` for the profile every minute (modal_app.py). It costs a few seconds of a small
 * container a minute, and nothing between.
 *
 * Modal only takes a scheduled function from its Python client, so setting it up needs the
 * `modal` command on the machine that does it (`pip install modal`, or `uv tool install modal`);
 * sbx itself still talks to Modal without it.
 *
 * What the function signs in with:
 * - `roleArn`: an AWS role it takes with its Modal identity (Modal's OIDC token), for a profile
 *   whose secrets or state are in AWS. The role trusts `subject` below and needs to read the
 *   provider's secret and to read and write the state table, nothing more.
 * - `secret`: a Modal secret whose keys are in its environment, for anything else it needs.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import type { CronJob, CronProvider } from "../core/cron-provider.ts"
import { run } from "../core/host.ts"
import template from "./modal_app.py" with { type: "text" }
import { fitName } from "../core/names.ts"

export interface ModalCronOptions {
  /** The profile it wakes sandboxes of: names the app. */
  readonly profile: string
  /** The Modal app, when it is not "sbx-cron-<profile>". */
  readonly app?: string
  readonly environment: string
  /** The Modal workspace, for people. */
  readonly workspace?: string
  /** The Modal token it is deployed with: the profile's own. */
  readonly token: () => Promise<{ readonly tokenId: string; readonly tokenSecret: string }>
  readonly roleArn?: string
  readonly region?: string
  readonly secret?: string
}

/** How this machine runs Modal's Python client, or null when it has none. */
const modalCommand = async (): Promise<string[] | null> => {
  if ((await run("modal", ["--version"])).code === 0) return ["modal"]
  if ((await run("uvx", ["--version"])).code === 0) return ["uvx", "modal"]
  if ((await run("uv", ["--version"])).code === 0) return ["uv", "tool", "run", "modal"]
  return null
}

const lastLines = (text: string, n = 6) => text.trim().split("\n").slice(-n).join("\n")

export const modalCron = (options: ModalCronOptions): CronProvider => {
  // Modal takes names shorter than 64 characters.
  const app = options.app || fitName(`sbx-cron-${options.profile}`, 63)
  const description = `Modal app ${app} (${options.workspace ? `${options.workspace}/` : ""}${options.environment})`

  const modal = async (args: ReadonlyArray<string>, more: { cwd?: string; onLine?: (line: string) => void; timeoutMs?: number } = {}) => {
    const command = await modalCommand()
    if (!command) throw new Error("the modal command is not on this machine, and Modal takes a scheduled function only from it: `pip install modal` or `uv tool install modal`, then run this again")
    const { tokenId, tokenSecret } = await options.token()
    let buffered = ""
    return run(command[0]!, [...command.slice(1), ...args], {
      env: { MODAL_TOKEN_ID: tokenId, MODAL_TOKEN_SECRET: tokenSecret, MODAL_ENVIRONMENT: options.environment },
      timeoutMs: more.timeoutMs ?? 120_000,
      ...(more.cwd ? { cwd: more.cwd } : {}),
      ...(more.onLine
        ? {
            onStdout: (text) => {
              buffered += text
              const lines = buffered.split("\n")
              buffered = lines.pop()!
              for (const line of lines) if (line.trim()) more.onLine!(line.trimEnd())
            },
          }
        : {}),
    })
  }

  const deployed = async (): Promise<{ id: string; state: string } | null> => {
    const listed = await modal(["app", "list", "--json"])
    if (listed.code !== 0) throw new Error(`could not list the Modal apps: ${lastLines(listed.stderr || listed.stdout, 3)}`)
    const apps = JSON.parse(listed.stdout) as Array<Record<string, string>>
    // Older clients wrote the keys as headings ("Description"), newer ones as names.
    const found = apps.find((one) => (one.description ?? one.Description) === app && !/stopped/i.test(one.state ?? one.State ?? ""))
    return found ? { id: found.app_id ?? found["App ID"] ?? "", state: found.state ?? found.State ?? "" } : null
  }

  return {
    kind: "cron",
    name: "modal",
    description,
    setup: async (job: CronJob, say) => {
      const dir = mkdtempSync(join(tmpdir(), "sbx-cron-"))
      try {
        for (const file of job.files) {
          const path = join(dir, "bundle", file.path)
          mkdirSync(dirname(path), { recursive: true })
          writeFileSync(path, file.content)
        }
        const source = "source" in job.sbxctl ? job.sbxctl : null
        const install = [
          // The AWS CLI: how sbx reads AWS Secrets Manager and signs its DynamoDB requests.
          'curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-$(uname -m).zip" -o /tmp/aws.zip && unzip -q /tmp/aws.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/aws.zip',
          source
            ? `curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash${/^\d+\.\d+\.\d+$/.test(source.bun) ? ` -s bun-v${source.bun}` : ""}`
            : `curl -fsSL https://sbxctl.dev/install | SBX_VERSION=${(job.sbxctl as { version: string }).version} SBX_INSTALL=/opt/sbxctl SBX_NO_MODIFY_PATH=1 SBX_NO_SETUP=1 bash`,
        ]
        const spec = {
          app,
          install,
          ...(source ? { source: source.source } : {}),
          command: [...(source ? ["bun", "/opt/sbxctl/src/cli.ts"] : ["/opt/sbxctl/bin/sbx"]), ...job.args],
          env: job.env,
          secrets: options.secret ? [options.secret] : [],
          ...(options.roleArn ? { role_arn: options.roleArn } : {}),
          ...(options.region ? { region: options.region } : {}),
        }
        writeFileSync(join(dir, "sbx_cron.py"), template.replace("__SBX_JOB__", Buffer.from(JSON.stringify(spec)).toString("base64")))
        // The first time builds its image, which takes a few minutes.
        const done = await modal(["deploy", "sbx_cron.py"], { cwd: dir, onLine: say, timeoutMs: 30 * 60_000 })
        if (done.code !== 0) throw new Error(`modal deploy failed:\n${lastLines(`${done.stdout}\n${done.stderr}`, 12)}`)
        return { said: `${description} runs \`sbx ${job.args.join(" ")}\` every minute` }
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
    status: async () => {
      const found = await deployed()
      return found ? { deployed: true, said: `${description} is ${found.state || "deployed"}` } : { deployed: false, said: `${description} is not set up: \`sbx cron setup\`` }
    },
    identity: async () => {
      if (!options.roleArn) return undefined
      const { ModalClient } = await import("modal")
      const client = new ModalClient({ ...(await options.token()), environment: options.environment })
      try {
        const info = await client.cpClient.tokenInfoGet({})
        return { role: options.roleArn, issuer: "oidc.modal.com", audience: "oidc.modal.com", subject: modalCronSubject(info.workspaceId, options.environment, app) }
      } finally {
        client.close()
      }
    },
    remove: async () => {
      const found = await deployed()
      if (!found) return { removed: false, said: `${description} was not set up` }
      const stopped = await modal(["app", "stop", app])
      if (stopped.code !== 0) throw new Error(`could not stop it: ${lastLines(stopped.stderr || stopped.stdout, 3)}`)
      return { removed: true, said: `stopped ${description}: nothing wakes its sandboxes on a schedule any more. Their schedules are kept` }
    },
  }
}

/**
 * Who the function is to AWS: what a role it takes has to trust. Modal's token names the
 * workspace by its id, which only Modal knows; `workspaceId` is asked of it.
 */
export const modalCronSubject = (workspaceId: string, environment: string, app: string) =>
  `modal:workspace_id:${workspaceId}:environment_name:${environment}:app_name:${app}:function_name:tick:container_id:*`
