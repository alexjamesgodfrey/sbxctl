/**
 * What an operation is run with: the server it runs in (server.ts makes this from its own pieces,
 * so that an operation and the route it replaced do the same thing), and who asked.
 *
 * Who asked is said in one of two ways. A REST request carries its sign-in on each request, and
 * the profile it names decides whether that sign-in counts (`request`). An MCP request carries the
 * control plane's own token, which says who the person is (`identity`), and each profile they act
 * in lets them in or not by their email, as it would their sign-in.
 */
import type { Identity } from "../../core/auth.ts"
import type { OpContext } from "./operation.ts"

/** What one sbx command printed, and how it ended. */
export interface CommandDone {
  readonly exit: number
  readonly stdout: string
  readonly stderr: string
  /** What it printed on stdout, read as JSON; null when that was not one document. */
  readonly document: unknown
}

export interface Kit {
  readonly profileRuns: (ctx: OpContext, action: import("../profile-runs.ts").RunAction, input: Record<string, unknown>) => Promise<unknown>
  /** Every profile this control plane serves, the default first. */
  readonly profiles: () => ReadonlyArray<string>
  /** Whether anyone signs in here (a control plane for a team), or it is a machine's own on loopback. */
  readonly signsIn: () => boolean
  /**
   * One sbx command (the words after `sbx`), run as whoever asked, in `profile` (the default
   * without one), to its end. Refused (OpError) when it is not one a control plane runs for them.
   */
  readonly command: (ctx: OpContext, profile: string | undefined, argv: ReadonlyArray<string>, stdin?: string) => Promise<CommandDone>
  /** The person as the profile sees them: who, and whether an admin. */
  readonly me: (ctx: OpContext, profile: string | undefined) => Promise<{ person: string; email: string | null; admin: boolean; signedIn: boolean }>
  /** What this control plane is: its version, profiles, and how people sign in. */
  readonly about: () => Record<string, unknown> | Promise<Record<string, unknown>>
  /** The profiles as a person's machine uses them, with their own settings in (`sbx login`). */
  readonly config: (ctx: OpContext, profile: string | undefined) => Promise<Record<string, unknown>>
  /** Every command, with the ones the profile's plugins add. */
  readonly commands: (ctx: OpContext, profile: string | undefined) => Promise<Record<string, unknown>>
  /** A provider secret: kept, looked for or taken away. */
  readonly secret: (ctx: OpContext, profile: string | undefined, body: Record<string, unknown>) => Promise<Record<string, unknown>>
  /** A way in to a port of a running sandbox. */
  readonly connect: (ctx: OpContext, profile: string | undefined, body: Record<string, unknown>) => Promise<Record<string, unknown>>
  /** The latest telemetry of the profile's sandboxes; one sandbox's, with history; taken away. */
  readonly telemetry: {
    readonly list: (ctx: OpContext, profile: string | undefined, filter: Record<string, unknown>) => Promise<Record<string, unknown>>
    readonly agents: (ctx: OpContext, profile: string | undefined, filter: Record<string, unknown>) => Promise<Record<string, unknown>>
    readonly sandbox: (ctx: OpContext, profile: string | undefined, sandbox: string, options: Record<string, unknown>) => Promise<Record<string, unknown>>
    readonly remove: (ctx: OpContext, profile: string | undefined, sandbox: string) => Promise<Record<string, unknown>>
  }
  /** The dashboard's view: every sandbox the person may see, with history. */
  readonly dashboard: {
    readonly sandboxes: (ctx: OpContext, search: URLSearchParams) => Promise<Record<string, unknown>>
    readonly sandbox: (ctx: OpContext, id: string) => Promise<Record<string, unknown>>
    readonly history: (ctx: OpContext, search: URLSearchParams) => Promise<Record<string, unknown>>
  }
  /** One request of a profile's board, as the person: its status and what it answered. */
  readonly board: (ctx: OpContext, profile: string | undefined, method: string, path: string, query: Record<string, unknown>, body: unknown) => Promise<{ status: number; body: unknown }>
  /** The boards the person may use, by profile. */
  readonly boards: (ctx: OpContext, profile: string | undefined, origin: string) => Promise<Record<string, unknown>>
}

/** Who asked, as an operation's context carries it. */
export type Asked = { readonly request: Request; readonly identity?: undefined } | { readonly identity: Identity | null; readonly request?: Request }
