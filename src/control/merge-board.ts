/**
 * A person's part of a profile's board, given to the person they were merged into (`sbx team
 * merge`): the channel scopes they made, so that they may still see and change them under their
 * new name.
 *
 * What sbx keeps of a board is its scopes (`sbx-scopes.json` next to the board's own file). A scope
 * says who made it (`user:sbx:user:<person>`, or `sandbox:<name>`) and which sandboxes are its
 * members, by sandbox name: only the maker names a person. Who may read a scope otherwise follows
 * the sandboxes' makers, which the merge changes in the sandboxes' own records.
 *
 * The board's own file (@vercel/board's SQLite) is its history as it was written, with each message
 * by the actor that wrote it: it is left as it is, and the report says what stays there.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { boardDirOf, boardPrincipalOf, boardScopeMakerOf, boardScopesPath } from "./board-host.ts"

export interface BoardMergeInput {
  readonly profile: string
  /** Where the control plane keeps its boards; as `sbx serve` has it when left out (SBX_BOARD_DIR, else `<state>/board`). */
  readonly dir?: string
  readonly from: string
  readonly to: string
  /** Say what would change, and change nothing. */
  readonly dryRun: boolean
}

export interface BoardMergeReport {
  readonly profile: string
  /** How many channel scopes `from` made that are now `to`'s (with dryRun: would be). */
  readonly scopes: number
  /** What stays under `from`'s actor, and why. */
  readonly left: ReadonlyArray<string>
}

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/** The profile's board, given from one person to another; null when the profile has no board here. */
export const mergeBoardPerson = (input: BoardMergeInput): BoardMergeReport | null => {
  const dir = join(boardDirOf(input.dir), input.profile)
  if (!existsSync(dir)) return null
  const from = boardScopeMakerOf(input.from)
  const to = boardScopeMakerOf(input.to)
  const left: string[] = []
  let scopes = 0
  const path = boardScopesPath(boardDirOf(input.dir), input.profile)
  if (from !== to && existsSync(path)) {
    let raw: unknown
    try {
      raw = JSON.parse(readFileSync(path, "utf8"))
    } catch (cause) {
      raw = undefined
      left.push(`the board's channel scopes (${path}) can't be read (${cause instanceof Error ? cause.message : String(cause)}): left as they are`)
    }
    if (raw !== undefined) {
      const rows = isTable(raw) && Array.isArray(raw.scopes) ? raw.scopes : []
      // Each scope as it is, with only who made it changed: what this does not know stays.
      const next = rows.map((row) => {
        if (!isTable(row) || typeof row.createdBy !== "string" || row.createdBy.toLowerCase() !== from) return row
        scopes++
        return { ...row, createdBy: to }
      })
      if (scopes && !input.dryRun) {
        // Written whole in place of the old file, as the control plane writes it: one that reads it
        // meanwhile finds the old or the new, never half of one. The control plane reads it again
        // once it sees a new file there.
        mkdirSync(dirname(path), { recursive: true })
        const tmp = `${path}.${process.pid}.${Date.now()}.merge.tmp`
        writeFileSync(tmp, `${JSON.stringify({ ...(isTable(raw) ? raw : {}), scopes: next }, null, 2)}\n`, { mode: 0o600 })
        renameSync(tmp, path)
      }
    }
  }
  // The board's own file: its history, as written.
  const hasBoard = readdirSync(dir).some((file) => file.endsWith(".db"))
  if (hasBoard && boardPrincipalOf(input.from) !== boardPrincipalOf(input.to)) {
    const actor = boardPrincipalOf(input.from)
    left.push(`what ${input.from} wrote on the board (messages, reactions, tasks) stays by ${actor}, as written`)
    left.push(`${input.from}'s inbox, read marks and followed threads on the board stay with ${actor}: ${input.to} starts with their own`)
    left.push(`a task kept for one of ${input.from}'s sandboxes (${actor}+<sandbox>) can be claimed only by that actor; once the sandbox is ${input.to}'s, give it to ${boardPrincipalOf(input.to)}+<sandbox> again`)
  }
  return { profile: input.profile, scopes, left }
}
