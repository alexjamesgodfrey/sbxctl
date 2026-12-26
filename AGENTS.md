# Working on sbxctl

For whoever changes this repo, person or coding agent.

```sh
bun install
bun run test           # everything, four files at a time; needs nothing but Bun
bun run test --changed # while you work: only the test files your changes reach
bunx tsc --noEmit      # types
bun src/cli.ts ...     # this checkout, in place of `sbx`
```

Run everything once, when the change is done, and keep what it prints in a file: `bun run test >
/tmp/<name> 2>&1`, then search that. Plain `bun test` is one file after another, several times slower.

`SBX_CONFIG_DIR` and `SBX_STATE_DIR` point it at another configuration and state than the real
ones. If `sbx` on this machine was installed with `bun link`, it **is** this checkout: work in a
git worktree, or a half-made change is what every `sbx` on the machine runs.

README.md says what sbxctl does, docs/plugins.md how to extend it, TESTING.md how to try it for
real. Write in the plain words those use.

## sbxctl is driven by agents as much as by people

A person uses `sbx` and `sbx tui`; a coding agent uses `sbx` with `--json`, taught by the guide
that ships in it (`sbx skill show`, from `src/skill/`). Both must be able to do everything. What
keeps that true is below, and `test/agent-native.test.ts` fails when one of these is skipped.

1. **A command starts as a row in `src/commands.ts`.** The help, `sbx commands --json` and the
   tests come from that table. Then handle it in `src/cli-main.ts`.
2. **A command that reads something prints it as JSON with `--json`:** one document on stdout,
   nothing else there. One that changes something should print what it did the same way. What a
   person reads while it works goes to stderr (`say`). A failure is `sbx: <why, and what to run
   instead>` on stderr and exit 1; an option that does not exist is refused (exit 2), never
   passed over. Parse arguments strictly (`values({...})`, `parseArgs` with `strict: true`).
3. **Nothing prompts.** A command that needs an answer takes it as an option or on stdin, or
   fails and says which. Only `sbx tui` and `sbx config setup` are interactive, and like the TUI,
   `config setup` (`src/config-setup.ts`) only runs other `sbx` commands with the answers.
4. **The TUI adds nothing of its own.** An action there is an `sbx` command
   (`src/tui/actions.ts`), and what it shows is read through a command with `--json` or through
   the same function that command prints (`src/core/report.ts`, `src/core/inspect.ts`).
5. **A setting gets a line in `src/core/settings.ts`** saying what it is for. That line is what
   `sbx profile settings --json`, `sbx config check` and the guide's reference are made from.
6. **The guide says it.** `src/skill/guide.md` is what an agent reads first, and it is kept short
   enough to read whole: a new command gets a line in its index, and its every option and its
   `--json` go in `src/skill/commands.md` (with the TUI's keys and the plugins' commands). A task
   that is not everyday goes in the topic it belongs to (`profiles.md`, `schedules.md`,
   `webhooks.md`, `images.md`), which the guide's "Topics" table names. `src/skill/config.md` is the reference
   for the configuration; its table of settings is generated. Say there what an agent must not do
   by itself as well as what it can. An agent's shell tool cuts a long output and shows only its
   start, so the guide stays under 25,000 characters, and a topic longer than `READABLE` (24,000,
   `src/skill/index.ts`) prints what is in it: `sbx skill show TOPIC WORDS` prints the parts with
   those words, `--all` everything. A part is found by its heading or its row, so name things there.
7. **What is installed into agents is only a stub** (`src/skill/install.ts`) that points at
   `sbx skill show`. Keep the guide out of it, so that updating sbxctl updates what agents know.
   When the stub's own text has to change, raise `STUB_VERSION`.
8. **What `sbx serve` answers is one list of operations** (`src/control/api`). Each operation is
   an HTTP route (when it has one of its own), an MCP tool and a code-mode function at once (`/mcp`,
   `src/control/mcp`), made from its name, its input and output JSON Schema and what it does to
   the world (read, change, destroy). A command in the table is one by itself (say what its
   `--json` prints in `src/control/api/command-docs.ts`), and so is a plugin's command with
   `remote: true`. A new route of the control plane is a new operation, never a `path ===` in
   `server.ts`: `bun run lint` refuses a route written by hand unless it is a way in that carries
   what an operation can't (a WebSocket, a browser's page, the board as it serves itself), named
   in `TRANSPORT_ROUTES` with the reason. An operation's output schema is never closed, and every
   field of its input says what it is for, since a model reads those to call it. One that lists
   says so (`list`): over MCP it answers in pages, `limit`, `cursor` and `filter` in and `nextCursor`
   out, as every list there does (`src/control/mcp/answers.ts`).
9. **Only `sbx skill setup` installs it, and only a person asks for that.** No other command, no
   plugin and no install script writes into a coding agent's configuration; `sbx doctor` reads
   whether the skill is there and says so, no more. The guide tells agents the same.

10. **No organization that uses sbx is named in it**: not in code, commands, the guide, tests or CI.
    What one organization needs lives in its own plugin (loaded from configuration) and its own
    infra repo; tests and examples use neutral names ("acme", example.com). `bun run lint` refuses
    a name listed in `scripts/lint-names.ts`.

## When what agents are told changes, try it with agents

The tests check that the guide names everything. They cannot check that an agent that has only
the guide does the right thing. After a change to `src/skill/`, to a command's output or to an
error message, run the tasks in `test/agent/scenarios.md` with fresh agents in a scratch world
(`test/agent/scratch.sh`; TESTING.md, "With a coding agent"), on a small model as well as a large
one. What an agent got wrong, guessed or could not find is a defect in the guide or in the
command, not in the agent: fix it there, and run the task again.

`test/agent/eval` scores the failures that were seen most in real use, with Claude Code itself: run
it before and after such a change, and add a case when a new failure keeps coming back (its README.md).
