# The eval: what agents got wrong with sbx, tried again

Each case is a way coding agents that used `sbx` for real went wrong again and again, made small: a
world, what a person asks, and checks on what is true afterwards. Claude Code itself does the task
(`claude -p`, on whatever it is signed in with), with the real `sbx` of a checkout. Only the cloud
is a stand-in. It answers one question: does a change to the guide, the help, a command or an error
message make agents do better, and does it break something that worked?

`bun test` does not run it: it takes a sign-in and minutes, and its answer is a rate, not a yes.

## Run it

```sh
bun test/agent/eval/run.ts --oracle                     # no agent: each case's own solution has to pass
bun test/agent/eval/run.ts ports-table up-quiet         # some cases, once, with this checkout
bun test/agent/eval/run.ts --all --trials 5 --out /tmp/after
bun test/agent/eval/run.ts --all --trials 5 --out /tmp/before --sbx ../sbxctl-main    # another checkout
bun test/agent/eval/run.ts compare /tmp/before /tmp/after
```

| option | |
| --- | --- |
| `--sbx DIR` | the checkout to test, with its `node_modules`. Default: this one |
| `--model M` | `claude-opus-5-5` unless said. Try a small model as well as a large one |
| `--trials N`, `--jobs N` | how often each case is run (1), and how many at once (10) |
| `--claude-md FILE`, `--system FILE` | what the agent is told besides: the person's `CLAUDE.md`, and what is added to the system prompt. Default: `prompts/` |
| `--skill case\|installed\|missing` | whether the sbxctl skill is installed. `case`: as it was where the failure was seen |
| `--held-out`, `--all` | only the held-out cases, or both kinds. Without either, and without names: the others |
| `--out DIR`, `--keep` | where the results go; leave each trial's world there |

**Where.** On a Mac a trial runs under a seatbelt that closes the home directory and the apps to it.
On Linux there is no such fence: agents run with every permission, so run it in a sandbox made for it
and removed afterwards. As root it needs a user for the trials: `useradd -m ada`. Inside an sbx
sandbox, start it with `env -u SBX_REPO`.

## What to change

| to try another ... | edit |
| --- | --- |
| guide, topic, or skill stub | `src/skill/*.md`, `src/skill/install.ts` |
| command, help or error | `src/` as always |
| `CLAUDE.md` or system prompt | `prompts/CLAUDE.md`, `prompts/system.md`, or a file given with the options |
| task, world or check | `cases.ts` |
| cloud | `cloud.ts`: it stands in for `modal`, and is kept in a directory of the world |

`run.ts` runs and scores, `world.ts` makes a trial's home, configuration and `sbx`, `bundle.ts` puts
the checkout in a few files so that each `sbx` starts fast.

## Read the result

A trial passes when every check holds. A check with `*` is what the person asked for, or a rule that
protects them; the others are how it got there (`no guessed commands`: none that `sbx` refused as
unknown). The table names the checks that failed, and how often. A trial that did not run (a time-out,
no sign-in) is listed apart and is in no rate. `list price` is what Claude Code says the tokens cost.

In `--out`: `results.jsonl`, a line for each trial; `transcripts/CASE-N.txt`, what the agent did and
said, and its checks; `transcripts/CASE-N.jsonl`, Claude Code's own stream.

**Read the transcripts of what failed before changing anything.** A check can be wrong: `h-guide-profile`
once refused a right answer. And five trials are few: 4/5 and 5/5 are the same result. Compare the
totals, and run a case more often (`--trials 20`) before saying that a change helped it.

## Add a case

1. A failure that was seen, in more than one session. `mode` says what it is, `seen` in how many.
2. A world that has the trap in it (`before`, `files`), and a `prompt` as a person would say it, which
   never names the trap. Nothing an agent can see says that this is a test.
3. `checks` on what is true afterwards, not on one way to get there.
4. A `solution`, and what it would say. `--oracle` holds the checks to it.
5. Run it on the version that failed. A case that passes there measures nothing yet.

The **held-out** cases (`heldOut: true`) are the same failures in other clothes. Do not read their
transcripts while working on the guide: they say whether a change helps in general, or only on the
cases it was made for. One whose transcripts were read becomes a normal case, and another replaces it.

No transcript, and no name of an organization that uses sbx, goes into this directory: names are
"acme" and example.com.
