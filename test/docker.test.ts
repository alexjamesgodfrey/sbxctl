/**
 * What local Docker says about its containers, over a stand-in for its CLI: a container that is
 * gone is told from a Docker that can't be asked, which exits with the same code.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import { SandboxProvider, type SandboxProviderShape } from "../src/core/provider.ts"
import { dockerLocal } from "../src/providers/docker/index.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-docker-test-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const answering = async (script: string): Promise<SandboxProviderShape> => {
  const cli = join(mkdtempSync(join(TMP, "cli-")), "docker")
  writeFileSync(cli, `#!/usr/bin/env bash\n${script}\n`)
  chmodSync(cli, 0o755)
  return Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(dockerLocal({ command: cli }).layer)))
}
const run = <A>(effect: Effect.Effect<A, unknown>) => Effect.runPromise(effect)

describe("whether a container runs", () => {
  test("a container that is not there, or stopped, does not; one that runs does", async () => {
    const gone = await answering("echo 'error: no such object: c1' >&2; exit 1")
    expect(await run(gone.find("c1"))).toBeNull()
    expect(await run(gone.exitSnapshot("c1", { waitSeconds: 0 }))).toEqual({ none: "the container is gone" })
    expect(await run((await answering("echo false")).find("c1"))).toBeNull()
    expect((await run((await answering("echo true")).find("c1")))?.id).toBe("c1")
  })

  test("a Docker that can't be reached is a failure, and not a container that is gone", async () => {
    const down = await answering("echo 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?' >&2; exit 1")
    for (const asked of [down.find("c1"), down.exitSnapshot("c1", { waitSeconds: 0 }), down.listRunning!]) {
      expect((await run(Effect.flip(asked as Effect.Effect<unknown, Error>))).message).toContain("Cannot connect to the Docker daemon")
    }
  })

  test("all that run are asked for at once", async () => {
    const two = await answering(`[ "$*" = "ps --quiet --no-trunc" ] && printf 'c1\\nc2\\n'`)
    expect([...(await run(two.listRunning!))]).toEqual(["c1", "c2"])
    expect([...(await run((await answering("true")).listRunning!))]).toEqual([])
  })
})
