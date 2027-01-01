/**
 * Tests for read-only volumes, `volumes.subPath` split, S3 allowlist, Docker bind args,
 * Nitro `.rafs` resolution, and `dataset push` validation.
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import { checkS3Allow, parseS3MountFlag, parseS3Uri, parseVolumeFlag, pushDatasetLocal, resolveRafsPackCommand } from "../src/core/mounts.ts"
import type { CoreSettings } from "../src/core/plugin.ts"
import { Store } from "../src/core/state.ts"
import { cache } from "../src/plugins/cache/index.ts"
import { s3BindArgs } from "../src/providers/docker/index.ts"
import { resolveNitroRafsKey } from "../src/providers/nitro/cluster.ts"
import { ALL_CAPABILITIES, fakeProvider } from "./fake-provider.ts"

const run = <A, E>(eff: Effect.Effect<A, E>) => Effect.runPromise(eff)

const SETTINGS: CoreSettings = {
  cpu: 2,
  memoryMiB: 4096,
  timeoutHours: 24,
  idleMinutes: 30,
  keepSnapshots: 2,
  git: { name: "Test User", email: "test@example.com" },
  welcome: { enabled: true, prompt: "hi" },
  repos: [],
  repoPanes: {},
  image: [],
  ports: [],
  preview: {},
}

const mkProfile = (
  name: string,
  provider: ReturnType<typeof fakeProvider>,
  dir: string,
  opts: Partial<ProfileConfig> = {},
): ProfileConfig => ({
  name,
  base: name,
  source: "test",
  shared: false,
  dir,
  provider: provider.definition,
  plugins: opts.plugins ?? [],
  settings: opts.settings ?? SETTINGS,
  ...opts,
})

describe("volume & S3 mounts", () => {
  test("parses s3 URIs, --volume, and --s3-mount flags", () => {
    expect(parseS3Uri("s3://acme-data/evals/v1")).toEqual({ bucket: "acme-data", prefix: "evals/v1" })
    expect(parseS3Uri("s3://acme-data/evals/v1.rafs")).toEqual({
      bucket: "acme-data",
      key: "evals/v1.rafs",
      prefix: "evals/v1.rafs",
    })
    expect(() => parseS3Uri("https://acme-data/foo")).toThrow(/s3:\/\//)
    expect(() => parseS3Uri("s3://acme-data/../secret")).toThrow(/\.\./)

    expect(parseVolumeFlag("models:/mnt/models:ro")).toEqual({ name: "models", mountPath: "/mnt/models", readOnly: true })
    expect(parseVolumeFlag("cache:/mnt/c:rw:subPath=users/ada")).toEqual({ name: "cache", mountPath: "/mnt/c", subPath: "users/ada" })
    expect(() => parseVolumeFlag("bad:/mnt/../x")).toThrow(/absolute path/)

    expect(parseS3MountFlag("s3://acme-data/ds:/mnt/ds:ro:format=rafs")).toEqual({
      bucket: "acme-data",
      prefix: "ds",
      mountPath: "/mnt/ds",
      readOnly: true,
      format: "rafs",
    })
  })

  test("enforces [mounts] s3_allow locally and requires allowlist when served", () => {
    const m = { bucket: "acme-data", prefix: "evals/run1", mountPath: "/data", readOnly: true }
    expect(() => checkS3Allow(m, [], false, "dev")).not.toThrow()
    expect(() => checkS3Allow(m, [], true, "team")).toThrow(/no \[mounts\] s3_allow/)
    expect(() => checkS3Allow(m, ["acme-data"], true, "team")).not.toThrow()
    expect(() => checkS3Allow(m, ["acme-data/evals"], true, "team")).not.toThrow()
    expect(() => checkS3Allow(m, ["acme-data/other"], true, "team")).toThrow(/not permitted/)
    expect(() => checkS3Allow(m, ["other-bucket"], false, "dev")).toThrow(/not permitted/)
  })

  test("splits volumes and volumes.subPath capabilities and forwards mounts in engine", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-mnt-"))
    try {
      // Provider with "volumes" + "mounts.s3" but NOT "volumes.subPath" (like Modal)
      const modalLike = fakeProvider({ capabilities: ALL_CAPABILITIES.filter((c) => c !== "volumes.subPath") })
      const store = new Store(":memory:")
      const engine = await run(
        makeEngine(mkProfile("m", modalLike, dir, { settings: { ...SETTINGS, s3Allow: ["acme-data"] } }), store).pipe(
          Effect.provide(modalLike.layer),
        ),
      )

      await run(
        engine.up("m1", {
          volumes: [{ name: "weights", mountPath: "/mnt/weights", readOnly: true }],
          s3Mounts: [{ bucket: "acme-data", prefix: "evals", mountPath: "/mnt/evals", readOnly: true }],
          open: false,
        }),
      )
      expect(modalLike.requests[0]!.spec.volumes).toEqual([{ name: "weights", mountPath: "/mnt/weights", readOnly: true }])
      expect(modalLike.requests[0]!.spec.s3Mounts).toEqual([{ bucket: "acme-data", prefix: "evals", mountPath: "/mnt/evals", readOnly: true }])

      // Rejects subPath without volumes.subPath
      await expect(
        run(engine.plan("m2", { volumes: [{ name: "w", mountPath: "/mnt/w", subPath: "u/a" }] })),
      ).rejects.toThrow(/volumes\.subPath/)

      // Cache plugin requires volumes.subPath
      await expect(
        run(makeEngine(mkProfile("mc", modalLike, dir, { plugins: [cache()] }), store).pipe(Effect.provide(modalLike.layer))),
      ).rejects.toThrow(/volumes\.subPath/)

      // Disallowed bucket rejected
      await expect(
        run(engine.plan("m3", { s3Mounts: [{ bucket: "other-bucket", mountPath: "/mnt/x", readOnly: true }] })),
      ).rejects.toThrow(/not permitted/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("resolves Nitro .rafs keys, formats Docker bind args, and validates pushDatasetLocal", async () => {
    expect(await resolveNitroRafsKey({ bucket: "b", key: "custom/a.rafs", mountPath: "/d", readOnly: true }, async () => false)).toBe("custom/a.rafs")
    expect(await resolveNitroRafsKey({ bucket: "b", prefix: "dir/ds.rafs", mountPath: "/d", readOnly: true }, async () => false)).toBe("dir/ds.rafs")
    expect(await resolveNitroRafsKey({ bucket: "b", prefix: "dir/ds", mountPath: "/d", readOnly: true, format: "raw" }, async () => true)).toBeNull()

    const checked: string[] = []
    expect(
      await resolveNitroRafsKey({ bucket: "b", prefix: "evals/v1", mountPath: "/d", readOnly: true }, async (_b, k) => {
        checked.push(k)
        return k === "evals/v1.rafs"
      }),
    ).toBe("evals/v1.rafs")
    expect(checked).toEqual(["evals/v1/dataset.rafs", "evals/v1.rafs"])

    expect(
      await resolveNitroRafsKey({ bucket: "b", prefix: "missing", mountPath: "/d", readOnly: true }, async () => false),
    ).toBeNull()

    expect(s3BindArgs([{ hostDir: "/tmp/c", mountPath: "/mnt/data", readOnly: true }])).toEqual(["-v", "/tmp/c:/mnt/data:ro"])
    expect(resolveRafsPackCommand("/usr/local/bin/sbx-nfs", "/data", "/tmp/out.rafs")).toEqual([
      "pack", "--src", "/data", "-o", "/tmp/out.rafs", "--compressor", "zstd",
    ])
    expect(resolveRafsPackCommand("/usr/local/bin/nydus-image", "/data", "/tmp/out.rafs")).toEqual([
      "create", "--type", "tar-rafs", "--fs-version", "6", "--compressor", "zstd", "--blob-inline-meta", "--blob", "/tmp/out.rafs", "/data",
    ])

    const dir = mkdtempSync(join(tmpdir(), "sbx-push-"))
    try {
      await expect(pushDatasetLocal(join(dir, "nope"), "s3://acme-data/ds")).rejects.toThrow(/does not exist/)
      await expect(pushDatasetLocal(dir, "gs://acme-data/ds")).rejects.toThrow(/s3:\/\/ or modal-volume:\/\//)
      await expect(pushDatasetLocal(dir, "modal-volume://vol/ds", { format: "rafs" })).rejects.toThrow(/do not use --format rafs/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
