/**
 * A Nitro sleep sends what changed in the Docker directory, not all of it: the real `sbx-nfs`
 * sleeps and wakes against a stand-in for the snapshot proxy and S3 (src/providers/nitro/guest/nfs/src/docker_delta.rs).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { randomBytes } from "node:crypto"
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { ensureSbxNfsBin } from "./helpers/daemon-bin.ts"

const NFS_BIN = process.platform === "linux" ? ensureSbxNfsBin() : null

interface Snapshot {
  readonly upper: string
  readonly docker: string
  readonly digest: string
  readonly mode: string
  readonly said: string
}

describe.skipIf(!NFS_BIN)("the Docker directory at a Nitro sleep", () => {
  const dir = mkdtempSync(join(tmpdir(), "sbx-docker-delta-"))
  const blobs = new Map<string, Uint8Array>()
  let commit = new URLSearchParams()
  let server: ReturnType<typeof Bun.serve>
  let n = 0

  beforeAll(() => {
    server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req): Promise<Response> {
        const url = new URL(req.url)
        if (req.method === "PUT") {
          blobs.set(url.pathname, new Uint8Array(await req.arrayBuffer()))
          return new Response("", { headers: { etag: '"x"' } })
        }
        if (url.pathname === "/health") return new Response("ok")
        if (url.pathname === "/presign/upload/local") {
          const key = `snapshots/${url.searchParams.get("id")}.${url.searchParams.get("part")}`
          return Response.json({ key, cachePutUrl: `http://127.0.0.1:${server.port}/${key}` })
        }
        if (url.pathname === "/commit") commit = url.searchParams
        if (req.method === "POST") return Response.json({ ok: true })
        const blob = blobs.get(url.pathname)
        return blob ? new Response(blob as Uint8Array<ArrayBuffer>) : new Response("no", { status: 404 })
      },
    })
  })
  afterAll(() => {
    server.stop(true)
    rmSync(dir, { recursive: true, force: true })
  })

  const nfs = async (args: ReadonlyArray<string>) => {
    const proc = Bun.spawn([NFS_BIN!, ...args], { stdout: "pipe", stderr: "pipe" })
    const [code, out, err] = await Promise.all([proc.exited, new Response(proc.stdout).text(), new Response(proc.stderr).text()])
    return { code, out, err }
  }

  const runDir = (from?: Snapshot): string => {
    const run = join(dir, `run${++n}`)
    for (const d of ["sbx-nitro", "sbx-snapshot"]) mkdirSync(join(run, d), { recursive: true })
    writeFileSync(join(run, "sbx-snapshot", "token"), "tok")
    writeFileSync(join(run, "sbx-nitro", "snapshot-url"), `http://127.0.0.1:${server.port}`)
    writeFileSync(join(run, "sbx-nitro", "disk-mode"), "ephemeral")
    writeFileSync(join(run, "sbx-nitro", "restore-meta.json"), JSON.stringify({ has_base: true, base_bytes: 1e12, has_docker: Boolean(from), docker_digest: from?.digest ?? "" }))
    return run
  }

  const sleep = async (disk: string, run: string, from?: Snapshot): Promise<Snapshot> => {
    const id = `s${++n}`
    const done = await nfs(["snapshot", "--id", id, "--exit", "--disk", disk, "--run-dir", run])
    expect(done).toMatchObject({ code: 0 })
    const mode = commit.get("docker")!
    return {
      upper: `/snapshots/${id}.upper`,
      docker: mode === "new" ? `/snapshots/${id}.docker` : from!.docker,
      digest: mode === "new" ? commit.get("docker_digest")! : from!.digest,
      mode,
      said: done.err,
    }
  }

  const wake = async (from: Snapshot) => {
    const [disk, run] = [join(dir, `disk${++n}`), runDir(from)]
    mkdirSync(join(disk, "base", "upper"), { recursive: true })
    const part = (path: string) => ({ s3Url: `http://127.0.0.1:${server.port}${path}`, compression: Bun.which("zstd") ? "zstd" : "gzip", sizeBytes: blobs.get(path)!.length })
    writeFileSync(join(run, "sbx-nitro", "restore.json"), JSON.stringify({ delta: {}, docker: {} }))
    writeFileSync(join(run, "direct.json"), JSON.stringify({ layers: [{ name: "delta", phase: "sync", targetDir: ".", ...part(from.upper) }, { name: "docker", phase: "sync", targetDir: ".", ...part(from.docker) }] }))
    const done = await nfs(["restore", "--disk", disk, "--run-dir", run, "--upper-parent", disk, "--phase", "sync", "--direct-json", join(run, "direct.json"), "--restore-json", join(run, "sbx-nitro", "restore.json")])
    return { disk, run, ...done }
  }

  /** Every name in a directory, with what it is and what it holds. */
  const tree = (root: string, rel = ""): Record<string, string> => {
    const out: Record<string, string> = {}
    for (const name of readdirSync(join(root, rel)).sort()) {
      const path = join(rel, name)
      const st = lstatSync(join(root, path))
      const holds = st.isSymbolicLink() ? readlinkSync(join(root, path)) : st.isFile() ? Bun.hash(readFileSync(join(root, path))).toString() : ""
      out[path] = `${st.mode.toString(8)} ${st.isFile() ? st.nlink : ""} ${st.isSymbolicLink() ? "" : st.mtimeMs} ${holds}`
      if (st.isDirectory()) Object.assign(out, tree(root, path))
    }
    return out
  }

  /** A sandbox that slept once with a Docker directory of about 4 MB, and is awake again. */
  const awake = async () => {
    const disk = join(dir, `disk${++n}`)
    for (const d of ["upper/etc", "base/upper", "docker/overlay2/l", "docker/overlay2/one/diff/usr", "docker/containers/c1", "docker/network"]) mkdirSync(join(disk, d), { recursive: true })
    writeFileSync(join(disk, "upper", "etc", "motd"), "hello")
    for (let i = 0; i < 4; i++) writeFileSync(join(disk, "docker", "overlay2", "one", "diff", "usr", `lib${i}`), randomBytes(1_000_000))
    writeFileSync(join(disk, "docker", "network", "local-kv.db"), Buffer.alloc(65536, 1))
    writeFileSync(join(disk, "docker", "containers", "c1", "config"), "before")
    symlinkSync("../one/diff", join(disk, "docker", "overlay2", "l", "ONE"))
    const first = await sleep(disk, runDir())
    expect(first.mode).toBe("new")
    const up = await wake(first)
    expect(up).toMatchObject({ code: 0 })
    expect(tree(join(up.disk, "docker"))).toEqual(tree(join(disk, "docker")))
    return { ...up, first, docker: join(up.disk, "docker") }
  }

  test("databases that dockerd writes again cost kilobytes, and they come back", async () => {
    const box = await awake()
    writeFileSync(join(box.docker, "network", "local-kv.db"), Buffer.alloc(65536, 2))
    const second = await sleep(box.disk, box.run, box.first)
    expect(second.mode).toBe("inherit")
    expect(second.said).toContain("docker=delta")
    expect(blobs.get(second.upper)!.length).toBeLessThan(50_000)
    const again = await wake(second)
    expect(again).toMatchObject({ code: 0 })
    expect(tree(join(again.disk, "docker"))).toEqual(tree(box.docker))
    expect(tree(join(again.disk, "upper"))).toEqual(tree(join(box.disk, "upper")))
    expect(readdirSync(again.disk).sort()).toEqual([".sbx-docker-base", "base", "docker", "upper"])

    // The next difference is to the archive again, not to this one: what was in the last is in it.
    writeFileSync(join(again.disk, "docker", "containers", "c1", "config"), "after")
    const third = await sleep(again.disk, again.run, second)
    expect(third).toMatchObject({ mode: "inherit", docker: box.first.docker })
    const last = await wake(third)
    expect(tree(join(last.disk, "docker"))).toEqual(tree(join(again.disk, "docker")))
  }, 60_000)

  test("removed, renamed, linked and replaced names, and a change that keeps size and mtime", async () => {
    const box = await awake()
    const usr = join(box.docker, "overlay2", "one", "diff", "usr")
    rmSync(join(usr, "lib0"))
    renameSync(join(box.docker, "containers", "c1"), join(box.docker, "containers", "c2"))
    linkSync(join(box.docker, "network", "local-kv.db"), join(box.docker, "network", "linked"))
    rmSync(join(box.docker, "overlay2", "l", "ONE"))
    mkdirSync(join(box.docker, "overlay2", "l", "ONE"))
    symlinkSync("/etc/passwd", join(box.docker, "overlay2", "l", "ONE", " a\nname"))
    chmodSync(box.docker, 0o711)
    const config = join(box.docker, "containers", "c2", "config")
    const { atime, mtime } = statSync(config)
    writeFileSync(config, "BEFORE")
    utimesSync(config, atime, mtime)
    const second = await sleep(box.disk, box.run, box.first)
    expect(second.said).toContain("docker=delta")
    const again = await wake(second)
    expect(again).toMatchObject({ code: 0 })
    expect(tree(join(again.disk, "docker"))).toEqual(tree(box.docker))
    expect(readFileSync(join(again.disk, "docker", "containers", "c2", "config"), "utf8")).toBe("BEFORE")
    expect(statSync(join(again.disk, "docker")).mode & 0o7777).toBe(0o711)
  }, 60_000)

  test("nothing changed: nothing is sent; much changed, or no index to go by: all of it is", async () => {
    const box = await awake()
    const same = await sleep(box.disk, box.run, box.first)
    expect(same.mode).toBe("inherit")
    expect(same.said).toContain("docker=inherit")

    writeFileSync(join(box.docker, "new-layer"), randomBytes(3_000_000))
    const much = await sleep(box.disk, box.run, box.first)
    expect(much.mode).toBe("new")
    rmSync(join(box.docker, "new-layer"))

    const index = join(box.disk, ".sbx-docker-base")
    const raw = readFileSync(index)
    raw[raw.length >> 1]! ^= 1
    writeFileSync(index, raw)
    expect(await sleep(box.disk, box.run, box.first)).toMatchObject({ mode: "new" })
    rmSync(index)
    // Without one, size and mtime decide, as they always did: the directory's own mtime moved.
    writeFileSync(join(box.docker, "containers", "c1", "config"), "longer than before")
    expect(await sleep(box.disk, box.run, box.first)).toMatchObject({ mode: "new" })
    expect(existsSync(join(box.disk, ".sbx-docker-delta.out"))).toBe(false)
  }, 60_000)

  test("an sbx-nfs that does not know of it refuses to wake, and so does this one on another archive", async () => {
    const box = await awake()
    writeFileSync(join(box.docker, "network", "local-kv.db"), Buffer.alloc(65536, 3))
    const second = await sleep(box.disk, box.run, box.first)
    // As an older one unpacks it: plain tar, with nothing left out.
    const old = join(dir, "older")
    mkdirSync(old)
    writeFileSync(join(dir, "upper.tar.z"), blobs.get(second.upper)!)
    const unpack = `${Bun.which("zstd") ? "zstd -dc" : "gzip -dc"} '${dir}/upper.tar.z' | tar --numeric-owner -xf - -C '${old}'`
    const proc = Bun.spawnSync(["bash", "-c", unpack], { stderr: "pipe" })
    expect(proc.exitCode).not.toBe(0)
    expect(proc.stderr.toString()).toContain("needs-a-newer-sbx-nfs")

    const other = await awake()
    const wrong = await wake({ ...second, docker: other.first.docker, digest: other.first.digest })
    expect(wrong.code).not.toBe(0)
    expect(wrong.err).toContain("they belong to another Docker archive")
  }, 60_000)

  test("a rollback does not take a directory for its archive's when only a mode changed", async () => {
    const box = await awake()
    const digest = async () => (await nfs(["snapshot", "--docker-digest", box.docker])).out.trim()
    expect(await digest()).toBe(box.first.digest)
    chmodSync(join(box.docker, "containers", "c1", "config"), 0o600)
    expect(await digest()).toBe("")
  }, 60_000)

  test("a whole archive never goes by the digest of another one", async () => {
    const box = await awake()
    // More than a quarter changed, and neither a size nor an mtime.
    for (let i = 0; i < 4; i++) chmodSync(join(box.docker, "overlay2", "one", "diff", "usr", `lib${i}`), 0o600)
    const second = await sleep(box.disk, box.run, box.first)
    expect(second.mode).toBe("new")
    expect(second.digest).toMatch(/^[0-9a-f]{64}$/)
    expect(second.digest).not.toBe(box.first.digest)

    const again = await wake(second)
    expect(again).toMatchObject({ code: 0 })
    expect(await sleep(again.disk, again.run, second)).toMatchObject({ mode: "inherit", docker: second.docker })
    writeFileSync(join(again.disk, "docker", "containers", "c1", "config"), "after")
    const third = await sleep(again.disk, again.run, second)
    expect(third).toMatchObject({ mode: "inherit", docker: second.docker })
    const last = await wake(third)
    expect(last).toMatchObject({ code: 0 })
    expect(tree(join(last.disk, "docker"))).toEqual(tree(join(again.disk, "docker")))
  }, 60_000)
})
