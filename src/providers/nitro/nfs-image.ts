/**
 * Dockerfile build layer for the Nitro `sbx-nfs` RAFS v6 + loopback NFSv3 binary.
 * Embedded from `src/providers/nitro/guest/nfs/` so `src/plugins/base` stays Nitro-free.
 */
import { gzipSync } from "node:zlib"
import type { ImageStep } from "../../core/plugin.ts"
import nfsCargoLock from "./guest/nfs/Cargo.lock" with { type: "text" }
import nfsCargoToml from "./guest/nfs/Cargo.toml" with { type: "text" }
import nfsDockerDeltaRs from "./guest/nfs/src/docker_delta.rs" with { type: "text" }
import nfsFetcherRs from "./guest/nfs/src/fetcher.rs" with { type: "text" }
import nfsHelpersRs from "./guest/nfs/src/helpers.rs" with { type: "text" }
import nfsMainRs from "./guest/nfs/src/main.rs" with { type: "text" }
import nfsMergeRs from "./guest/nfs/src/merge.rs" with { type: "text" }
import nfs3Rs from "./guest/nfs/src/nfs3.rs" with { type: "text" }
import nfsPackRs from "./guest/nfs/src/pack.rs" with { type: "text" }
import nfsPlanRs from "./guest/nfs/src/plan.rs" with { type: "text" }
import nfsRafsRs from "./guest/nfs/src/rafs.rs" with { type: "text" }
import nfsRestoreRs from "./guest/nfs/src/restore.rs" with { type: "text" }
import nfsSnapshotRs from "./guest/nfs/src/snapshot.rs" with { type: "text" }
import nfsTestsRs from "./guest/nfs/src/tests.rs" with { type: "text" }
import nfsTocRs from "./guest/nfs/src/toc.rs" with { type: "text" }
import nfsUploadRs from "./guest/nfs/src/upload.rs" with { type: "text" }
import nfsVfsRs from "./guest/nfs/src/vfs_impl.rs" with { type: "text" }

const buildDeterministicTarGzBase64 = (entries: ReadonlyArray<readonly [string, string]>): string => {
  const blocks: Buffer[] = []
  for (const [name, content] of entries) {
    const data = Buffer.from(content, "utf8")
    const hdr = Buffer.alloc(512)
    hdr.write(name, 0, Math.min(Buffer.byteLength(name), 100), "utf8")
    hdr.write("0000644\0", 100, "ascii")
    hdr.write("0000000\0", 108, "ascii")
    hdr.write("0000000\0", 116, "ascii")
    hdr.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124, "ascii")
    hdr.write("00000000000\0", 136, "ascii")
    hdr.fill(0x20, 148, 156)
    hdr.write("0", 156, "ascii")
    hdr.write("ustar\0", 257, "ascii")
    hdr.write("00", 263, "ascii")
    let sum = 0
    for (let i = 0; i < 512; i++) sum += hdr[i]!
    hdr.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii")
    blocks.push(hdr)
    if (data.length > 0) {
      blocks.push(data)
      const rem = data.length % 512
      if (rem !== 0) blocks.push(Buffer.alloc(512 - rem))
    }
  }
  blocks.push(Buffer.alloc(1024))
  const gz = gzipSync(Buffer.concat(blocks), { level: 9 })
  if (gz.length > 9) gz[9] = 3 // normalize OS byte so image hashes match across Linux and macOS
  return gz.toString("base64")
}

/**
 * CLI/contract version between `launch*.sh` and `sbx-nfs`. Bump it when that contract changes, or when
 * sandboxes that already exist need a newer `sbx-nfs` to wake: one made with another version gets
 * the current binary on top of its image. v3: file indexes over 64 MiB (some 250,000 files) open.
 */
export const SBX_NFS_ABI = "v3"

let cachedBuildCommands: ReadonlyArray<string> | null = null

const getSbxNfsBuildCommands = (): ReadonlyArray<string> => {
  if (cachedBuildCommands) return cachedBuildCommands
  const tarGzB64 = buildDeterministicTarGzBase64([
    ["Cargo.lock", nfsCargoLock],
    ["Cargo.toml", nfsCargoToml],
    ["src/docker_delta.rs", nfsDockerDeltaRs],
    ["src/fetcher.rs", nfsFetcherRs],
    ["src/helpers.rs", nfsHelpersRs],
    ["src/main.rs", nfsMainRs],
    ["src/merge.rs", nfsMergeRs],
    ["src/nfs3.rs", nfs3Rs],
    ["src/pack.rs", nfsPackRs],
    ["src/plan.rs", nfsPlanRs],
    ["src/rafs.rs", nfsRafsRs],
    ["src/restore.rs", nfsRestoreRs],
    ["src/snapshot.rs", nfsSnapshotRs],
    ["src/tests.rs", nfsTestsRs],
    ["src/toc.rs", nfsTocRs],
    ["src/upload.rs", nfsUploadRs],
    ["src/vfs_impl.rs", nfsVfsRs],
  ])
  const chunks: string[] = []
  for (let i = 0; i < tarGzB64.length; i += 24000) {
    chunks.push(tarGzB64.slice(i, i + 24000))
  }
  cachedBuildCommands = [
    ...chunks.map((chunk, idx) => `RUN printf '%s' '${chunk}' ${idx === 0 ? ">" : ">>"} /tmp/.sbx-nfs.tgz.b64`),
    'RUN tmp=$(mktemp -d) && trap \'rm -rf "$tmp" /tmp/.sbx-nfs.tgz.b64\' EXIT' +
      ' && mkdir -p "$tmp/nfs/src"' +
      ' && base64 -d /tmp/.sbx-nfs.tgz.b64 | tar -xz -C "$tmp/nfs"' +
      ' && RUSTUP_HOME="$tmp/rustup" CARGO_HOME="$tmp/cargo" curl --proto "=https" --tlsv1.2 -fsSL https://sh.rustup.rs' +
      ' | RUSTUP_HOME="$tmp/rustup" CARGO_HOME="$tmp/cargo" sh -s -- -y --profile minimal --default-toolchain 1.88.0 --no-modify-path' +
      ' && RUSTUP_HOME="$tmp/rustup" CARGO_HOME="$tmp/cargo" PATH="$tmp/cargo/bin:$PATH"' +
      ' cargo build --manifest-path "$tmp/nfs/Cargo.toml" --release --locked' +
      ' && install -m 755 "$tmp/nfs/target/release/sbx-nfs" /usr/local/bin/sbx-nfs',
    // The agent in every sandbox is Python, and the official Python images leave out the compiled
    // standard library: each start compiled asyncio, ssl and the rest again, most of a second.
    "RUN if command -v python3 >/dev/null 2>&1; then" +
      " python3 -m compileall -q -j0 -x '/(test|tests|idlelib|lib2to3|turtledemo|site-packages|dist-packages)/'" +
      ` "$(python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" || true; fi`,
  ]
  return cachedBuildCommands
}

/** Image layer that builds and installs `sbx-nfs` into Nitro guest images. */
export const SBX_NFS_IMAGE_STEP: ImageStep = {
  id: "sbx-nfs",
  order: 86,
  get commands() {
    return getSbxNfsBuildCommands()
  },
}
