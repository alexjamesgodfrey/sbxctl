# sbxctl Benchmark Suite

Two separated benchmark modes plus report comparison:

1. **`loopback`** — offline, fast, reproducible latency/throughput/RSS suites with no cloud credentials required. Exercises real TypeScript scheduler/cluster/client code and real local Python/Bash guest daemons (`agent.py`, `node-proxy.py`, `blob-cache.py`, `snapshot-daemon.py`, `launch.sh`, `layer.py`).
2. **`actual`** — end-to-end benchmarks driving the real `sbx` CLI against any configured profile (including Nitro warm-standby pools).

## Quick Start

```sh
# Offline loopback suite
bun run bench:loopback
bun bench/run.ts loopback --quick --json --out /tmp/bench-quick.json
bun bench/run.ts loopback --suite zero-eks,cow-rollback --vpc-rtt-ms 15

# Compare two runs (e.g. baseline PR vs current branch)
bun bench/run.ts compare /tmp/baseline.json /tmp/candidate.json
bun bench/run.ts compare /tmp/baseline.json /tmp/candidate.json --fail-regression 15

# Live profile benchmarks (requires a configured profile; cleans up all sandboxes on finish/SIGINT)
bun bench/run.ts actual --profile <PROFILE> --list
bun bench/run.ts actual --profile <PROFILE> --dry-run
bun bench/run.ts actual --profile <PROFILE> --suite lifecycle,burst --serve --warm --concurrency 10
```

## Suites

### `loopback` suites
- `zero-eks`: Warm-standby claim (`0` blocking EKS calls), single-POST `--cold-agent` create, 20x direct `/v1/exec`, WS `/v1/tunnel` TTFB, and 1-DELETE `stop()`.
- `storage-cache`: Blocking local write-through `sleep` commit + background S3 flush, cross-node intra-AZ peer pull-through (sequential + 4-way concurrent, `0` S3 GETs), and pinned blob warm hit vs evicted miss under LRU churn.
- `peak50`: N-way warm-standby burst (`0` 409 retries), cold burst @ 25ms scheduling with stale-`resourceVersion` race injection (`0` hangs), and concurrent streaming writeback RSS across DaemonSet pairs.
- `cow-rollback`: Live snapshot `zstd -T2 -1` vs `gzip -1` compression, and full PID 1 `launch.sh` + TLS `agent.py` in-pod `POST /v1/rollback?stream=1` across Tier-1 local CoW swap, Tier-2 same-base delta skip, and full restore.
- `lazy-loading`: Static Nydus `v2.4.6` binary checks (`lazy.nydus-bins`), RAFS v6 `--blob-inline-meta --features blob-toc` (`--prefix srv`) vs `.tar.zst` pack & dedup, real `nydusd` FUSE/EROFS + multi-`lowerdir` `overlayfs` Mount-to-`$READY` (warm NVMe / 1ms intra-AZ peer / 25ms cold S3), agent first-touch workload, 500-file `lazy.import-workload` (cold -> warm repeat vs eager), and 50-sandbox singleflight burst (run standalone with `--full` for 500 MB + 2 GB fixtures).

### `actual` suites
- `lifecycle`: Cold/warm TTI (`sbx up` + first `sbx run -- true`), sequential `sbx run`, `sbx sleep` + wake persistence verification, and `sbx rm` (add `--warm` to pre-reserve keyed warm standbys for creates and wakes).
- `burst`: Concurrent N-way `sbx up` + `sbx run -- true` (add `--warm` to pre-allocate keyed warm standbys via `sbx reserve --warm --wait`).
- `snapshot-restore`: Live `sbx snapshot`, mutated-disk `sbx restore` rollbacks, and `sbx up --snapshot` fork verification (add `--warm` to pre-reserve keyed warm standbys for initial create and fork).

## Notes
- All progress logs go to `stderr`; `--json` emits a single JSON `BenchmarkReport` document on `stdout`.
- Use `--serve` to start an isolated warm `sbx serve` process (or `--server-url URL` for an already running control plane) and route commands through `POST /v1/call`. Both enable `--warmup` (an untimed probe sandbox to warm informer, tunnel pools, and image cache) unless `--no-warmup` is passed.
- Use `--sbx "sbx"` with `actual` if you want to benchmark an installed binary instead of `bun src/cli.ts`.
