# sbxctl Benchmark Suite

Live end-to-end benchmark runner driving the real `sbx` CLI against any configured profile, plus JSON report comparison.

## Quick Start

```sh
# Live profile benchmarks (cleans up all sandboxes and reservations on finish or SIGINT/SIGTERM)
bun run bench:actual -- --profile <PROFILE> --list
bun run bench:actual -- --profile <PROFILE> --dry-run
bun bench/run.ts actual --profile <PROFILE> --suite lifecycle,burst --serve --warm --concurrency 10 --json --out /tmp/bench.json

# Compare two saved JSON benchmark reports
bun run bench:compare -- /tmp/baseline.json /tmp/candidate.json
bun bench/run.ts compare /tmp/baseline.json /tmp/candidate.json --fail-regression 15
```

## Suites (`actual`)

- `lifecycle`: Cold/warm TTI (`sbx up` + first `sbx run -- true`), sequential `sbx run`, `sbx sleep` + wake persistence verification, and `sbx rm` (add `--warm` to pre-reserve keyed warm standbys for creates and wakes).
- `burst`: Concurrent N-way `sbx up` + `sbx run -- true` (add `--warm` to pre-allocate keyed warm standbys via `sbx reserve --warm --wait`).
- `snapshot-restore`: Live `sbx snapshot`, mutated-disk `sbx restore` rollbacks, and `sbx up --snapshot` fork verification (add `--warm` to pre-reserve keyed warm standbys for initial create and fork).

## Notes

- Progress logs go to `stderr`; `--json` emits a single `BenchmarkReport` JSON document on `stdout`.
- Use `--serve` to start an isolated warm `sbx serve` process (or `--server-url URL` for an already-running control plane; set `SBX_TOKEN` if the target requires `[auth]` bearer auth, otherwise `--server-url` expects an unauthenticated local `sbx serve`) and route commands through `POST /v1/call`. Both enable `--warmup` (an untimed probe sandbox to warm informers, tunnel pools, and image cache) unless `--no-warmup` is passed.
- Use `--sbx "sbx"` with `actual` to benchmark an installed binary instead of `bun src/cli.ts`.
