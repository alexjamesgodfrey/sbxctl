# sbxctl for Python

A Python 3.10+ SDK for managing `sbxctl` sandboxes, warm pools, AWS Nitro capacity reservations, snapshots, and remote Python functions (`@sbx.function`), with zero third-party runtime dependencies.

Under the hood, `Sbx` and `AsyncSbx` spawn a persistent `sbx bridge --stdio` subprocess talking JSON-RPC 2.0 over stdin and stdout, so all providers, plugins, `sbxctl.config.ts`, secrets, and egress rules behave identically to the CLI without per-call startup overhead.

## Install

From a repository checkout (requires `sbx` on `PATH` or `bun` in the checkout):

```sh
pip install -e sdk/python
```

Or install a platform wheel that bundles the compiled `sbx` binary:

```sh
pip install sbxctl-<version>-py3-none-<platform>.whl
```

If needed, set `SBX_BIN=/path/to/sbx` (or pass `Sbx(binary="/path/to/sbx")`).

## Sandbox lifecycle

```python
from sbxctl import Sbx

with Sbx(profile="work") as sbx:
    # Create or wake a sandbox (headless: open=False by default)
    box = sbx.up("dev", wait_setup=True)

    # Run commands and stream output
    res = box.run("pytest -q", cwd="/work/app", timeout=120, check=True)
    for chunk in box.stream("make bench"):
        print(chunk, end="")

    # Binary-safe file I/O
    box.write_file("/work/app/out.json", "{}")
    data = box.read_file("/work/app/out.json")
    box.upload("./local.bin", "/tmp/local.bin", mode="0644")
    box.download("/tmp/local.bin", "./downloaded.bin")

    # Live snapshot, rollback restore, and fork (immutable-snapshot providers)
    snap = box.snapshot()
    forked = box.fork("dev-v2")
    box.restore(snap.snapshot_id)

    # Sleep or delete
    box.sleep()
    forked.rm(force=True)
```

One-shot ephemeral sandboxes:

```python
with sbx.ephemeral(wait_setup=True) as box:
    print(box.run("git status", check=True).stdout)
```

## Remote Python functions (`@sbx.function`)

Run Python functions directly inside sandboxes without installing `sbxctl` inside the guest:

```python
SCALE = 2

def helper(x: int) -> int:
    return x * SCALE

with Sbx(profile="work") as sbx:
    @sbx.function(env={"MODE": "eval"}, timeout=120)
    def score(item: int) -> int:
        return helper(item) + 1

    print(score.remote(10))               # runs in a fresh ephemeral sandbox -> 21
    print(score(10))                      # same as .remote(10)
    print(score.local(10))                # runs locally in this process -> 21
    print(score.map([1, 2, 3]))           # parallel execution -> [3, 5, 7]

    call = score.spawn(20)                # non-blocking background handle
    print(call.result())                  # -> 41
```

Target a warm pool or a persistent sandbox instead of creating an ephemeral sandbox per call:

```python
with sbx.pool(size=4, wait_setup=True, on_release="reuse", reset_cmd="git checkout -- .") as pool:
    @sbx.function(pool=pool)
    def eval_episode(seed: int) -> dict:
        return {"seed": seed}

    results = eval_episode.map(range(16), max_concurrency=4)
```

- Same-file helpers, module imports, closure variables, `async def` functions, and picklable globals are packaged with Python stdlib `inspect`/`ast`/`pickle` (protocol 4), or `serializer="json"`.
- Remote exceptions raise `SbxRemoteError` carrying `.exc_type`, `.exc_message`, `.remote_traceback`, `.stdout`, and `.stderr`.
- Pass `packages=["numpy"]`, `setup_cmd=...`, `files={"/tmp/data.txt": "hi"}`, or `stream_stdout=True` / `on_stdout=cb`.

## Capacity reservations (AWS Nitro) & warm pools

```python
with Sbx(profile="nitro-batch") as sbx:
    with sbx.reserve(count=8, ttl="1h", wait=True) as res:
        with sbx.pool(size=8, wait_setup=True, on_release="reuse") as pool:
            with pool.acquire() as box:
                box.run("python3 train.py", check=True)
```

- `sbx.reserve(...)` requires a `nitro` profile with `reserve > 0` configured. Releasing or exiting the context manager calls `sbx reserve rm`.
- `sbx.pool(...)` pre-boots `size` sandboxes in parallel, supports `<1ms` `acquire()` when ready, maintains capacity via background `replenish`, cleans up orphans via `sbx-pool` / `sbx-pool-state` tags, and supports resumable named pools (`name="my-pool", resume=True`).

## Async client (`AsyncSbx`)

Every method has an `async`/`await` counterpart on `AsyncSbx`, `AsyncSandbox`, `AsyncSandboxPool`, `AsyncReservation`, and `@async_sbx.function`:

```python
import asyncio
from sbxctl import AsyncSbx

async def main() -> None:
    async with AsyncSbx(profile="work") as sbx:
        @sbx.function
        async def compute(x: int) -> int:
            return x * x

        print(await compute.map([1, 2, 3, 4]))

asyncio.run(main())
```

## Building bundled platform wheels

After building `dist/sbx-<target>` via `bun scripts/build.ts`:

```sh
python3 sdk/python/scripts/build_wheel.py --target linux-x64
```

## Tests

```sh
PYTHONPATH=sdk/python/src python3 -m unittest discover -s sdk/python/tests -v
```
