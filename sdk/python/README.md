# sbxctl for Python

A Python 3.10+ SDK for managing `sbxctl` sandboxes, warm pools, AWS Nitro capacity reservations, snapshots, directory sync, and Modal-style remote Python functions (`App`, `@app.function`, `@sbx.function`), with zero third-party runtime dependencies.

Under the hood, `Sbx`, `AsyncSbx`, `App`, and `AsyncApp` talk to a persistent `sbx bridge --stdio` subprocess over JSON-RPC 2.0, so all providers, plugins, `sbxctl.config.ts`, secrets, and egress rules behave the same as the CLI without per-call startup overhead.

## Install

From a repository checkout (requires `sbx` on `PATH` or `bun` in the checkout):

```sh
pip install -e sdk/python
```

Or install a platform wheel that bundles the compiled `sbx` binary:

```sh
pip install sbxctl-<version>-py3-none-<platform>.whl
```

If needed, set `SBX_BIN=/path/to/sbx` (or pass `binary="/path/to/sbx"`).

## Quick start: `App` + `@app.function`

`App` flattens client setup, optional Nitro reservations, warm pools, mounts, and teardown into a single `with app.run():` block (and supports `async with app.run():` too):

```python
from sbxctl import App, Mount

app = App(
    profile="work",
    reserve=4,
    mounts=[Mount.from_local_dir("./evals", "/work/evals", exclude=[".git", "__pycache__"])],
)

@app.function(pool_size=4, wait_setup=True, discard_on_error=True)
def run_eval(seed: int) -> dict:
    return {"seed": seed}

with app.run():
    print(run_eval.local(0))            # runs in-process on your machine
    print(run_eval.remote(1))           # runs in the sandbox pool
    print(run_eval.map(range(16)))      # parallel execution across the 4 sandboxes
```

Key behaviors:
- **Explicit `.remote()` vs `.local()`**: Calling `run_eval(...)` directly raises `TypeError`, preventing accidental remote execution. Always call `.remote(...)`, `.local(...)`, `.map(...)`, `.starmap(...)`, `.spawn(...)`, or their `.aio(...)` variants (`await run_eval.remote.aio(1)`).
- **Implicit pools (`pool_size=...`)**: Passing `pool_size=` on `@app.function` or `@sbx.function` lets the function own its warm pool instead of nesting `with sbx.reserve(...): with sbx.pool(...):`. Pools can be prewarmed by `app.run(prewarm=True)` (default) or booted lazily on first `.remote()` call.
- **Per-call tuning with `.with_options(...)`**: Derive a tuned handle sharing the app without re-decorating:
  ```python
  fast = run_eval.with_options(timeout=60, reset_cmd="rm -rf /tmp/scratch")
  ```
- **Error isolation (`discard_on_error=True`)**: If the remote function (or `with pool.acquire(discard_on_error=True):` block) raises, the sandbox is destroyed (`rm`) and replenished cleanly instead of returning dirty state to the pool.
- **`AsyncApp`**: Use `AsyncApp` when writing native `async def` workflows, or call `async with app.run():` with `.remote.aio()` / `.map.aio()` / `.starmap.aio()` / `.spawn.aio()`.

## Sandbox lifecycle

```python
from sbxctl import Mount, Sbx

with Sbx(profile="work") as sbx:
    # Create or wake a sandbox (headless: open=False by default)
    box = sbx.up("dev", wait_setup=True)

    # Run commands and stream output
    res = box.run("pytest -q", cwd="/work/app", timeout=120, check=True)
    for chunk in box.stream("make bench"):
        print(chunk, end="")

    # Binary-safe file I/O and directory sync
    box.write_file("/work/app/out.json", "{}")
    data = box.read_file("/work/app/out.json")
    box.upload("./local.bin", "/tmp/local.bin", mode="0644")
    box.download("/tmp/local.bin", "./downloaded.bin")
    box.upload_dir("./src", "/work/src", exclude=[".git", "__pycache__"], clean=True)
    box.download_dir("/work/artifacts", "./artifacts")

    # Declarative mounts
    box.mount(
        Mount.from_local_dir("./fixtures", "/work/fixtures"),
        Mount.from_text("MODE=test\n", "/work/.env"),
    )

    # Live snapshot, rollback restore, checkpoint context manager, and fork
    snap = box.snapshot()
    forked = box.fork("dev-v2")
    box.restore(snap.snapshot_id)

    with box.checkpoint(restore_on="error"):
        box.run("pytest tests/mutating.py", check=True)

    # Sleep or delete
    box.sleep()
    forked.rm(force=True)
```

One-shot ephemeral sandboxes:

```python
with sbx.ephemeral(wait_setup=True, mounts=[("./data", "/work/data")]) as box:
    print(box.run("ls -la /work/data", check=True).stdout)
```

## Checkpoints (`with box.checkpoint():`)

`box.checkpoint(restore_on=...)` snapshots the sandbox on entry and can restore automatically on exit:
- `restore_on="always"` (default): always rolls disk state back to the checkpoint when leaving the `with` block (ideal for running mutating test suites or trials cleanly).
- `restore_on="error"`: commits changes if the block succeeds, and restores the checkpoint if an exception is raised.
- `restore_on="never"`: records a reusable snapshot baseline without auto-restoring.

## Remote Python functions with `@sbx.function`

If you already manage an `Sbx` client directly, `@sbx.function` supports standalone ephemeral sandboxes, implicit pools (`pool_size=...`), explicit `pool=...`, or a single `sandbox=...`:

```python
SCALE = 2

def helper(x: int) -> int:
    return x * SCALE

with Sbx(profile="work") as sbx:
    @sbx.function(pool_size=4, discard_on_error=True, env={"MODE": "eval"}, timeout=120)
    def score(item: int) -> int:
        return helper(item) + 1

    print(score.remote(10))               # -> 21
    print(score.local(10))                # runs locally in this process -> 21
    print(score.map([1, 2, 3]))           # parallel execution -> [3, 5, 7]

    call = score.spawn(20)                # non-blocking background handle
    print(call.result())                  # -> 41
```

- Same-file helpers, module imports, closure variables, `async def` functions, and picklable globals are packaged with Python stdlib `inspect`/`ast`/`pickle` (protocol 4), or `serializer="json"`.
- Remote exceptions raise `SbxRemoteError` carrying `.exc_type`, `.exc_message`, `.remote_traceback`, `.stdout`, and `.stderr`.
- Pass `mounts=[...]`, `packages=["numpy"]`, `setup_cmd=...`, `files={"/tmp/data.txt": "hi"}`, or `stream_stdout=True` / `on_stdout=cb`.

## Capacity reservations (AWS Nitro) & warm pools

```python
with Sbx(profile="nitro-batch") as sbx:
    with sbx.reserve(count=8, ttl="1h", wait=True) as res:
        with sbx.pool(
            size=8,
            wait_setup=True,
            on_release="reuse",
            discard_on_error=True,
            mounts=[Mount.from_local_dir("./bench", "/work/bench")],
        ) as pool:
            with pool.acquire() as box:
                box.run("python3 train.py", check=True)
```

- `sbx.reserve(...)` requires a `nitro` profile with `reserve > 0` configured. Releasing or exiting the context manager calls `sbx reserve rm`.
- `sbx.pool(...)` pre-boots `size` sandboxes in parallel, applies pool `mounts` once per boot (not per `acquire`), supports `<1ms` `acquire()` when ready, discards unhealthy sandboxes on error when `discard_on_error=True`, maintains capacity via background `replenish`, cleans up orphans via `sbx-pool` / `sbx-pool-state` tags, and supports resumable named pools (`name="my-pool", resume=True`).

## Async client (`AsyncSbx` and `AsyncApp`)

Every method has an `async`/`await` counterpart on `AsyncSbx`, `AsyncApp`, `AsyncSandbox`, `AsyncSandboxPool`, `AsyncReservation`, and `@async_sbx.function`:

```python
import asyncio
from sbxctl import AsyncApp

app = AsyncApp(profile="work")

@app.function(pool_size=2)
async def compute(x: int) -> int:
    return x * x

async def main() -> None:
    async with app.run():
        print(await compute.map([1, 2, 3, 4]))

asyncio.run(main())
```

Or mix sync/async cleanly with `App` and `.aio`:

```python
async def main() -> None:
    async with sync_app.run():
        print(await sync_fn.remote.aio(5))
        print(await sync_fn.map.aio([1, 2, 3]))
```

## Building bundled platform wheels

After building `dist/sbx-<target>` via `bun scripts/build.ts`:

```sh
python3 sdk/python/scripts/build_wheel.py --target linux-x64
```

## Tests

```sh
PYTHONPATH=sdk/python/src python3 -W error::ResourceWarning -m unittest discover -s sdk/python/tests -v
```
