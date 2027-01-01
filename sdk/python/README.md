# sbxctl for Python

A Python 3.10+ SDK for managing `sbxctl` sandboxes, warm pools, AWS Nitro capacity reservations, custom images, volume/S3 mounts, snapshots, directory sync, and Modal-style remote Python functions (`Sandbox`, `SandboxInstance`, `AsyncSandbox`, `AsyncSandboxInstance`), using `httpx>=0.27` for control-plane HTTP transport.

Under the hood, `Sandbox` and `AsyncSandbox` talk either to a persistent `sbx bridge --stdio` subprocess over JSON-RPC 2.0 (for local/direct profiles) or directly to a control plane over HTTP (`control_url=...` / `SBX_CONTROL_URL` / `/run/sbx/config.json`) via `httpx`, so all providers, plugins, `sbxctl.config.ts`, secrets, and egress rules behave the same as the CLI.

## Install

From a repository checkout (requires `sbx` on `PATH` or `bun` in the checkout):

```sh
pip install -e sdk/python
```

Or install a platform wheel that bundles the compiled `sbx` binary:

```sh
pip install sbxctl-<version>-py3-none-<platform>.whl
```

If needed, set `SBX_BIN=/path/to/sbx` (or pass `binary="/path/to/sbx"`). When running against a remote control plane (including from inside a sandbox where the guest `sbx` CLI has no `bridge` subcommand), pass `control_url="https://..."` and optional `token="..."` (or set `SBX_CONTROL_URL` and `SBX_TOKEN`).

### Custom images and mounts

```python
from sbxctl import Image, Mount, Sandbox

img = Image.from_registry("python:3.12-slim").apt_install("git").pip_install("numpy")

with Sandbox(profile="work") as sbx:
    built = sbx.build_image(img)  # content-addressed; skip rm_image() on normal teardown to keep cache
    box = sbx.spawn(
        image=built,
        mounts=[
            Mount.from_s3("s3://my-bucket/datasets/bench.rafs", "/data", read_only=True),
            Mount.from_volume("my-cache", "/cache", read_only=False),
        ],
    )
```

## Quick start: `@sbx.function` + `with sbx.run():`

`Sandbox(...)` is lazy: defining it at module top-level with shared defaults (`profile`, `reserve`, `mounts`, etc.) and `@sbx.function(...)` does not boot any sandboxes or start the bridge subprocess until `with sbx.run():` (or `async with sbx.run():`):

```python
from sbxctl import Mount, Sandbox

sbx = Sandbox(
    profile="work",
    reserve=4,
    mounts=[Mount.from_local_dir("./evals", "/work/evals", exclude=[".git", "__pycache__"])],
)

@sbx.function(pool_size=4, wait_setup=True, discard_on_error=True)
def run_eval(seed: int) -> dict:
    return {"seed": seed}

with sbx.run():
    print(run_eval.local(0))            # runs in-process on your machine
    print(run_eval.remote(1))           # runs in the sandbox pool
    print(run_eval.map(range(16)))      # parallel execution across the 4 sandboxes
```

Key behaviors:
- **Explicit `.remote()` vs `.local()`**: Calling `run_eval(...)` directly raises `TypeError`, preventing accidental remote execution. Always call `.remote(...)`, `.local(...)`, `.map(...)`, `.starmap(...)`, `.spawn(...)`, or their `.aio(...)` variants (`await run_eval.remote.aio(1)`).
- **Implicit pools (`pool_size=...`)**: Passing `pool_size=` on `@sbx.function` lets the function own its warm pool instead of manually nesting `with sbx.reserve(...): with sbx.pool(...):`. Pools are prewarmed on `sbx.run(prewarm=True)` (default) or booted lazily on first `.remote()` call (`prewarm=False`).
- **Per-call tuning with `.with_options(...)`**: Derive a tuned handle sharing the client without re-decorating:
  ```python
  fast = run_eval.with_options(timeout=60, reset_cmd="rm -rf /tmp/scratch")
  ```
- **Error isolation (`discard_on_error=True`)**: If the remote function (or `with pool.acquire(discard_on_error=True):` block) raises, the sandbox instance is destroyed (`rm`) and replenished cleanly instead of returning dirty state to the pool.
- **Sync and async on the same `Sandbox`**: Call `async with sbx.run():` with `await fn.remote.aio(...)` / `await fn.map.aio(...)` / `await fn.starmap.aio(...)` / `await fn.spawn.aio(...)`, or use `AsyncSandbox` directly for native `async def` workflows.

## Imperative sandbox lifecycle (`Sandbox` and `SandboxInstance`)

`Sandbox` is the client and orchestrator; methods like `up()`, `spawn()`, `get()`, `ephemeral()`, and `pool.acquire()` return a `SandboxInstance` handle for a specific machine:

```python
from sbxctl import Mount, Sandbox

with Sandbox(profile="work") as sbx:
    # Create or wake a sandbox instance (headless: open=False by default)
    inst = sbx.up("dev", wait_setup=True)

    # Run commands and stream output
    res = inst.run("pytest -q", cwd="/work/app", timeout=120, check=True)
    for chunk in inst.stream("make bench"):
        print(chunk, end="")

    # Binary-safe file I/O and directory sync
    inst.write_file("/work/app/out.json", "{}")
    data = inst.read_file("/work/app/out.json")
    inst.upload("./local.bin", "/tmp/local.bin", mode="0644")
    inst.download("/tmp/local.bin", "./downloaded.bin")
    inst.upload_dir("./src", "/work/src", exclude=[".git", "__pycache__"], clean=True)
    inst.download_dir("/work/artifacts", "./artifacts")

    # Declarative mounts
    inst.mount(
        Mount.from_local_dir("./fixtures", "/work/fixtures"),
        Mount.from_text("MODE=test\n", "/work/.env"),
    )

    # Live snapshot, rollback restore, checkpoint context manager, and fork
    snap = inst.snapshot()
    forked = inst.fork("dev-v2")
    inst.restore(snap.snapshot_id)

    with inst.checkpoint(restore_on="error"):
        inst.run("pytest tests/mutating.py", check=True)

    # Sleep or delete
    inst.sleep()
    forked.rm(force=True)
```

One-shot ephemeral sandboxes:

```python
with Sandbox(profile="work") as sbx:
    with sbx.ephemeral(wait_setup=True, mounts=[("./data", "/work/data")]) as inst:
        print(inst.run("ls -la /work/data", check=True).stdout)
```

## Checkpoints (`with inst.checkpoint():`)

`inst.checkpoint(restore_on=...)` snapshots the instance on entry and can restore automatically on exit:
- `restore_on="always"` (default): always rolls disk state back to the checkpoint when leaving the `with` block (ideal for mutating tests or trials).
- `restore_on="error"`: keeps changes if the block succeeds, and restores the checkpoint if an exception is raised.
- `restore_on="never"`: records a reusable snapshot baseline without auto-restoring.

## More `@sbx.function` options

`@sbx.function` supports standalone ephemeral sandboxes, implicit pools (`pool_size=...`), explicit `pool=...`, or targeting a persistent instance (`instance="dev"` or `instance=inst`):

```python
SCALE = 2

def helper(x: int) -> int:
    return x * SCALE

with Sandbox(profile="work") as sbx:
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
from sbxctl import Mount, Sandbox

with Sandbox(profile="nitro-batch") as sbx:
    with sbx.reserve(count=8, ttl="1h", wait=True) as res:
        with sbx.pool(
            size=8,
            wait_setup=True,
            on_release="reuse",
            discard_on_error=True,
            mounts=[Mount.from_local_dir("./bench", "/work/bench")],
        ) as pool:
            with pool.acquire() as inst:
                inst.run("python3 train.py", check=True)
```

- `sbx.reserve(...)` requires a `nitro` profile with `reserve > 0` configured. Releasing or exiting the context manager calls `sbx reserve rm`.
- `sbx.pool(...)` pre-boots `size` instances in parallel, applies pool `mounts` once per boot (not per `acquire`), supports `<1ms` `acquire()` when ready, discards unhealthy instances on error when `discard_on_error=True`, maintains capacity via background `replenish`, cleans up orphans via `sbx-pool` / `sbx-pool-state` tags, and supports resumable named pools (`name="my-pool", resume=True`).

## Async client (`AsyncSandbox` and `AsyncSandboxInstance`)

Every method has a native `async`/`await` counterpart on `AsyncSandbox`, `AsyncSandboxInstance`, `AsyncSandboxPool`, `AsyncReservation`, and `@async_sbx.function`:

```python
import asyncio
from sbxctl import AsyncSandbox

sbx = AsyncSandbox(profile="work")

@sbx.function(pool_size=2)
async def compute(x: int) -> int:
    return x * x

async def main() -> None:
    async with sbx.run():
        print(await compute.map([1, 2, 3, 4]))

asyncio.run(main())
```

Or mix sync/async cleanly using `.aio` on a `Sandbox`:

```python
async def main() -> None:
    async with sbx.run():
        print(await run_eval.remote.aio(5))
        print(await run_eval.map.aio([1, 2, 3]))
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
