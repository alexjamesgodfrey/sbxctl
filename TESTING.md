# Testing sbx end to end

Run everything on the broker host, after the [Setup](README.md#setup) steps, with `sbx doctor -p P`
saying ready. Below, `P` is a profile, `<prefix>` its hostname prefix (`P-` by default) and `<tailnet>`
your tailnet. Allow about 20 minutes.

## 1. Create a workspace
```sh
sbx up t1 -p P --repo https://github.com/octocat/Hello-World
```
The first run builds the image (3–5 min). Expect, in order: `booting`, `starting-t3`, `ready`, the T3
pairing, `Rex.app is connected to <prefix>t1`, and the workspace URL.

Failure? `sbx logs t1` (boot, T3, tailscaled), and the Modal dashboard: P's Modal workspace, its
environment, app `sbx`.

## 2. It shows up in T3 and Rex
- **T3:** `<prefix>t1` appears as an environment with project Hello-World (sbx confirms T3's "Add the
  backend?" prompt if it has Accessibility permission; otherwise click Confirm once). The pairing
  survives sleep and wake. `sbx pair t1` repeats it; `--no-open` only prints the links.
- **Rex:** `<prefix>t1` is in Rex.app with a session named `t1`. In a terminal there:
  `hostname; pwd; whoami` → root in `/work/Hello-World`.

## 3. Credentials stay outside
Start a thread on `<prefix>t1` and say hi: a reply proves the model path. Then run these in a Rex
terminal (or `sbx run t1 -- bash -lc '…'`):

| Command | Expect |
| --- | --- |
| `env \| grep -iE 'token\|secret\|key'` | only `sbx-placeholder…` / `AKIASBXPLACEHOLDER00` values |
| `gh api user --jq .login` | your GitHub login (if GitHub is enabled) |
| `git ls-remote https://github.com/<org>/<private-repo> \| head -1` | a commit hash |
| `aws sts get-caller-identity` | `…assumed-role/sbx-<modal profile>-<env>/sbx-t1` (if AWS is enabled) |
| `claude -p "say ok" </dev/null` | `ok` (if Claude is enabled) |
| `codex exec --skip-git-repo-check "say ok" </dev/null` | `ok` (if Codex is enabled) |
| `timeout 6 tailscale nc <gateway-host> 8318 </dev/null && echo reachable` | `reachable` (the model gateway) |
| `timeout 6 tailscale nc <gateway-host> 22 </dev/null \|\| echo blocked` | `blocked` |
| `timeout 6 tailscale nc <broker-host> 22 </dev/null \|\| echo blocked` | `blocked` (none of your machines) |

With two profiles, also check that a sandbox of one can't reach a sandbox of the other the same way.

## 4. Sleep and wake
1. Leave a file: `echo kept > /work/Hello-World/NOTE.md`.
2. `sbx sleep t1`. T3 shows `<prefix>t1` offline; Rex shows it unreachable. Archiving a thread in T3
   now fails: expected, its server is off.
3. `sbx up t1` (15–30 s). T3 reconnects by itself with the thread intact; Rex restores its sessions;
   `cat /work/Hello-World/NOTE.md` prints `kept`. No new pairing and no new Rex host.

## 5. Idle reaper
1. Set `[defaults.sandbox] idle_minutes = 2` in `~/.config/sbx/config.toml`. Make sure no thread is running.
2. Wait about 4 minutes. `sbx ls` shows `asleep`; `tail ~/.local/state/sbx/reap.log` shows why.
3. Set `idle_minutes` back. `sbx up t1` to continue.

## 6. Setup scripts, repo panes, Docker (optional)
- **Setup:** create `~/.config/sbx/profiles/P/setup.sh` (see `examples/setup.sh`) and/or
  `profiles/P/repos/Hello-World/setup.sh` (see `examples/repo-setup.sh`), then `sbx setup t1`: it prints the
  log and exit code. They also run on every boot; check `/var/lib/sbx/setup-status`.
- **Panes:** add `[profiles.P.repo.Hello-World] panes = [{ label = "dev", command = "python3 -m http.server 8000" }]`,
  then `sbx sleep t1 && sbx up t1`. The Rex session gets a `dev` pane running the command;
  `sbx run t1 -- cat /var/log/sbx-panes.log` shows what was started. Sleep and wake again: it is running again.
- **Docker:** add `[profiles.P.sandbox] docker = true`, then `sbx sleep t1 && sbx up t1` (the first wake
  installs Docker). `sbx run t1 -- docker run -d --name web -p 127.0.0.1:8080:80 nginx:alpine`, sleep and
  wake once more: `sbx run t1 -- docker ps` shows `web` up again.

## 7. Remove it
1. `sbx rm t1` refuses while T3 still lists threads, and names them. Archive them in T3 (the workspace
   must be awake) or pass `--force`.
2. It deletes the sandbox, its snapshots, its tailnet devices and the Rex host, and keeps the transcripts
   in `~/.local/state/sbx/archive/t1/`.
3. T3 → Settings → Connections → remove `<prefix>t1` (T3 can't do this for you).

## Where to look
| What | Where |
| --- | --- |
| Boot, T3 and Tailscale logs in a workspace | `sbx logs NAME` |
| Setup scripts | `sbx run NAME -- cat /var/log/sbx-setup.log` |
| Repo panes | `sbx run NAME -- cat /var/log/sbx-panes.log` |
| Docker | `sbx run NAME -- tail /var/log/dockerd.log` |
| What sleep stopped, and how long each step took | `sbx run NAME -- tail /var/log/sbx-stop.log` |
| Rex server log in a workspace | `sbx run NAME -- tail -50 /var/log/rex.log` |
| Reaper | `~/.local/state/sbx/reap.log` (broker host) |
| Model gateway | `~/.local/state/sbx/gateway.log` (gateway host) |
| AWS edge | Modal dashboard → app `sbx` → the sandbox → container `edge` |
| Workspaces | `sbx ls`; Modal dashboard → P's workspace / environment / `sbx` |
