#!/usr/bin/env python3
"""Detach and exec `t3 serve` as a sandbox user on a free loopback port."""
import os
import pwd
import socket
import subprocess
import sys


def load_env(path: str) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path or not os.path.exists(path):
        return env
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            if not key or any(c.isspace() for c in key):
                continue
            env[key] = val
    return env


def can_bind(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def answers_on_loopback(port: int) -> bool:
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.settimeout(0.1)
    try:
        return cli.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False
    finally:
        cli.close()


def pick_port(start: int = 3773, window: int = 100) -> int:
    for port in range(start, start + window):
        if can_bind(port) and not answers_on_loopback(port):
            return port
    raise RuntimeError(f"no free loopback port in {start}..{start + window - 1}")


def main() -> int:
    if len(sys.argv) != 8:
        sys.stderr.write(
            "usage: launch.py PERSON HOME ENV_FILE T3_BIN T3_HOME PID_FILE LOG_FILE\n"
        )
        return 2

    person, home, env_file, t3_bin, t3_home, pid_file, log_file = sys.argv[1:8]
    pw = pwd.getpwnam(person)
    uid = pw.pw_uid
    gid = pw.pw_gid
    groups = os.getgrouplist(person, gid)
    as_other = os.geteuid() == 0 and (uid != 0 or gid != 0)

    env = load_env(env_file)
    env["HOME"] = home
    env["USER"] = person
    env["LOGNAME"] = person
    env["T3CODE_NO_BROWSER"] = "1"
    env["T3CODE_SERVER_BROWSER_SANDBOX"] = "0"
    env.setdefault(
        "T3CODE_ENVIRONMENT_LABEL",
        env.get("SBX_T3_LABEL") or env.get("SBX_NAME") or socket.gethostname(),
    )

    cwd = next(
        (d for d in (env.get("SBX_WORKDIR", ""), "/work", home) if d and os.path.isdir(d)),
        home,
    )
    port = pick_port()

    log_dir = os.path.dirname(log_file)
    if log_dir:
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        if as_other:
            os.chown(log_dir, uid, gid)

    fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if as_other:
            os.fchown(fd, uid, gid)
        spawn_kwargs: dict[str, object] = {
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": fd,
            "stderr": fd,
            "close_fds": True,
            "start_new_session": True,
        }
        if as_other:
            spawn_kwargs["user"] = uid
            spawn_kwargs["group"] = gid
            spawn_kwargs["extra_groups"] = groups
        proc = subprocess.Popen(
            [t3_bin, "serve", "--host", "127.0.0.1", "--port", str(port), "--base-dir", t3_home],
            **spawn_kwargs,
        )
    finally:
        os.close(fd)

    pid_dir = os.path.dirname(pid_file)
    if pid_dir:
        os.makedirs(pid_dir, mode=0o700, exist_ok=True)
        if as_other:
            os.chown(pid_dir, uid, gid)

    pid_tmp = f"{pid_file}.tmp.{os.getpid()}"
    pfd = os.open(pid_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if as_other:
            os.fchown(pfd, uid, gid)
        os.write(pfd, f"{proc.pid}\n".encode("ascii"))
    finally:
        os.close(pfd)
    os.replace(pid_tmp, pid_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
