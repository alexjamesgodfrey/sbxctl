#!/usr/bin/env python3
"""Detach and exec `t3 serve` as a sandbox user without shell-sourcing env files."""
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

    env = load_env(env_file)
    env["HOME"] = home
    env["USER"] = person
    env["LOGNAME"] = person
    env["T3CODE_NO_BROWSER"] = "1"
    env["T3CODE_SERVER_BROWSER_SANDBOX"] = "0"
    env.setdefault(
        "T3CODE_ENVIRONMENT_LABEL",
        env.get("SBX_NAME") or socket.gethostname(),
    )

    log_dir = os.path.dirname(log_file)
    if log_dir:
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        os.chown(log_dir, uid, gid)

    fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchown(fd, uid, gid)
        spawn_kwargs: dict[str, object] = {
            "cwd": home,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": fd,
            "stderr": fd,
            "close_fds": True,
            "start_new_session": True,
        }
        if os.geteuid() == 0 and (uid != 0 or gid != 0):
            spawn_kwargs["user"] = uid
            spawn_kwargs["group"] = gid
            spawn_kwargs["extra_groups"] = groups
        proc = subprocess.Popen(
            [t3_bin, "serve", "--host", "127.0.0.1", "--port", "3773", "--base-dir", t3_home],
            **spawn_kwargs,
        )
    finally:
        os.close(fd)

    pid_tmp = f"{pid_file}.tmp.{os.getpid()}"
    pfd = os.open(pid_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchown(pfd, uid, gid)
        os.write(pfd, f"{proc.pid}\n".encode("ascii"))
    finally:
        os.close(pfd)
    os.replace(pid_tmp, pid_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
