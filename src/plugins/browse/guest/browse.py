#!/usr/bin/env python3
"""browse, inside a sandbox (installed as /usr/local/bin/browse).

browse's command and its MCP server talk to a relay on loopback, and the relay has the browser.
A sandbox has neither: the browser is on a person's own machine, which lends it to the sandbox
while that person is connected. Their connection puts a socket here that leads to it
(/run/sbx-lend/browse/<account>.sock).

So this runs the real browse (/opt/browse/bin/browse) against a loopback port of its own, and
carries what browse sends there to the caller's socket.

Whose browser: the account that runs this. The sandbox itself (root, which its agents run as)
uses the browser of the person who made the sandbox, or of the one other person who is lending
theirs when that person isn't.
"""
import json
import os
import pwd
import signal
import socket
import subprocess
import sys
import threading
import time

REAL = os.environ.get("SBX_BROWSE_REAL", "/opt/browse/bin/browse")
LENT = os.environ.get("SBX_BROWSE_LENT", "/run/sbx-lend/browse")
ABOUT = os.environ.get("SBX_BROWSE_ABOUT", "/etc/sbx-browse.json")
# Commands that set browse up on a machine with a browser: not this one.
LOCAL_ONLY = {"install", "serve", "pair", "set", "update", "uninstall", "restart", "extension"}


def about():
    try:
        with open(ABOUT) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def connect(account):
    """A connection to the browser `account` lends, or None when their machine isn't connected."""
    if not account:
        return None
    path = os.path.join(LENT, account + ".sock")
    try:
        # Everyone in the sandbox can make a socket in that directory: one called after a person
        # is theirs only when their own connection made it.
        if os.stat(path).st_uid != pwd.getpwnam(account).pw_uid:
            return None
    except (OSError, KeyError):
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        return s
    except OSError:
        s.close()
        return None


def lender():
    """(connection, why not): the browser to use, or None and what to tell the caller."""
    me = pwd.getpwuid(os.geteuid()).pw_name
    info = about()
    sandbox = info.get("sandbox") or "this sandbox"
    name = info.get("sandbox") or "NAME"
    if me != "root":
        found = connect(me)
        if found:
            return found, ""
        return None, (
            f"No browser is lent to {sandbox} for {me}. On {me}'s own machine: `sbx browse setup` once, then `sbx up {name}`; "
            f"`sbx browse attach {name}` when the sandbox is someone else's, or was detached."
        )
    owner = info.get("owner") or ""
    found = connect(owner)
    if found:
        return found, ""
    others = []
    try:
        entries = sorted(os.listdir(LENT))
    except OSError:
        entries = []
    for entry in entries:
        if not entry.endswith(".sock") or entry[:-5] == owner:
            continue
        s = connect(entry[:-5])
        if s:
            others.append((entry[:-5], s))
    if len(others) == 1:
        return others[0][1], ""
    for _, s in others:
        s.close()
    if others:
        names = ", ".join(n for n, _ in others)
        return None, f"Several people lend {sandbox} a browser ({names}) and none of them made it. Run browse from the account of the one whose browser to use."
    who = owner or "the person who made it"
    return None, (
        f"No browser is lent to {sandbox}: {who}'s machine isn't connected, or doesn't lend its browser. On {who}'s own machine: "
        f"`sbx browse setup` once, then `sbx up {name}`. Someone else can lend theirs with `sbx browse attach {name}`."
    )


_version = None


def real_version():
    global _version
    if _version is None:
        try:
            _version = subprocess.run([REAL, "version"], capture_output=True, text=True, timeout=10).stdout.strip() or "0"
        except (OSError, subprocess.SubprocessError):
            _version = "0"
    return _version


def refuse(conn, why):
    """Answer one request as a relay would that has no browser: browse shows the caller `why`."""
    try:
        conn.settimeout(10)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            head += chunk
        line = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        path = line[1].split("?", 1)[0] if len(line) > 1 else ""
        if path == "/version":
            # browse asks this first, and only says "no relay" when it doesn't answer.
            status = "200 OK"
            body = {
                "version": real_version(), "buildId": "", "instanceId": "sbx-no-browser", "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "pid": 0, "managed": False, "shutdownProtocol": 2, "runtime": "rust", "extensionProtocol": {"min": 3, "version": 3}, "pairing": "opencode-browser-pairing-v3",
            }
        else:
            status = "503 Service Unavailable"
            body = {"error": why}
        data = json.dumps(body).encode()
        conn.sendall(f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode() + data)
    except OSError:
        pass
    finally:
        conn.close()


def pump(source, sink):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            sink.sendall(data)
    except OSError:
        pass
    finally:
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def carry(conn):
    upstream, why = lender()
    if upstream is None:
        refuse(conn, why)
        return
    back = threading.Thread(target=pump, args=(upstream, conn), daemon=True)
    back.start()
    pump(conn, upstream)
    back.join()
    conn.close()
    upstream.close()


def accept(listener):
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=carry, args=(conn,), daemon=True).start()


def main():
    args = sys.argv[1:]
    if args and args[0] in LOCAL_ONLY:
        sys.stderr.write(
            f"browse: `{args[0]}` is for a machine with a browser. In a sandbox, browse uses the browser of your own machine: "
            "run `sbx browse setup` there (`sbx browse pair` to pair a browser with it).\n"
        )
        return 2
    if not os.access(REAL, os.X_OK):
        sys.stderr.write(f"browse: {REAL} is missing (see /var/log/browse-install.log); `sbx up` installs it\n")
        return 127
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    threading.Thread(target=accept, args=(listener,), daemon=True).start()
    env = dict(os.environ)
    env["OPENCODE_BROWSER_PORT"] = str(listener.getsockname()[1])
    # There is no relay to start here, and the binary is the sandbox image's to update.
    env["OPENCODE_BROWSER_AUTOSTART"] = "0"
    env["OPENCODE_BROWSER_AUTO_UPDATE"] = "off"
    child = subprocess.Popen([REAL] + args, env=env)

    def passed(signum, _frame):
        try:
            child.send_signal(signum)
        except OSError:
            pass

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, passed)
    while True:
        try:
            code = child.wait()
            break
        except InterruptedError:
            continue
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main())
