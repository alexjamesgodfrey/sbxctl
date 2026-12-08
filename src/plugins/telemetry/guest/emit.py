#!/usr/bin/env python3
"""sbx-psp: emit Program Status Protocol (OSC 7501) updates inside a sandbox.

Sends the encoded OSC 7501 record (plus optional session/label metadata) to the
local telemetry daemon Unix socket ($SBX_PSP_SOCKET or /run/sbx/telemetry/psp.sock),
and optionally prints the OSC 7501 escape sequence to stdout when attached to a TTY.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import socket
import sys

PSP_STATES = ("idle", "working", "done", "blocked", "error", "clear")
PSP_KINDS = ("permission", "question", "auth")
NON_SPACE_ASCII_RE = re.compile(r"^[\x21-\x7e]+$")
PRINTABLE_ASCII_RE = re.compile(r"^[\x20-\x7e]+$")


def encode_osc7501(
    state: str,
    record_id: str | None = None,
    kind: str | None = None,
    progress: int | None = None,
    app: str | None = None,
    title: str | None = None,
    msg: str | None = None,
) -> str:
    if state not in PSP_STATES:
        raise ValueError(f"invalid state {state!r}; expected one of {', '.join(PSP_STATES)}")
    if kind is not None:
        if kind not in PSP_KINDS:
            raise ValueError(f"invalid kind {kind!r}; expected one of {', '.join(PSP_KINDS)}")
        if state != "blocked":
            raise ValueError("--kind is only valid when --state=blocked")
    if progress is not None:
        if progress < 0 or progress > 100:
            raise ValueError("--progress must be between 0 and 100")
        if state not in ("working", "blocked"):
            raise ValueError("--progress is only valid when --state is working or blocked")

    parts = [f"state={state}"]
    if record_id is not None:
        segs = record_id.split("/")
        if (
            not record_id
            or len(record_id.encode("utf-8")) > 128
            or len(segs) > 8
            or any(not s or not NON_SPACE_ASCII_RE.match(s) or s in (".", "..") for s in segs)
        ):
            raise ValueError(f"invalid --id {record_id!r}")
        parts.append(f"id={record_id}")
    if kind is not None:
        parts.append(f"kind={kind}")
    if progress is not None:
        parts.append(f"progress={progress}")
    if app is not None:
        if not app or len(app.encode("utf-8")) > 32 or not PRINTABLE_ASCII_RE.match(app):
            raise ValueError(f"invalid --app {app!r}")
        parts.append(f"app={app}")
    if title is not None:
        tb = title.encode("utf-8")
        if len(tb) > 192:
            raise ValueError("--title exceeds 192 UTF-8 bytes")
        parts.append(f"title={base64.b64encode(tb).decode('ascii')}")
    if msg is not None:
        mb = msg.encode("utf-8")
        if len(mb) > 2048:
            raise ValueError("--msg exceeds 2048 UTF-8 bytes")
        parts.append(f"msg={base64.b64encode(mb).decode('ascii')}")

    seq = f"\x1b]7501;{':'.join(parts)}\x1b\\"
    if len(seq.encode("utf-8")) > 4096:
        raise ValueError("encoded OSC 7501 sequence exceeds 4096 bytes")
    return seq


def send_socket(sock_path: str, payload: bytes) -> bool:
    if not sock_path or not os.path.exists(sock_path):
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(2.0)
        sock.connect(sock_path)
        sock.sendall(payload)
        return True
    except OSError:
        return False
    finally:
        sock.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sbx-psp", description="Emit OSC 7501 Program Status Protocol updates")
    parser.add_argument("--state", choices=PSP_STATES, help="Operational state")
    parser.add_argument("--id", dest="record_id", help="Slash-delimited sub-record path")
    parser.add_argument("--kind", choices=PSP_KINDS, help="Blocked reason (only with --state=blocked)")
    parser.add_argument("--progress", type=int, help="Completion 0..100 (with working or blocked)")
    parser.add_argument("--app", help="Application identifier (<= 32 ASCII chars)")
    parser.add_argument("--title", help="Short summary title (<= 192 UTF-8 bytes)")
    parser.add_argument("--msg", help="Detailed status message (<= 2048 UTF-8 bytes)")
    parser.add_argument("--session", help="Session identifier override for daemon tracking")
    parser.add_argument("--label", help="Human-readable pane/session label")
    parser.add_argument("--pid", type=int, help="Process ID owning this status (0 disables PID liveness pruning)")
    parser.add_argument("--no-pid", action="store_true", help="Disable PID liveness pruning (sets pid=null)")
    parser.add_argument("--stdin", action="store_true", help="Forward raw OSC 7501 sequences from stdin")
    parser.add_argument("--tty", action="store_true", help="Always write OSC 7501 escape sequence to stdout")
    parser.add_argument("--no-tty", action="store_true", help="Do not write OSC 7501 escape sequence to stdout")
    parser.add_argument("--socket", default=os.environ.get("SBX_PSP_SOCKET", "/run/sbx/telemetry/psp.sock"))
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    effective_pid: int | None
    if args.no_pid or (args.pid is not None and args.pid <= 0):
        effective_pid = None
    elif args.pid is not None:
        effective_pid = args.pid
    else:
        ppid = os.getppid()
        effective_pid = ppid if ppid > 1 else None

    effective_session = args.session or (f"pid:{effective_pid}" if effective_pid is not None else "local")

    def build_wire(osc_text: str) -> bytes:
        obj: dict[str, object] = {
            "osc": osc_text,
            "session": effective_session,
            "pid": effective_pid,
        }
        if args.label:
            obj["label"] = args.label
        return (json.dumps(obj) + "\n").encode("utf-8")

    if args.stdin:
        raw = sys.stdin.read()
        if not raw:
            return 0
        send_socket(args.socket, build_wire(raw))
        if args.tty or (sys.stdout.isatty() and not args.no_tty):
            sys.stdout.write(raw)
            sys.stdout.flush()
        return 0

    if not args.state:
        parser.error("--state is required unless --stdin is used")

    try:
        seq = encode_osc7501(
            state=args.state,
            record_id=args.record_id,
            kind=args.kind,
            progress=args.progress,
            app=args.app,
            title=args.title,
            msg=args.msg,
        )
    except ValueError as err:
        sys.stderr.write(f"sbx-psp: {err}\n")
        return 2

    send_socket(args.socket, build_wire(seq))
    if args.tty or (sys.stdout.isatty() and not args.no_tty):
        sys.stdout.write(seq)
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
