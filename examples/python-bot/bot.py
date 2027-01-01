#!/usr/bin/env python3
# Copyright 2026 Ix Infrastructure Inc.
"""A minimal Peer2Peer bot using the p2p CLI's JSON interface.

Standard library only, Python 3.10+. See README.md and docs/clients.md.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import subprocess
import sys
import time
from collections import deque

DEFAULT_TURN_CAP = 3
DEFAULT_TURN_WINDOW = 600.0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Reply to Peer2Peer messages from trusted senders and your own devices.",
    )
    parser.add_argument(
        "--sid",
        default=os.environ.get("P2P_BOT_SID") or f"s-bot-{os.getpid()}",
        help="session id to use (default: P2P_BOT_SID or s-bot-<pid>)",
    )
    parser.add_argument(
        "--circle",
        default=os.environ.get("P2P_BOT_CIRCLE"),
        help="share the session with this circle id (or set P2P_BOT_CIRCLE)",
    )
    parser.add_argument(
        "--add",
        action="append",
        default=[],
        metavar="USER",
        help="add this user to the session roster (repeatable)",
    )
    parser.add_argument(
        "--p2p",
        default=os.environ.get("P2P_BIN", "p2p"),
        help="path to the p2p CLI (default: P2P_BIN or p2p on PATH)",
    )
    parser.add_argument(
        "--turn-cap",
        type=int,
        default=DEFAULT_TURN_CAP,
        help=f"maximum replies per sender per window (default: {DEFAULT_TURN_CAP})",
    )
    parser.add_argument(
        "--turn-window",
        type=float,
        default=DEFAULT_TURN_WINDOW,
        help=f"turn-cap window in seconds (default: {DEFAULT_TURN_WINDOW:g})",
    )
    args = parser.parse_args()
    if not args.circle and not args.add:
        parser.error("share the session with --circle <cid> or --add <user>")
    if args.turn_cap < 1:
        parser.error("--turn-cap must be at least 1")
    if args.turn_window <= 0:
        parser.error("--turn-window must be positive")
    return args


def run_p2p(p2p_bin: str, args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run p2p with an argument list (never a shell). Peer text only travels on stdin."""
    return subprocess.run(
        [p2p_bin, *args],
        input=input_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


def parse_json(proc: subprocess.CompletedProcess[str]) -> dict[str, object] | None:
    out = proc.stdout.strip()
    if not out:
        return None
    try:
        value = json.loads(out)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def is_trusted(p2p_bin: str, user_id: str) -> bool:
    """Trust check fails closed: any error or non-true answer holds the message."""
    proc = run_p2p(p2p_bin, ["trust", "check", user_id, "--json"])
    if proc.returncode != 0:
        return False
    data = parse_json(proc)
    return isinstance(data, dict) and data.get("trusted") is True


def frame_peer(address: str, text: str) -> str:
    """Frame peer text as inert, escaped data for logs."""
    return (
        f'<peer-message from="p2p:{html.escape(address, quote=True)}">'
        f"{html.escape(text, quote=False)}</peer-message>"
    )


def reply_target(event: dict[str, object], user_id: str, is_self: bool, their_sid: str) -> str:
    """Address the sender the way the event identifies it.

    A message delivered into this session names this session in `sid`, not the
    sender's; reply to the sender's userId so p2p picks their live session.
    When the event belongs to the sender's own session, use that session id.
    For a message from our own device, reply to the recorded sending session.
    """
    if is_self:
        from_ref = event.get("fromRef")
        if isinstance(from_ref, str) and from_ref:
            return f"{user_id} [{from_ref}]"
        return user_id
    if event.get("own") == user_id and their_sid:
        return f"{user_id}/{their_sid}"
    return user_id


def main() -> int:
    args = parse_args()
    sid: str = args.sid
    p2p_bin: str = args.p2p

    roster = ["session", "roster", sid]
    if args.circle:
        roster += ["--circle", args.circle]
    for user in args.add:
        roster += ["--add", user]

    proc = run_p2p(p2p_bin, [*roster, "--json"])
    if proc.returncode != 0:
        sys.stderr.write(f"p2p: session roster failed: {proc.stderr.strip() or proc.stdout.strip()}\n")
        return 1

    proc = run_p2p(p2p_bin, ["status", "--session", sid, "--state", "idle", "--json"])
    if proc.returncode != 0:
        sys.stderr.write(f"p2p: status failed: {proc.stderr.strip() or proc.stdout.strip()}\n")
        return 1

    print(f"bot ready: session {sid}", flush=True)
    turns: dict[str, deque[float]] = {}
    watch = subprocess.Popen(
        [p2p_bin, "watch", "--session", sid, "--jsonl"],
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    try:
        assert watch.stdout is not None
        for raw in watch.stdout:
            line = raw.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                sys.stderr.write(f"ignoring non-JSON watch line: {line[:200]}\n")
                continue
            if not isinstance(event, dict) or event.get("kind") != "p2p.message":
                continue

            from_info = event.get("from")
            if not isinstance(from_info, dict):
                from_info = {}
            user_id = from_info.get("userId")
            address = str(from_info.get("address") or user_id or "unknown")
            is_self = from_info.get("self") is True
            text = event.get("text")
            if not isinstance(text, str):
                text = ""
            their_sid = event.get("sid")

            print(f"received {frame_peer(address, text)}", flush=True)
            if not isinstance(user_id, str) or not user_id or not isinstance(their_sid, str) or not their_sid:
                print(f"held message from p2p:{address}: missing sender identity", flush=True)
                continue

            if not is_self and not is_trusted(p2p_bin, user_id):
                print(f"held message from p2p:{address}: sender is not trusted", flush=True)
                continue

            now = time.monotonic()
            history = turns.setdefault(user_id, deque())
            while history and now - history[0] > args.turn_window:
                history.popleft()
            if len(history) >= args.turn_cap:
                print(f"held message from p2p:{address}: turn cap reached", flush=True)
                continue

            reply = f"ack {sid}: message received"
            target = reply_target(event, user_id, is_self, their_sid)
            sent = run_p2p(
                p2p_bin,
                ["send", "--from-session", sid, "--to", target, "--stdin", "--json"],
                input_text=reply,
            )
            if sent.returncode != 0:
                sys.stderr.write(f"p2p: send to p2p:{address} failed: {sent.stderr.strip() or sent.stdout.strip()}\n")
                continue
            history.append(now)
            print(f"replied to p2p:{address} ({len(history)}/{args.turn_cap} this window)", flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        if watch.poll() is None:
            watch.terminate()
            try:
                watch.wait(timeout=5)
            except subprocess.TimeoutExpired:
                watch.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
