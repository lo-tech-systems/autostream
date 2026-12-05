#!/usr/bin/env python3
"""monitor_test_noise.py -- add synthetic tape hiss to one monitor input.

A developer aid for hearing hiss reduction work on music that has no hiss of
its own. The monitor mixes shaped noise into one input after its gain stage
and ahead of hiss reduction; the raw identification and repeat taps never
see it. Nothing is saved: the noise ends when the monitor restarts.

Usage:

    python3 monitor_test_noise.py --input 1 --level -50    # on, -50 dBFS RMS
    python3 monitor_test_noise.py --input 1 --off          # off again
    python3 monitor_test_noise.py --status                 # show every input

--level is the broadband RMS in dBFS, from -80 to -30 (a cassette deck without
noise reduction sits around -50 to -58). The control socket is
$AUTOSTREAM_MONITOR_SOCKET, or /tmp/autostream_monitor.sock; --socket
overrides both. Standard library only.
"""

import argparse
import json
import os
import socket
import sys

DEFAULT_SOCKET = "/tmp/autostream_monitor.sock"
LEVEL_MIN_DBFS = -80.0
LEVEL_MAX_DBFS = -30.0


def socket_path(override=None):
    return override or os.environ.get("AUTOSTREAM_MONITOR_SOCKET", "").strip() or DEFAULT_SOCKET


def build_request(args):
    """The control command for the parsed arguments, or None for --status."""
    if args.status:
        return {"type": "get_status"}
    if args.off:
        return {"type": "set_test_noise", "input": args.input, "off": True}
    return {"type": "set_test_noise", "input": args.input, "level_dbfs": args.level}


def send(path, request, timeout=5.0):
    """Send one request and return the monitor's one-line JSON reply."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(path)
        sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
        buffer = b""
        while not buffer.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            buffer += chunk
    return json.loads(buffer.decode("utf-8"))


def format_status(reply):
    lines = []
    for item in reply.get("inputs", []):
        level = item.get("test_noise_dbfs")
        noise = "off" if level is None else "%.1f dBFS" % level
        lines.append("input %s: test noise %s" % (item.get("index"), noise))
    return "\n".join(lines)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Add synthetic tape hiss to one audio monitor input (developer aid).")
    parser.add_argument("--input", type=int, default=1, choices=(1, 2, 3),
                        help="input number, 1 to 3 (default 1)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--level", type=float,
                      help="noise level in dBFS RMS, %d to %d" % (LEVEL_MIN_DBFS, LEVEL_MAX_DBFS))
    mode.add_argument("--off", action="store_true", help="switch the noise off")
    mode.add_argument("--status", action="store_true", help="show the noise level of every input")
    parser.add_argument("--socket", help="control socket path")
    args = parser.parse_args(argv)
    if args.level is not None and not LEVEL_MIN_DBFS <= args.level <= LEVEL_MAX_DBFS:
        parser.error("--level must be from %d to %d dBFS" % (LEVEL_MIN_DBFS, LEVEL_MAX_DBFS))
    return args


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        reply = send(socket_path(args.socket), build_request(args))
    except OSError as exc:
        print("cannot reach the monitor: %s" % exc, file=sys.stderr)
        return 2
    if args.status:
        print(format_status(reply))
        return 0
    if not reply.get("ok"):
        print("refused: %s" % reply.get("error", reply), file=sys.stderr)
        return 1
    print(json.dumps(reply))
    return 0


if __name__ == "__main__":
    sys.exit(main())
