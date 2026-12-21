#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify loopback HTTP/3 headers and response bytes independently of curl --write-out."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import selectors
import ssl
import subprocess
import tempfile
import time


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


@contextmanager
def listener(binary: Path, work: Path, retry: bool):
    command = [binary, "--local-cert"]
    if retry:
        command.append("--retry")
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, cwd=work,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            # Read both lines without assuming one write per read.
            with selectors.DefaultSelector() as sel:
                sel.register(process.stdout, selectors.EVENT_READ)
                output = bytearray()
                deadline = time.monotonic() + 10
                while output.count(b"\n") < 2:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0 and sel.select(remaining), "listener startup timed out")
                    chunk = os.read(process.stdout.fileno(), 4096)
                    require(chunk and len(output) + len(chunk) <= 4096, "bad fixture output")
                    output.extend(chunk)
            match = re.fullmatch(rb"PORT=([1-9][0-9]{0,4})\nCERT=([a-f0-9]{2,2048})\n", output)
            require(match and int(match[1]) <= 65535, "missing fixture certificate or port")
            cert = work / "public.pem"
            cert.write_text(ssl.DER_cert_to_PEM_cert(bytes.fromhex(match[2].decode("ascii"))),
                            encoding="ascii")
            yield int(match[1]), cert
            require(process.poll() is None, "listener stopped during HTTP/3 requests")
        finally:
            process.kill()


def large(size: int) -> bytes:
    # 26 distinct lines of 63 printable ASCII characters plus a newline.
    block = b"".join(bytes(range(33 + row, 96 + row)) + b"\n" for row in range(26))
    return (block * (1 + size // len(block)))[:size]


def exchange(curl: Path, work: Path, port: int, cert: Path):
    cases = [
        ("/", 200, b"onyx quic ok\n"),
        ("/big?n=65536", 200, large(65536)),
        ("/nonexistent", 404, b"not found\n"),
        ("/big?n=262144", 200, large(262144)),
        ("/big?n=1048576", 200, large(1048576)),
    ]
    command = [
        curl, "--disable", "--fail-early", "--http3-only", "--silent", "--show-error", "--noproxy", "*",
        "--max-time", "15", "--resolve", f"localhost:{port}:127.0.0.1",
        "--cacert", cert, "--dump-header", "-",
    ]
    for i, (path, _, _) in enumerate(cases):
        command.extend(["--output", str(work / f"body-{i}"), f"https://localhost:{port}{path}"])
    reply = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, cwd=work, timeout=35)
    require(reply.returncode == 0, f"curl failed with exit {reply.returncode}")
    statuses = re.findall(rb"^HTTP/3 ([0-9]{3})[ \t]*\r?$", reply.stdout, re.MULTILINE)
    require([int(code) for code in statuses] == [code for _, code, _ in cases],
            "missing or unexpected HTTP/3 status")
    for i, (_, _, expected) in enumerate(cases):
        require((work / f"body-{i}").read_bytes() == expected, f"response {i} body mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True, help="quic_interop_server executable")
    parser.add_argument("--curl", type=Path, required=True, help="HTTP/3-enabled curl")
    args = parser.parse_args()
    cache = Path(__file__).resolve().parents[1] / ".zig-cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    for retry in (False, True):
        with tempfile.TemporaryDirectory(dir=cache, prefix="armor-http3-") as directory:
            work = Path(directory)
            with listener(args.server.resolve(strict=True), work, retry) as (port, cert):
                exchange(args.curl.resolve(strict=True), work, port, cert)
        print(f"PASS retry={int(retry)} verified localhost HTTP/3 statuses=5 exact_bodies=5")


if __name__ == "__main__":
    main()
