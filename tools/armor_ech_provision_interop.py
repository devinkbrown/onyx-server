#!/usr/bin/env python3
"""Exercise the TLS ECH provisioner with an independent loopback OpenSSL peer."""

from __future__ import annotations

import argparse
import os
import re
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

import armor_ech_interop as ech

ROOT = Path(__file__).resolve().parents[1]


def run_client(client: Path, port: int, ca_der: Path, initial_ech: Path,
               attempts: int, label: str) -> None:
    try:
        result = subprocess.run(
            (str(client), str(port), str(ca_der), str(initial_ech)),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=25,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{label}: provision client did not complete its bounded loopback run") from exc
    expected = f"PASS attempts={attempts}\n".encode("ascii")
    ech.check(
        result.returncode == 0 and result.stdout == b"" and result.stderr == expected,
        f"{label}: provision client did not report the expected attempt count",
        f"exit={result.returncode}; stdout_bytes={len(result.stdout)}; stderr_bytes={len(result.stderr)}",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    client = args.client.resolve()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    version = ech.run(openssl, "version").strip()
    ech.check(version.startswith("OpenSSL 4."), "ECH provisioning interop requires the supplied OpenSSL 4 binary")
    ech.run(openssl, "list", "-tls-signature-algorithms", expect=("mldsa65",))
    ech.run(openssl, "list", "-all-tls-groups", expect=(ech.GROUP,))

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="armor-ech-provision-", dir=cache) as temp:
            work = Path(temp)
            issuer = ech.authority(openssl, work, "ML-DSA-65")
            cover_cert, cover_key = ech.named_leaf(
                openssl, work, "ML-DSA-65", issuer, "provision-cover", ech.PUBLIC_NAME
            )
            private_cert, private_key = ech.named_leaf(
                openssl, work, "ML-DSA-65", issuer, "provision-private", ech.PRIVATE_NAME
            )
            ca_der = work / "CA.der"
            ca_der.write_bytes(ssl.PEM_cert_to_DER_cert(issuer[0].read_text(encoding="ascii")))

            used_ids: set[int] = set()
            _old_pem, _old_path, old_raw, old_id = ech.unique_openssl_ech_config(
                openssl, work, ech.HPKE_SUITES[0][0], "provision-old", used_ids
            )
            new_pem, _new_path, new_raw, new_id = ech.unique_openssl_ech_config(
                openssl, work, ech.HPKE_SUITES[0][0], "provision-new", used_ids
            )
            initial_ech = work / "INITIAL.ech"
            initial_ech.write_bytes(new_raw)
            ech.check(old_id != new_id, "ECH provision configs did not have distinct IDs")

            trace = work / "provision-msg.trace"
            server_log = work / "provision-server.log"
            addr = ech.address()
            port = int(addr.rsplit(":", 1)[1])
            with ech.process(
                server_log,
                openssl,
                "s_server",
                "-accept",
                addr,
                "-www",
                "-tls1_3",
                "-cert",
                cover_cert,
                "-key",
                cover_key,
                "-cert2",
                private_cert,
                "-key2",
                private_key,
                "-servername",
                ech.PRIVATE_NAME,
                "-groups",
                ech.GROUP,
                "-alpn",
                "irc",
                "-ech_key",
                new_pem,
                "-naccept",
                "3",
                "-msg",
                "-msgfile",
                trace,
            ) as server:
                ech.until(server, server_log, b"ACCEPT")
                run_client(client, port, ca_der, initial_ech, 1, "direct current ECH config")
                initial_ech.write_bytes(old_raw)
                run_client(client, port, ca_der, initial_ech, 2, "stale ECH config with authenticated retry")
                ech.until(server, server_log, b"SSL alert number 121")
                try:
                    server_status = server.wait(timeout=12)
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeError("OpenSSL listener did not stop after its three loopback accepts") from exc
                ech.check(server_status == 0, "OpenSSL listener did not exit cleanly after three accepts",
                          f"server_exit={server_status}")

            log = server_log.read_text(errors="replace")
            alert_count = len(re.findall(r"(?m)^.*SSL alert number 121\s*$", log))
            ech.check(alert_count == 1, "stale ECH attempt did not produce exactly one ech_required alert",
                      f"alert_count={alert_count}")
            raw_trace = trace.read_bytes()
            finished_count = len(ech.mldsa_trace.handshake_blocks(raw_trace, b"<<<", b"Finished"))
            ech.check(finished_count == 3, "OpenSSL trace did not contain all three incoming client Finished messages",
                      f"finished_count={finished_count}")
            ech.check_outer_ech_trace(raw_trace, [new_id, old_id, new_id], "ECH provisioner")
            ech.check_retry_encrypted_extensions(raw_trace, new_raw, [1], "stale ECH provisioner retry")
            print("PASS ECH provisioner direct=1 retry=2; loopback ML-DSA-65 proof and issuer verified")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor ECH provision interop: {exc}")
