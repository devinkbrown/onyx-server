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


def run_client(client: Path, port: int, ca_der: Path, binding_input: Path,
               attempts: int, label: str, svcb: bool = False) -> None:
    command = (str(client), str(port), str(ca_der), str(binding_input))
    if svcb:
        command += ("--svcb",)
    try:
        result = subprocess.run(
            command,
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


def run_refusal_client(client: Path, port: int, ca_der: Path, binding_input: Path,
                       label: str, svcb: bool = False) -> None:
    command = (str(client), str(port), str(ca_der), str(binding_input))
    if svcb:
        command += ("--svcb",)
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=25,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{label}: provision client did not complete its bounded refusal") from exc
    ech.check(
        result.returncode == 1 and result.stdout == b"" and
        result.stderr == b"armor_ech_provision_client: NoRetryConfigs\n",
        f"{label}: provision client did not fail closed without retry configs",
        f"exit={result.returncode}; stdout_bytes={len(result.stdout)}; stderr_bytes={len(result.stderr)}",
    )


def dns_wire_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    if not labels or any(not label or len(label.encode("ascii")) > 63 for label in labels):
        raise RuntimeError("invalid test SVCB target name")
    return b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\x00"


def svcb_rdata(priority: int, target: str, params: tuple[tuple[int, bytes], ...]) -> bytes:
    encoded = bytearray(priority.to_bytes(2, "big") + dns_wire_name(target))
    previous = -1
    for key, value in params:
        if key <= previous or not 0 <= key <= 0xFFFF or len(value) > 0xFFFF:
            raise RuntimeError("invalid test SVCB parameter ordering or length")
        encoded += key.to_bytes(2, "big")
        encoded += len(value).to_bytes(2, "big")
        encoded += value
        previous = key
    if len(encoded) > 0xFFFF:
        raise RuntimeError("test SVCB RDATA exceeds its u16 frame")
    return bytes(encoded)


def svcb_rdata_list(port: int, ech_list: bytes) -> bytes:
    # Priority 1 is intentionally unusable: it requires unknown key 99 and
    # advertises h3, while this caller requests irc. Its ECH value is always
    # from the same fixture (old for stale tests, never new as a decoy).
    decoy = svcb_rdata(1, "alternate.test", (
        (0, b"\x00\x01\x00\x63"),  # mandatory: alpn and absent key 99
        (1, b"\x02h3"),
        (5, ech_list),
    ))
    usable = svcb_rdata(2, "alternate.test", (
        (1, b"\x03irc"),
        (3, port.to_bytes(2, "big")),
        (5, ech_list),
    ))
    records = (decoy, usable)
    if len(records) > 32 or sum(map(len, records)) > 0xFFFF:
        raise RuntimeError("test SVCB RRset exceeds the bounded authenticated RDATA budget")
    return b"".join(len(record).to_bytes(2, "big") + record for record in records)


def check_no_key_refusal_trace(trace: bytes, expected_id: int, cover_cert: Path) -> None:
    label = "no-key ECH refusal"
    ech.check_outer_ech_trace(trace, [expected_id], label)

    server_hellos = ech.mldsa_trace.handshake_blocks(trace, b">>>", b"ServerHello")
    ech.check(len(server_hellos) == 1, f"{label}: expected one direct ServerHello",
              f"server_hello_count={len(server_hellos)}")
    hello = ech.mldsa_trace.handshake_body(server_hellos[0], 2)
    ech.check(len(hello) >= 38, f"{label}: ServerHello was truncated")
    pos = 34
    session_id_len = hello[pos]
    pos += 1
    ech.check(pos + session_id_len + 5 <= len(hello), f"{label}: ServerHello session was truncated")
    pos += session_id_len + 3  # legacy session ID, cipher suite and compression method
    extensions = ech.mldsa_trace.parse_extension_vector(hello[pos:])
    key_share = extensions.get(51, b"")
    ech.check(extensions.get(43) == b"\x03\x04" and len(key_share) >= 4 and
              int.from_bytes(key_share[:2], "big") == 0x11EC and
              int.from_bytes(key_share[2:4], "big") == len(key_share) - 4,
              f"{label}: no complete X25519MLKEM768 TLS 1.3 key share",
              f"supported_versions={extensions.get(43)!r}; key_share={key_share[:4].hex()}")

    server_finished = ech.mldsa_trace.handshake_blocks(trace, b">>>", b"Finished")
    client_finished = ech.mldsa_trace.handshake_blocks(trace, b"<<<", b"Finished")
    ech.check(len(server_finished) == len(client_finished) == 1,
              f"{label}: expected one complete server/client Finished exchange",
              f"server_finished={len(server_finished)}; client_finished={len(client_finished)}")

    certificates = ech.mldsa_trace.handshake_blocks(trace, b">>>", b"Certificate")
    ech.check(len(certificates) == 1, f"{label}: expected the verified cover certificate")
    cert_entries = ech.mldsa_trace.certificate_from_tls13_body(
        ech.mldsa_trace.handshake_body(certificates[0], 11)
    )
    expected_cert = ssl.PEM_cert_to_DER_cert(cover_cert.read_text(encoding="ascii"))
    ech.check(cert_entries == [expected_cert], f"{label}: server did not present the cover certificate")
    ech.mldsa_trace.check_server_certificate_verify(trace, 0x0905)

    ee_messages = ech.mldsa_trace.handshake_blocks(trace, b">>>", b"EncryptedExtensions")
    ech.check(len(ee_messages) == 1, f"{label}: expected one EncryptedExtensions message")
    ee = ech.mldsa_trace.parse_extension_vector(
        ech.mldsa_trace.handshake_body(ee_messages[0], 8)
    )
    ech.check(0xFE0D not in ee, f"{label}: no-key listener supplied an ECH retry config")
    ech.check(ee.get(16) == b"\x00\x04\x03irc", f"{label}: expected negotiated ALPN irc")

    application_records = [
        (direction, position) for direction in (b"<<<", b">>>")
        for position, content_type in ech.mldsa_trace.inner_content_blocks(trace, direction)
        if content_type == b"\x17"
    ]
    ech.check(not application_records, f"{label}: refusal reached TLS application data",
              f"application_records={len(application_records)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--svcb", action="store_true",
                        help="supply authenticated local ServiceMode RDATA instead of a raw ECHConfigList")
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
            if not args.svcb:
                initial_ech.write_bytes(new_raw)
            ech.check(old_id != new_id, "ECH provision configs did not have distinct IDs")

            trace = work / "provision-msg.trace"
            server_log = work / "provision-server.log"
            addr = ech.address()
            port = int(addr.rsplit(":", 1)[1])
            current_input = work / ("CURRENT.svcb" if args.svcb else "INITIAL.ech")
            stale_input = work / ("STALE.svcb" if args.svcb else "INITIAL.ech")
            if args.svcb:
                current_rrset = svcb_rdata_list(port, new_raw)
                stale_rrset = svcb_rdata_list(port, old_raw)
                ech.check(new_raw not in stale_rrset,
                          "stale SVCB fixture leaked the current ECHConfigList in an incompatible decoy")
                current_input.write_bytes(current_rrset)
                stale_input.write_bytes(stale_rrset)
            else:
                current_input.write_bytes(new_raw)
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
                run_client(client, port, ca_der, current_input, 1, "direct current ECH config", args.svcb)
                if not args.svcb:
                    stale_input.write_bytes(old_raw)
                run_client(client, port, ca_der, stale_input, 2, "stale ECH config with authenticated retry", args.svcb)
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
            certificates = ech.mldsa_trace.handshake_blocks(raw_trace, b">>>", b"Certificate")
            chains = [ech.mldsa_trace.certificate_from_tls13_body(
                ech.mldsa_trace.handshake_body(message, 11)
            ) for message in certificates]
            private_der = ssl.PEM_cert_to_DER_cert(private_cert.read_text(encoding="ascii"))
            cover_der = ssl.PEM_cert_to_DER_cert(cover_cert.read_text(encoding="ascii"))
            ech.check(chains == [[private_der], [cover_der], [private_der]],
                      "direct, rejected and retried handshakes did not send the expected identities")
            ech.check_outer_ech_trace(raw_trace, [new_id, old_id, new_id], "ECH provisioner")
            ech.check_retry_encrypted_extensions(raw_trace, new_raw, [1], "stale ECH provisioner retry")

            refusal_trace = work / "provision-no-key-msg.trace"
            refusal_log = work / "provision-no-key-server.log"
            refusal_addr = ech.address()
            refusal_port = int(refusal_addr.rsplit(":", 1)[1])
            if args.svcb:
                refusal_input = work / "NO-KEY.svcb"
                refusal_input.write_bytes(svcb_rdata_list(refusal_port, new_raw))
            else:
                refusal_input = work / "NO-KEY.ech"
                refusal_input.write_bytes(new_raw)
            with ech.process(
                refusal_log,
                openssl,
                "s_server",
                "-accept",
                refusal_addr,
                "-www",
                "-tls1_3",
                "-cert",
                cover_cert,
                "-key",
                cover_key,
                "-groups",
                ech.GROUP,
                "-alpn",
                "irc",
                "-naccept",
                "1",
                "-msg",
                "-msgfile",
                refusal_trace,
            ) as server:
                ech.until(server, refusal_log, b"ACCEPT")
                run_refusal_client(
                    client,
                    refusal_port,
                    ca_der,
                    refusal_input,
                    "ECH rejection without retry configs",
                    args.svcb,
                )
                ech.until(server, refusal_log, b"SSL alert number 121")
                try:
                    server_status = server.wait(timeout=12)
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeError("no-key OpenSSL listener did not stop after its one loopback accept") from exc
                ech.check(server_status == 0, "no-key OpenSSL listener did not exit cleanly",
                          f"server_exit={server_status}")
            refusal_server_text = refusal_log.read_text(errors="replace")
            refusal_alert_count = len(re.findall(r"(?m)^.*SSL alert number 121\s*$", refusal_server_text))
            ech.check(refusal_alert_count == 1,
                      "no-key ECH attempt did not produce exactly one ech_required alert",
                      f"alert_count={refusal_alert_count}")
            check_no_key_refusal_trace(refusal_trace.read_bytes(), new_id, cover_cert)
            source = "SVCB" if args.svcb else "ECHConfigList"
            print(f"PASS ECH provisioner {source} direct=1 retry=2 no-key=refused; "
                  "loopback ML-DSA-65 proof and issuer verified")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor ECH provision interop: {exc}")
