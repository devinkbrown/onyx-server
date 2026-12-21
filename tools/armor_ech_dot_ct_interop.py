#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise signed CT v2 enforcement through authenticated DoT ECH.

The driver uses generated loopback identities and disposable signed policies.
It checks an accepted direct ECH session with two SCTs and observes the same
SCTs on both stale-config attempts. It also checks fail-closed handling for a
missing SCT, expired and withdrawn policies, wrong audience, and rollback.

    OPENSSL_CONF=/dev/null python3 -B tools/armor_ech_dot_ct_interop.py \
        --armor zig-out/bin/armor \
        --openssl /path/to/openssl-4.1.1
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import armor_ct_log_list as lists
import armor_ct_v2_interop as ct
import armor_ct_v2_tls as carriers
import armor_ech_dot_interop as dot
import armor_ech_interop as ech
import armor_mldsa_client_interop as trace_parser
import armor_quic_status_interop as vec

ROOT = Path(__file__).resolve().parents[1]
MIN_LOGS = 2
TRACE_LIMIT = 2_000_000
DELAY_SECONDS = 6.5


def check(condition: bool, reason: str) -> None:
    """Raise a bounded failure without attaching a TLS transcript."""
    if not condition:
        raise RuntimeError(reason)


def create_ct_fixtures(openssl: str, env: dict[str, str], work: Path,
                       ca_key: Path, leaf_pem: Path, *, now: int) -> tuple:
    """Create two X.509 SCTs and signed localhost policies using ML-DSA-65."""
    issuer_spki = work / "ct-issuer.spki.der"
    leaf_der_path = work / "origin-leaf.der"
    vec.openssl_text(openssl, env, work, "pkey", "-in", ca_key, "-pubout",
                     "-outform", "DER", "-out", issuer_spki)
    vec.openssl_text(openssl, env, work, "x509", "-in", leaf_pem, "-outform",
                     "DER", "-out", leaf_der_path)
    issuer_hash = hashlib.sha256(issuer_spki.read_bytes()).digest()
    leaf_der = leaf_der_path.read_bytes()
    tbs_der = ct.certificate_tbs(leaf_der)

    log_rows: list[dict[str, object]] = []
    sct_items: list[bytes] = []
    for name, scheme in (("ed25519", "ed25519"),
                         ("ecdsa", "ecdsa_secp256r1_sha256")):
        key_path, spki_path = ct.create_log(openssl, env, work, name, name)
        log_rows.append(lists.log_entry(
            ct.LOG_IDS[name], scheme, spki_path.read_bytes(),
            (now - 60) * 1000, (now + 3600) * 1000,
        ))
        sct_items.append(ct.create_sct(
            openssl, env, work, stem=f"origin-{name}-sct", log_id=ct.LOG_IDS[name],
            scheme=name, key_path=key_path, tbs_der=tbs_der, issuer_hash=issuer_hash,
            entry="x509", timestamp_ms=now * 1000,
        ))

    pin_key, pin_spki = lists.create_authority(
        openssl, env, work, "ML-DSA-65", stem="pin-ML-DSA-65",
    )

    def issue(label: str, version: int, logs: list[dict[str, object]], quorum: int,
              *, not_before: int = now - 60, expires: int = now + 3600,
              audience: str = "localhost") -> lists.SignedListFixture:
        payload = lists.policy_payload(version, logs, quorum, not_before, expires,
                                       aud=audience)
        return lists.write_signed_policy(
            openssl, env, work, pin_key, pin_spki, "ML-DSA-65", payload,
            stem=f"ct-{label}",
        )

    current = issue("current", 2, log_rows, MIN_LOGS)
    rollback = issue("rollback", 1, log_rows, MIN_LOGS)
    wrong_audience = issue("wrong-audience", 3, log_rows, MIN_LOGS,
                           audience="cover.example.test")
    withdrawn = issue("withdrawn", 3, [], 0)
    expired = issue("expired", 3, log_rows, MIN_LOGS, expires=now - 1)
    return (current, rollback, wrong_audience, withdrawn, expired,
            ct.trans_item_list(sct_items), ct.trans_item_list(sct_items[:1]), leaf_der)


@contextlib.contextmanager
def ct_origin_server(openssl: str, work: Path, cert: Path, key: Path, ech_pem: Path,
                     sct_list: bytes | None, accepts: int, label: str,
                     trace_path: Path):
    """OpenSSL 4.1.1 ECH origin with an optional CertificateEntry CT extension."""
    log = work / f"{label}.origin.log"
    addr = ech.address()
    command = [
        openssl, "s_server", "-accept", addr, "-www", "-tls1_3", "-cert", str(cert),
        "-key", str(key), "-groups", ech.GROUP, "-ciphersuites", ech.SUITES[0],
        "-alpn", "irc", "-ech_key", str(ech_pem), "-naccept", str(accepts),
        "-msg", "-msgfile", str(trace_path),
    ]
    if sct_list is not None:
        carriers.serverinfo(work, sct_list)
        command.extend(("-serverinfo", str(work / "serverinfo.pem")))

    manager = ech.process(log, *command)
    server = manager.__enter__()
    try:
        ech.until(server, log, b"ACCEPT")
        yield addr, server, log
        try:
            status = server.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{label}: OpenSSL endpoint did not observe {accepts} connection(s)") from exc
        check(status == 0, f"{label}: OpenSSL endpoint exited unsuccessfully")
    finally:
        manager.__exit__(None, None, None)


def invoke_client(armor: Path, qemu: str | None, dot_server: dot.DoTServer,
                  resolver_ca: Path, origin_ca: Path, fixture: lists.SignedListFixture,
                  env: dict[str, str], *, expected: tuple[str, str] | None,
                  checkpoint: str | None = None,
                  connect_port: int | None = None,
                  private_values: tuple[str, ...] = ()) -> dict:
    client_args = list(dot.client_command(armor, qemu, dot_server.port, resolver_ca, origin_ca))
    if connect_port is not None:
        connect_index = client_args.index("-connect")
        client_args[connect_index + 1] = f"localhost:{connect_port}"
    command = (*client_args,
               "-ct-list", str(fixture.list_path), "-ct-authority", str(fixture.authority_path),
               "-ct-checkpoint", checkpoint or fixture.checkpoint,
               "-ct-min-logs", str(MIN_LOGS))
    try:
        result = subprocess.run(
            command, cwd=fixture.list_path.parent, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35, check=False, text=True,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Armor DoT CT client did not complete its bounded loopback run") from exc

    check(len(result.stdout) <= vec.MAX_PROCESS_OUTPUT and
          len(result.stderr) <= vec.MAX_PROCESS_OUTPUT,
          "Armor DoT CT client produced oversized output")
    private = (dot.PRIVATE_NAME, dot.RESOLVER_NAME, dot.ALIAS_NAME, dot.SERVICE_NAME,
               "127.0.0.1", *private_values)
    if expected is None:
        check(result.returncode == 0 and result.stderr == "" and
              result.stdout.endswith("\n") and result.stdout.count("\n") == 1,
              "Armor DoT CT client did not return one successful JSON session "
              f"(exit={result.returncode}, stdout_bytes={len(result.stdout)}, "
              f"stderr_bytes={len(result.stderr)}, stderr_lines={result.stderr.count(chr(10))})")
        try:
            report = json.loads(result.stdout)
        except ValueError as exc:
            raise RuntimeError("Armor DoT CT client returned malformed success JSON") from exc
        check(type(report) is dict and
              json.dumps(report, separators=(",", ":")) + "\n" == result.stdout,
              "Armor DoT CT client did not return compact session JSON")
        return report

    check(result.returncode == 1 and result.stdout == "" and
          result.stderr.endswith("\n") and result.stderr.count("\n") == 1,
          "Armor DoT CT refusal did not return one bounded JSON diagnostic")
    check(all(value not in result.stderr for value in private if value),
          "Armor DoT CT diagnostic leaked a private fixture value")
    try:
        report = ech.check_diagnostic(result, exit_code=1)
    except RuntimeError as exc:
        raise RuntimeError("Armor DoT CT refusal violated the JSON diagnostic contract") from exc
    check((report.get("stage"), report.get("class")) == expected,
          "Armor DoT CT refusal had an unexpected stage/class "
          f"(expected={expected[0]}/{expected[1]}, "
          f"observed={report.get('stage')}/{report.get('class')})")
    return report


def assert_trace_file(path: Path, label: str) -> bytes:
    check(path.is_file(), f"{label}: TLS message trace was not created")
    size = path.stat().st_size
    check(0 < size <= TRACE_LIMIT, f"{label}: TLS message trace was empty or oversized")
    return path.read_bytes()


def assert_ct_offer(trace: bytes, expected_hellos: int, label: str) -> None:
    hellos = trace_parser.handshake_blocks(trace, b"<<<", b"ClientHello")
    check(len(hellos) == expected_hellos, f"{label}: wrong ClientHello count for CT offer")
    for message in hellos:
        extensions = trace_parser.parse_client_hello_extensions(
            trace_parser.handshake_body(message, 1),
        )
        check(extensions.get(52) == b"",
              f"{label}: ClientHello omitted or malformed transparency_info extension 52")


def assert_certificate_ct(trace: bytes, leaf_der: bytes, expected_scts: bytes | None,
                          expected_messages: int, label: str) -> None:
    certificates = trace_parser.handshake_blocks(trace, b">>>", b"Certificate")
    check(len(certificates) == expected_messages,
          f"{label}: unexpected number of observed Certificate messages "
          f"(expected={expected_messages}, observed={len(certificates)})")
    for message in certificates:
        body = trace_parser.handshake_body(message, 11)
        leaves = trace_parser.certificate_from_tls13_body(body)
        check(len(leaves) == 1 and leaves[0] == leaf_der,
              f"{label}: Certificate did not contain the sole expected origin leaf")
        check(len(body) >= 7 + len(leaf_der) + 2 and body[0] == 0 and
              int.from_bytes(body[4:7], "big") == len(leaf_der),
              f"{label}: malformed sole CertificateEntry boundary")
        entry_extensions = trace_parser.parse_extension_vector(body[7 + len(leaf_der):])
        observed_scts = entry_extensions.get(52)
        if expected_scts is None:
            check(observed_scts is None,
                  f"{label}: server supplied CT when the fixture omitted it")
        else:
            check(observed_scts == expected_scts,
                  f"{label}: CertificateEntry CT extension differed from the signed SCT fixture")


def assert_finished(trace: bytes, server_count: int, client_count: int, label: str) -> None:
    server = trace_parser.handshake_blocks(trace, b">>>", b"Finished")
    client = trace_parser.handshake_blocks(trace, b"<<<", b"Finished")
    check(len(server) == server_count and len(client) == client_count,
          f"{label}: Finished counts did not match the observed handshake outcome "
          f"(server={len(server)}, client={len(client)})")


class TwoEndpointForwarder(dot.DelayedOriginProxy):
    """Forward two client connections in order without changing TLS bytes."""

    def __init__(self, first_port: int, second_port: int):
        super().__init__(first_port, 0.0)
        self.upstream_ports = (first_port, second_port)
        self.upstream_connection_count = 0
        self.forwarded_ports: list[int] = []
        self.errors: list[str] = []
        self.relay_workers: list[threading.Thread] = []
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.thread = threading.Thread(target=self._serve, name="armor-two-origin-forwarder", daemon=True)

    def _serve(self) -> None:
        for upstream_port in self.upstream_ports:
            client = None
            upstream = None
            while not self.stop.is_set():
                try:
                    client, _peer = self.listener.accept()
                    break
                except socket.timeout:
                    continue
                except OSError:
                    return
            if client is None:
                return
            self.accepted += 1
            try:
                client.settimeout(12)
                upstream = socket.create_connection(("127.0.0.1", upstream_port), timeout=3)
                upstream.settimeout(12)
                self.connections.extend((client, upstream))
                self.upstream_connected = True
                self.upstream_connection_count += 1
                self.forwarded_ports.append(upstream_port)
                workers = (
                    threading.Thread(target=self._pump,
                                     args=(client, upstream, False), daemon=True),
                    threading.Thread(target=self._pump,
                                     args=(upstream, client, False), daemon=True),
                )
                for worker in workers:
                    worker.start()
                    self.relay_workers.append(worker)
            except (OSError, RuntimeError) as exc:
                self.errors.append(f"{type(exc).__name__} while opening a local upstream")
                for connection in (client, upstream):
                    if connection is not None:
                        try:
                            connection.close()
                        except OSError:
                            pass
                return

    def __exit__(self, _kind, _value, _traceback) -> None:
        for worker in self.relay_workers:
            worker.join(timeout=12)
            if worker.is_alive():
                self.errors.append("relay worker did not stop")
        self.stop.set()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            self.errors.append("accept worker did not stop")
        try:
            self.listener.setblocking(False)
            while True:
                try:
                    extra, _peer = self.listener.accept()
                except BlockingIOError:
                    break
                except OSError:
                    break
                self.accepted += 1
                self.errors.append("unexpected extra accepted connection")
                extra.close()
        finally:
            self.listener.close()
            for connection in self.connections:
                try:
                    connection.close()
                except OSError:
                    pass


def ct_command_fixture(armor: Path, qemu: str | None, openssl: str, work: Path,
                       resolver_identity: tuple[Path, Path], resolver_ca: Path,
                       origin_identity: tuple[Path, Path], origin_ca: Path, ech_pem: Path,
                       ech_list: bytes, fixture: lists.SignedListFixture, env: dict[str, str],
                       *, accepts: int, label: str, trace_name: str,
                       expected_diagnostic: tuple[str, str] | None = None,
                       attach_scts: bytes | None, expected_ech_ids: list[int],
                       expected_cert_messages: int = 1,
                       expected_server_finished: int = 1,
                       expected_client_finished: int = 1) -> tuple[dict, bytes]:
    trace_path = work / trace_name
    with ct_origin_server(openssl, work, origin_identity[0], origin_identity[1], ech_pem,
                          attach_scts, accepts, label, trace_path) as (origin_addr, _server, _log):
        endpoint_port = int(origin_addr.rsplit(":", 1)[1])
        with dot.DoTServer(resolver_identity[0], resolver_identity[1], ech_list,
                           endpoint_port) as dot_server:
            report = invoke_client(
                armor, qemu, dot_server, resolver_ca, origin_ca, fixture, env,
                expected=expected_diagnostic,
                private_values=(str(resolver_ca), str(origin_ca), str(endpoint_port)),
            )
            if expected_diagnostic is None:
                dot.check_success(report)
                dot.check_dot_success(dot_server, label=label)
            else:
                dot.check_dot_success(dot_server, label=label)
    trace = assert_trace_file(trace_path, label)
    ech.check_outer_ech_trace(trace, expected_ech_ids, label)
    assert_ct_offer(trace, len(expected_ech_ids), label)
    assert_certificate_ct(trace, origin_leaf_der(origin_identity[0], openssl, env, work),
                          attach_scts, expected_cert_messages, label)
    assert_finished(trace, expected_server_finished, expected_client_finished, label)
    return report, trace


def second_attempt_quorum_case(
    armor: Path, qemu: str | None, openssl: str, work: Path, env: dict[str, str],
    resolver_identity: tuple[Path, Path], resolver_ca: Path,
    origin_identity: tuple[Path, Path], origin_ca: Path, current_pem: Path,
    old_ech_list: bytes, current_ech_list: bytes, current_fixture: lists.SignedListFixture,
    current_scts: bytes, second_scts: bytes, leaf_der: bytes,
    expected_diagnostic: tuple[str, str] | None, label: str,
) -> dict:
    """Route stale and retry ECH attempts to distinct, matched local origins."""
    safe_label = label.lower().replace(" ", "-")
    first_work = work / f"{safe_label}-first"
    second_work = work / f"{safe_label}-second"
    first_work.mkdir(mode=0o700)
    second_work.mkdir(mode=0o700)
    first_trace_path = first_work / "origin.trace"
    second_trace_path = second_work / "origin.trace"

    with ct_origin_server(openssl, first_work, origin_identity[0], origin_identity[1],
                          current_pem, current_scts, 1, f"{label} first endpoint",
                          first_trace_path) as (first_addr, _first_server, _first_log):
        first_port = int(first_addr.rsplit(":", 1)[1])
        with ct_origin_server(openssl, second_work, origin_identity[0], origin_identity[1],
                              current_pem, second_scts, 1, f"{label} second endpoint",
                              second_trace_path) as (second_addr, _second_server, _second_log):
            second_port = int(second_addr.rsplit(":", 1)[1])
            check(first_port != second_port, f"{label}: local origin ports unexpectedly collided")
            with TwoEndpointForwarder(first_port, second_port) as forwarder:
                with dot.DoTServer(resolver_identity[0], resolver_identity[1], old_ech_list,
                                   forwarder.port) as dot_server:
                    report = invoke_client(
                        armor, qemu, dot_server, resolver_ca, origin_ca, current_fixture,
                        env, expected=expected_diagnostic,
                        private_values=(str(resolver_ca), str(origin_ca),
                                        str(first_port), str(second_port), str(forwarder.port)),
                    )
                    dot.check_dot_success(dot_server, label=label)
                    if expected_diagnostic is None:
                        dot.check_success(report)
                        check(report.get("ech_accepted") is True,
                              f"{label}: current ECH retry was not accepted")
            check(forwarder.accepted == 2 and forwarder.upstream_connection_count == 2 and
                  forwarder.forwarded_ports == [first_port, second_port] and not forwarder.errors,
                  f"{label}: forwarder did not route exactly the stale and retry attempts")

    first_trace = assert_trace_file(first_trace_path, f"{label} first endpoint")
    second_trace = assert_trace_file(second_trace_path, f"{label} second endpoint")
    current_id = ech.validate_single_ech_config_list(current_ech_list, "current ECH list")
    old_id = ech.validate_single_ech_config_list(old_ech_list, "stale ECH list")
    ech.check_outer_ech_trace(first_trace, [old_id], f"{label} first endpoint")
    ech.check_retry_encrypted_extensions(first_trace, current_ech_list, [0],
                                         f"{label} first endpoint")
    assert_ct_offer(first_trace, 1, f"{label} first endpoint")
    assert_certificate_ct(first_trace, leaf_der, current_scts, 1, f"{label} first endpoint")
    assert_finished(first_trace, 1, 1, f"{label} first endpoint")

    ech.check_outer_ech_trace(second_trace, [current_id], f"{label} second endpoint")
    ech.check_no_retry_encrypted_extensions(second_trace, f"{label} second endpoint")
    assert_ct_offer(second_trace, 1, f"{label} second endpoint")
    assert_certificate_ct(second_trace, leaf_der, second_scts, 1, f"{label} second endpoint")
    assert_finished(second_trace, 1, 0 if expected_diagnostic is not None else 1,
                    f"{label} second endpoint")
    return report


def origin_leaf_der(cert: Path, openssl: str, env: dict[str, str], work: Path) -> bytes:
    path = work / "observed-origin-leaf.der"
    vec.openssl_text(openssl, env, work, "x509", "-in", cert, "-outform", "DER", "-out", path)
    return path.read_bytes()


def preconnect_refusal(armor: Path, qemu: str | None, resolver_identity: tuple[Path, Path],
                       resolver_ca: Path, origin_ca: Path, fixture: lists.SignedListFixture,
                       expected: tuple[str, str], env: dict[str, str],
                       label: str, sentinel_port: int,
                       checkpoint: str | None = None) -> None:
    with dot.DoTServer(resolver_identity[0], resolver_identity[1], b"", sentinel_port) as dot_server:
        report = invoke_client(armor, qemu, dot_server, resolver_ca, origin_ca, fixture,
                               env, expected=expected, checkpoint=checkpoint,
                               connect_port=sentinel_port,
                               private_values=(str(resolver_ca), str(origin_ca), str(sentinel_port)))
        check(report.get("stage") == expected[0] and report.get("class") == expected[1],
              f"{label}: CT refusal stage/class changed")
        check(dot_server.connection_count == 0 and not dot_server.questions,
              f"{label}: invalid CT input reached the DoT resolver")


def run_delayed_long_policy(armor: Path, qemu: str | None, openssl: str, work: Path,
                            env: dict[str, str], resolver_identity: tuple[Path, Path],
                            resolver_ca: Path, origin_identity: tuple[Path, Path],
                            origin_ca: Path, current_ech_pem: Path,
                            current_ech_list: bytes, current_fixture: lists.SignedListFixture,
                            current_scts: bytes, leaf_der: bytes) -> None:
    trace_path = work / "long-policy-delayed-origin.trace"
    with ct_origin_server(openssl, work, origin_identity[0], origin_identity[1],
                          current_ech_pem, current_scts, 1,
                          "long-policy delayed origin", trace_path) as (origin_addr, _server, _log):
        upstream_port = int(origin_addr.rsplit(":", 1)[1])
        with dot.DelayedOriginProxy(upstream_port, DELAY_SECONDS) as proxy:
            with dot.DoTServer(resolver_identity[0], resolver_identity[1], current_ech_list,
                               proxy.port, ttl=600) as dot_server:
                wall_start = time.time()
                report = invoke_client(
                    armor, qemu, dot_server, resolver_ca, origin_ca, current_fixture,
                    env, expected=None,
                    private_values=(str(resolver_ca), str(origin_ca), str(proxy.port),
                                    str(upstream_port)),
                )
                wall_end = time.time()
                dot.check_success(report)
                dot.check_dot_success(dot_server, label="long-policy delayed origin")
                check(proxy.accepted == 1 and proxy.upstream_connected and proxy.response_delayed,
                      "long-policy control did not reach and hold the selected origin")
                check(proxy.delay_started_at is not None and proxy.delay_finished_at is not None and
                      proxy.delay_finished_at - proxy.delay_started_at >= DELAY_SECONDS,
                      "long-policy control did not hold the origin TLS flight long enough")
                check(wall_start < wall_end < current_fixture.payload["expires"],
                      "long-policy control did not finish before the signed expiry deadline")
    trace = assert_trace_file(trace_path, "long-policy delayed origin")
    current_id = ech.validate_single_ech_config_list(current_ech_list, "current ECH list")
    ech.check_outer_ech_trace(trace, [current_id], "long-policy delayed origin")
    assert_ct_offer(trace, 1, "long-policy delayed origin")
    assert_certificate_ct(trace, leaf_der, current_scts, 1, "long-policy delayed origin")
    assert_finished(trace, 1, 1, "long-policy delayed origin")


def run_delayed_expiry(armor: Path, qemu: str | None, openssl: str, work: Path,
                       env: dict[str, str], resolver_identity: tuple[Path, Path],
                       resolver_ca: Path, origin_identity: tuple[Path, Path], origin_ca: Path,
                       current_ech_pem: Path, current_ech_list: bytes,
                       pin_key: Path, pin_spki: Path, log_rows: list[dict[str, object]],
                       current_scts: bytes, leaf_der: bytes) -> None:
    trace_path = work / "expiry-during-handshake.trace"
    with ct_origin_server(openssl, work, origin_identity[0], origin_identity[1],
                          current_ech_pem, current_scts,
                          1, "delayed CT expiry", trace_path) as (origin_addr, _server, _log):
        upstream_port = int(origin_addr.rsplit(":", 1)[1])
        with dot.DelayedOriginProxy(upstream_port, DELAY_SECONDS) as proxy:
            with dot.DoTServer(resolver_identity[0], resolver_identity[1], current_ech_list,
                               proxy.port, ttl=600) as dot_server:
                issued_at = int(time.time())
                short_policy = lists.policy_payload(
                    4, log_rows, MIN_LOGS, issued_at - 60, issued_at + 5,
                )
                short_fixture = lists.write_signed_policy(
                    openssl, env, work, pin_key, pin_spki, "ML-DSA-65", short_policy,
                    stem="ct-expires-during-handshake",
                )
                wall_start = time.time()
                report = invoke_client(
                    armor, qemu, dot_server, resolver_ca, origin_ca, short_fixture,
                    env, expected=("verification", "trust"),
                    private_values=(str(resolver_ca), str(origin_ca), str(proxy.port),
                                    str(upstream_port)),
                )
                wall_end = time.time()
                dot.check_dot_success(dot_server, label="delayed CT expiry")
                check(proxy.accepted == 1 and proxy.upstream_connected and proxy.response_delayed,
                      "delayed CT expiry did not reach and hold the selected origin")
                check(proxy.delay_started_at is not None and proxy.delay_finished_at is not None and
                      proxy.delay_finished_at - proxy.delay_started_at >= DELAY_SECONDS,
                      "delayed CT expiry did not hold the origin TLS flight long enough")
                check(wall_start < short_policy["expires"] <= wall_end,
                      "delayed CT expiry did not cross the signed wall-clock deadline")
                check(report.get("stage") == "verification" and report.get("class") == "trust",
                      "delayed CT expiry was not reported as verification/trust")
    trace = assert_trace_file(trace_path, "delayed CT expiry")
    current_id = ech.validate_single_ech_config_list(current_ech_list, "current ECH list")
    ech.check_outer_ech_trace(trace, [current_id], "delayed CT expiry")
    assert_ct_offer(trace, 1, "delayed CT expiry")
    assert_certificate_ct(trace, leaf_der, current_scts, 1, "delayed CT expiry")
    assert_finished(trace, 1, 0, "delayed CT expiry")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--armor", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu", default=None,
                        help="optional runner for a cross-compiled Armor binary")
    args = parser.parse_args()

    os.environ["OPENSSL_CONF"] = os.devnull
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    armor = args.armor.resolve()
    qemu = str(Path(args.qemu).resolve()) if args.qemu else None
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath),
           "OPENSSL_CONF": os.devnull}

    ech.check(ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5.9"),
              "DoT CT interop requires Python ssl linked with OpenSSL 3.5.9")
    version = ech.run(openssl, "version").strip()
    ech.check(version.startswith("OpenSSL 4.1.1"),
              "DoT CT interop requires OpenSSL 4.1.1")
    ech.run(openssl, "list", "-tls-signature-algorithms", expect=("mldsa65",))
    ech.run(openssl, "list", "-all-tls-groups", expect=(ech.GROUP,))

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="armor-ech-dot-ct-", dir=cache) as temp:
        work = Path(temp)
        resolver_ca, resolver_identity, _wrong_name, _rogue = dot.make_resolver_fixture(openssl, work)
        origin_ca, origin_identity = dot.make_origin_fixture(openssl, work)
        resolver_ca_path = resolver_ca[0]
        origin_ca_path = origin_ca[0]
        now = int(time.time())
        current, rollback, wrong_audience, withdrawn, expired, current_scts, single_sct, leaf_der = create_ct_fixtures(
            openssl, env, work, origin_ca[1], origin_identity[0], now=now,
        )
        pin_key = work / "pin-ML-DSA-65.key"
        pin_spki = work / "pin-ML-DSA-65.authority.spki.der"
        log_rows = current.payload["logs"]
        check(current.payload.get("aud") == "localhost" and
              current.payload.get("min_distinct_logs") == MIN_LOGS and
              isinstance(log_rows, list) and len(log_rows) == MIN_LOGS,
              "generated signed CT policy did not match localhost and its exact log quorum")

        used_ids: set[int] = set()
        current_pem, _current_raw, current_list, current_id = ech.unique_openssl_ech_config(
            openssl, work, ech.HPKE_SUITES[0][0], "dot-ct-current", used_ids,
        )
        old_pem, _old_raw, old_list, old_id = ech.unique_openssl_ech_config(
            openssl, work, ech.HPKE_SUITES[0][0], "dot-ct-stale", used_ids,
        )
        check(current_id != old_id, "generated direct and stale ECH config IDs collided")

        direct, _ = ct_command_fixture(
            armor, qemu, openssl, work, resolver_identity, resolver_ca_path,
            origin_identity, origin_ca_path, current_pem, current_list, current, env,
            accepts=1, label="signed CT direct ECH", trace_name="ct-direct.trace",
            attach_scts=current_scts, expected_ech_ids=[current_id],
        )
        check(direct.get("ech_accepted") is True,
              "direct ECH session did not report accepted ECH")
        print("PASS signed localhost CT list, two SCTs, trusted DoT and direct ECH")

        stale, stale_trace = ct_command_fixture(
            armor, qemu, openssl, work, resolver_identity, resolver_ca_path,
            origin_identity, origin_ca_path, current_pem, old_list, current, env,
            accepts=2, label="signed CT stale ECH retry", trace_name="ct-stale.trace",
            attach_scts=current_scts, expected_ech_ids=[old_id, current_id],
            expected_cert_messages=2, expected_server_finished=2,
            expected_client_finished=2,
        )
        check(stale.get("ech_accepted") is True,
              "stale ECH retry session did not report accepted ECH")
        ech.check_retry_encrypted_extensions(stale_trace, current_list, [0],
                                             "signed CT stale ECH retry")
        print("PASS two signed SCTs delivered on both ECH attempts")

        second_attempt_quorum_case(
            armor, qemu, openssl, work, env, resolver_identity, resolver_ca_path,
            origin_identity, origin_ca_path, current_pem, old_list, current_list,
            current, current_scts, single_sct, leaf_der,
            expected_diagnostic=("handshake", "protocol"),
            label="one SCT on second ECH attempt",
        )
        print("PASS second ECH attempt with one SCT is refused by the two-log quorum")

        retry_control = second_attempt_quorum_case(
            armor, qemu, openssl, work, env, resolver_identity, resolver_ca_path,
            origin_identity, origin_ca_path, current_pem, old_list, current_list,
            current, current_scts, current_scts, leaf_der,
            expected_diagnostic=None,
            label="two SCTs on second ECH attempt",
        )
        check(retry_control.get("ech_accepted") is True,
              "matched retry control did not report accepted ECH")
        print("PASS matched second ECH attempt with two SCTs is accepted")

        # The port is loopback-only and used solely to prove that CT input
        # rejection happens before resolver or origin fallback.
        with dot.SentinelOrigin() as sentinel:
            preconnect_refusal(armor, qemu, resolver_identity, resolver_ca_path,
                               origin_ca_path, expired, ("input", "trust"), env,
                               "expired CT input", sentinel.port)
            preconnect_refusal(armor, qemu, resolver_identity, resolver_ca_path,
                               origin_ca_path, wrong_audience, ("input", "invalid_input"), env,
                               "wrong CT audience", sentinel.port)
            preconnect_refusal(armor, qemu, resolver_identity, resolver_ca_path,
                               origin_ca_path, rollback, ("input", "invalid_input"), env,
                               "rolled-back CT list", sentinel.port,
                               checkpoint=current.checkpoint)
            preconnect_refusal(armor, qemu, resolver_identity, resolver_ca_path,
                               origin_ca_path, withdrawn, ("input", "invalid_input"), env,
                               "withdrawn CT policy", sentinel.port)
        check(sentinel.accepted == 0,
              "invalid signed CT input fell back to the loopback origin sentinel")
        print("PASS expired, wrong-audience, rollback and withdrawal CT inputs fail before DoT")

        absent, absent_trace = ct_command_fixture(
            armor, qemu, openssl, work, resolver_identity, resolver_ca_path,
            origin_identity, origin_ca_path, current_pem, current_list, current, env,
            accepts=1, label="missing CT SCT", trace_name="ct-absent.trace",
            expected_diagnostic=("handshake", "protocol"), attach_scts=None,
            expected_ech_ids=[current_id], expected_server_finished=1,
            expected_client_finished=0,
        )
        check(absent.get("status") == "error",
              "missing SCT did not return a refusal diagnostic")
        print("PASS missing CertificateEntry SCT is refused without a client Finished")

        run_delayed_long_policy(
            armor, qemu, openssl, work, env, resolver_identity, resolver_ca_path,
            origin_identity, origin_ca_path, current_pem, current_list, current,
            current_scts, leaf_der,
        )
        print("PASS long-lived signed CT policy accepts the same 6.5s delayed handshake")

        run_delayed_expiry(
            armor, qemu, openssl, work, env, resolver_identity, resolver_ca_path,
            origin_identity, origin_ca_path, current_pem, current_list,
            pin_key, pin_spki, log_rows, current_scts, leaf_der,
        )
        print("PASS signed CT expiry during delayed ECH handshake is verification/trust")

    print(f"PASS {version.split(' (')[0]} signed CT over authenticated DoT/ECH")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ssl.SSLError, subprocess.TimeoutExpired,
            ValueError) as exc:
        sys.exit(f"FAIL Armor ECH DoT CT interop: {exc}")
