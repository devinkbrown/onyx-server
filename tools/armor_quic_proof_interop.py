#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the pinned quic-go peer against the native Armor QUIC proof client.

The harness builds quic-go v0.67.0 with the cached Go 1.27.5 toolchain and
offline module mode, then runs disposable Linux loopback peers. The Go peer
creates each issuer and leaf key in memory. The Armor client receives a
public root and, for OCSP refusals, a signed control response. Build output,
roots, and logs stay under
``.zig-cache/rmap-quic-proof`` and are removed when the harness exits.

Example::

    python3 -B tools/armor_quic_proof_interop.py \
      --client /path/to/armor-quic-proof-client \
      --go .zig-cache/rmap-bogo/go/bin/go
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import armor_quic_pq_peers as quic_peers

ROOT = Path(__file__).resolve().parents[1]
GO_SOURCE = ROOT / "tools" / "armor_quic_proof_peer.go"
SCRATCH = ROOT / ".zig-cache" / "rmap-quic-proof"

GROUP_ID = 4588
TLS13_CIPHERS = {0x1301, 0x1302, 0x1303}
PROOFS = (
    (0x0807, "ed25519"),
    (0x0403, "ecdsa-p256"),
    (0x0804, "rsa-pss-rsae-sha256"),
    (0x0904, "mldsa44"),
    (0x0905, "mldsa65"),
    (0x0906, "mldsa87"),
)
ISSUERS = ("ed25519", "mldsa65")
ISSUER_IDS = {
    "ed25519": (0x0807,),
    "mldsa65": (0x0905,),
    "ecdsa-p256": (0x0403,),
    "rsa-pss": (0x0804,),
    # Leaf-to-anchor signature order: leaf by ML-DSA intermediate, then
    # intermediate by ECDSA root.
    "mixed-ecdsa-mldsa65": (0x0905, 0x0403),
}
PEER_READY_TIMEOUT = 12.0
CLIENT_TIMEOUT = 35.0
PEER_EXIT_TIMEOUT = 18.0


class HarnessFailure(RuntimeError):
    pass


def require(condition: bool, message: str, detail: str = "") -> None:
    if condition:
        return
    suffix = f"\n{detail[-4000:]}" if detail else ""
    raise HarnessFailure(message + suffix)


def go_environment(go_cache: Path | None) -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "CGO_ENABLED": "0",
        "GOPROXY": "off",
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
        "GOFLAGS": "",
    })
    if go_cache is not None:
        env["GOCACHE"] = str(go_cache)
    env.pop("GOCACHEPROG", None)
    return env


def write_pinned_module(module_dir: Path) -> None:
    module_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (module_dir / "go.mod").write_text(
        "module armor-quic-proof-peer\n\n"
        "go 1.27.5\n\n"
        "require github.com/quic-go/quic-go v0.67.0\n\n"
        "require (\n"
        "\tgolang.org/x/crypto v0.60.0 // indirect\n"
        "\tgolang.org/x/net v0.64.0 // indirect\n"
        "\tgolang.org/x/sys v0.50.0 // indirect\n"
        ")\n",
        encoding="ascii",
    )

    (module_dir / "go.sum").write_text(
        "github.com/quic-go/quic-go v0.67.0 h1:Hkbp3hI0oyGE3yAo/+HlqLNnxhoxwdW397waplyrXCQ=\n"
        "github.com/quic-go/quic-go v0.67.0/go.mod h1:EsGfq90HtWYx4/Spn8YTmFdqUXf0XeyR9nsm+Yz4/LU=\n"
        "golang.org/x/crypto v0.60.0 h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=\n"
        "golang.org/x/crypto v0.60.0/go.mod h1:NhOHI5RBk/SM9yMD4GtHS6kNo+dnvAWYDXffMinM6+U=\n"
        "golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=\n"
        "golang.org/x/net v0.64.0/go.mod h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc=\n"
        "golang.org/x/sys v0.50.0 h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=\n"
        "golang.org/x/sys v0.50.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=\n",
        encoding="ascii",
    )


def build_peer(go: Path, peer_binary: Path, module_dir: Path, env: dict[str, str]) -> None:
    result = subprocess.run(
        (str(go), "build", "-trimpath", "-buildvcs=false", "-mod=readonly", "-o", str(peer_binary), str(GO_SOURCE)),
        cwd=module_dir,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=180,
        text=True,
        check=False,
    )
    require(result.returncode == 0, "offline Go QUIC peer build failed", result.stdout)
    require(peer_binary.is_file(), "Go peer build produced no executable", result.stdout)


def validate_go(go: Path, env: dict[str, str]) -> str:
    result = subprocess.run(
        (str(go), "version"),
        cwd=ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=10,
        text=True,
        check=False,
    )
    require(result.returncode == 0, "could not query the pinned Go executable", result.stdout)
    match = re.search(r"\bgo version go(\d+)\.(\d+)\.(\d+)\b", result.stdout)
    require(match is not None and tuple(map(int, match.groups())) == (1, 27, 5),
            "Go 1.27.5 is required for the pinned quic-go peer", result.stdout)
    return result.stdout.strip()


def resolve_executable(value: str | Path, label: str) -> Path:
    spelling = str(value)
    candidate = Path(spelling)
    if candidate.is_absolute() or os.sep in spelling:
        resolved = candidate.resolve()
    else:
        located = shutil.which(spelling)
        require(located is not None, f"could not find {label} on PATH", spelling)
        resolved = Path(located).resolve()
    require(resolved.is_file(), f"{label} does not exist", str(resolved))
    return resolved


class PeerProcess:
    def __init__(self, binary: Path, root_der: Path, scheme_id: int, issuer: str,
                 mode: str, transport: str, ocsp_mode: str, log: Path):
        self.log_path = log
        self.log_file = log.open("w", encoding="utf-8")
        command = [str(binary), str(root_der), str(scheme_id), issuer, mode, transport]
        if ocsp_mode != "none":
            command.append(f"ocsp={ocsp_mode}")
        self.proc = subprocess.Popen(
            command,
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

    def _log_text(self) -> str:
        self.log_file.flush()
        return self.log_path.read_text(encoding="utf-8", errors="replace")

    def wait_ready(self) -> int:
        deadline = time.monotonic() + PEER_READY_TIMEOUT
        while time.monotonic() < deadline:
            output = self._log_text()
            match = re.search(r"(?m)^LISTENING ([0-9]+)$", output)
            if match is not None:
                port = int(match.group(1))
                require(1 <= port <= 65535, "Go peer announced an invalid UDP port", output)
                return port
            if self.proc.poll() is not None:
                raise HarnessFailure("Go peer exited before binding loopback QUIC" + f"\n{output[-3000:]}")
            time.sleep(0.025)
        raise HarnessFailure("Go peer did not bind loopback QUIC before the readiness deadline" +
                             f"\n{self._log_text()[-3000:]}")

    def finish(self, ack: str) -> dict:
        require(self.proc.stdin is not None, "Go peer stdin was not available")
        try:
            self.proc.stdin.write(ack + "\n")
            self.proc.stdin.flush()
            self.proc.stdin.close()
        except OSError as exc:
            raise HarnessFailure("could not acknowledge the Zig client result to the Go peer") from exc
        try:
            code = self.proc.wait(timeout=PEER_EXIT_TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            raise HarnessFailure("Go peer did not exit after the client-result acknowledgement" +
                                 f"\n{self._log_text()[-3000:]}") from exc
        output = self._log_text()
        require(code == 0, "Go QUIC peer rejected the client result", output)
        reports = [line for line in output.splitlines() if line.startswith("{")]
        require(len(reports) == 1, "expected exactly one Go QUIC peer report", output)
        try:
            report = json.loads(reports[0])
        except json.JSONDecodeError as exc:
            raise HarnessFailure("Go QUIC peer report was invalid JSON" + f"\n{output[-3000:]}") from exc
        require(type(report) is dict, "Go QUIC peer report was not an object", repr(report))
        return report

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        self.log_file.close()

    def __enter__(self) -> PeerProcess:
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        self.close()


def ocsp_refusal(ocsp_mode: str) -> bool:
    return ocsp_mode in {
        "require-missing", "must-staple-missing", "revoked", "wrong-serial", "stale", "wrong-delegate",
    }


def issuer_offer(issuer: str, mode: str) -> str:
    """Expected raw extension 50 body, separately from the accepted path."""
    if mode == "wrong-issuer-leaf":
        require(issuer == "mixed-ecdsa-mldsa65", "leaf omission requires a mixed chain")
        return "00020403"
    if mode == "wrong-issuer":
        if issuer == "mixed-ecdsa-mldsa65":
            return "00020905"
        return "0006090409050906" if issuer == "ed25519" else "00020807"
    return {
        "ed25519": "00020807",
        "mldsa65": "0006090409050906",
        "ecdsa-p256": "00020403",
        "rsa-pss": "00020804",
        "mixed-ecdsa-mldsa65": "000404030905",
    }[issuer]


def run_client(client: Path, port: int, root_der: Path, scheme_id: int, issuer: str,
               mode: str, transport: str, ocsp_mode: str, control_path: Path) -> str:
    command = [str(client), str(port), str(root_der), str(int(time.time())), str(scheme_id), issuer, mode]
    if transport == "retry":
        command.append("retry")
    if ocsp_mode != "none":
        command.append(f"ocsp={ocsp_mode}")
    if ocsp_refusal(ocsp_mode):
        command.append(f"control={control_path}")
    result = subprocess.run(
        command,
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=CLIENT_TIMEOUT,
        check=False,
        text=True,
    )
    require(result.returncode == 0, "Armor QUIC proof client failed", result.stdout + result.stderr)
    if ocsp_refusal(ocsp_mode):
        expected = (
            f"PASS refused=ocsp-{ocsp_mode} evidence=none certificate=checked "
            "ocsp=reject control=verified\n"
        )
    elif mode == "accept":
        ids = ISSUER_IDS[issuer]
        issuer_field = f"issuer={ids[0]}" if len(ids) == 1 else "issuers=" + ",".join(map(str, ids))
        staple = "true" if ocsp_mode == "valid" else "false"
        suffix = f" ocsp={staple}" if ocsp_mode != "none" else ""
        expected = f"PASS proof={scheme_id} {issuer_field} group={GROUP_ID} alpn=armor-test stream=0 fin=1{suffix}\n"
    else:
        expected = f"PASS refused={mode} evidence=none certificate=checked\n"
    require(result.stdout == f"issuer_offer={issuer_offer(issuer, mode)}\n{expected}",
            "Armor QUIC proof client issuer offer or outcome differed",
            result.stdout + result.stderr)
    require(not result.stderr, "Armor QUIC proof client wrote unexpected stderr", result.stderr)
    return expected.rstrip("\n")


def check_hello(report: dict, scheme_id: int, mode: str, expected_name: str, transport: str,
                ocsp_mode: str) -> None:
    hello = report.get("client_hello")
    require(type(hello) is dict and hello.get("seen") is True,
            "Go peer did not observe the client's ClientHello", repr(report))
    require(hello.get("server_name") == expected_name,
            "Go peer observed the wrong ClientHello server name", repr(report))
    require(hello.get("signature_schemes") == [scheme_id],
            "Go peer did not observe the singleton proof-scheme offer", repr(report))
    require(type(hello.get("issuer_offers")) is int and hello["issuer_offers"] == 1,
            "Go peer did not observe exactly one certificate signature extension", repr(report))
    require(hello.get("supported_curves") == [GROUP_ID],
            "Go peer did not observe the singleton hybrid group offer", repr(report))
    require(hello.get("supported_protocols") == ["armor-test"],
            "Go peer did not observe the singleton Armor ALPN offer", repr(report))
    require(hello.get("ocsp_requested") is (ocsp_mode != "none"),
            "Go peer observed an unexpected OCSP status_request offer", repr(report))
    require(report.get("mode") == mode and report.get("proof_scheme_id") == scheme_id,
            "Go peer report did not match the case profile", repr(report))
    require(report.get("transport_mode") == transport,
            "Go peer report did not match the QUIC transport profile", repr(report))
    require(report.get("ocsp_mode") == ocsp_mode,
            "Go peer report did not match the OCSP case profile", repr(report))


def check_accepted_report(report: dict, scheme_id: int, issuer: str, transport: str,
                          ocsp_mode: str) -> None:
    check_hello(report, scheme_id, "accept", "localhost", transport, ocsp_mode)
    require(report.get("accepted_connection") is True and report.get("handshake_complete") is True,
            "Go peer did not observe an accepted complete connection", repr(report))
    require(report.get("tls_version") == 0x0304 and report.get("cipher_suite") in TLS13_CIPHERS,
            "Go peer observed an unexpected TLS version or cipher", repr(report))
    require((report.get("curve_id"), report.get("alpn"), report.get("server_name")) ==
            (GROUP_ID, "armor-test", "localhost"),
            "Go peer observed an unexpected negotiated group, ALPN, or SNI", repr(report))
    require(report.get("did_resume") is False and report.get("used_0rtt") is False,
            "Go peer observed resumption or 0-RTT", repr(report))
    require(report.get("quic_version") == 1,
            "Go peer did not use QUIC version 1", repr(report))
    require(report.get("local_certificate_count") == len(ISSUER_IDS[issuer]) and
            report.get("local_certificate_matches") is True,
            "Go peer did not observe the selected leaf certificate", repr(report))
    require((report.get("stream_id"), report.get("request_matches"), report.get("request_fin"),
             report.get("response_matches"), report.get("response_fin")) == (0, True, True, True, True),
            "Go peer did not verify exact stream-0 request and response FINs", repr(report))
    require(report.get("issuer_family") == issuer,
            "Go peer report did not match the certificate issuer profile", repr(report))
    require(report.get("ocsp_staple_present") is (ocsp_mode == "valid"),
            "Go peer report did not match the selected OCSP staple profile", repr(report))
    retry_calls = report.get("verify_source_address_calls")
    if transport == "retry":
        require(type(retry_calls) is int and retry_calls >= 1,
                "Retry listener did not call VerifySourceAddress", repr(report))
    else:
        require(retry_calls == 0, "direct listener unexpectedly requested address validation", repr(report))


def check_refused_report(report: dict, scheme_id: int, issuer: str, mode: str, ocsp_mode: str) -> None:
    if ocsp_refusal(ocsp_mode):
        expected_staple = ocsp_mode in {"revoked", "wrong-serial", "stale", "wrong-delegate"}
        check_hello(report, scheme_id, "accept", "localhost", "direct", ocsp_mode)
        require(report.get("accepted_connection") is False and report.get("handshake_complete") is False,
                "Go peer established a connection for an OCSP refusal", repr(report))
        require(report.get("issuer_family") == issuer and
                report.get("ocsp_staple_present") is expected_staple,
                "Go peer report did not match the refused OCSP fixture", repr(report))
        return
    expected_name = "wrong.example" if mode == "wrong-name" else "localhost"
    check_hello(report, scheme_id, mode, expected_name, "direct", ocsp_mode)
    require(report.get("accepted_connection") is False and report.get("handshake_complete") is False,
            "Go peer established a connection for a refused case", repr(report))
    require(report.get("issuer_family") == issuer,
            "Go peer report did not match the certificate issuer profile", repr(report))


def available_port() -> None:
    """Check that an IPv4 loopback UDP socket is available on this platform."""
    require(sys.platform.startswith("linux"), "Armor QUIC proof interop is limited to Linux loopback")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        require(udp.getsockname()[0] == "127.0.0.1", "could not bind the disposable loopback socket")


def handle_sigterm(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


def run_case(client: Path, peer_binary: Path, case_dir: Path, scheme_id: int, proof_name: str,
             issuer: str, mode: str, transport: str, loss: bool, ocsp_mode: str) -> None:
    root_der = case_dir / "root.der"
    log = case_dir / "go-peer.log"
    with PeerProcess(peer_binary, root_der, scheme_id, issuer, mode, transport, ocsp_mode, log) as peer:
        port = peer.wait_ready()
        require(root_der.is_file(), "Go peer did not write its public trust root", str(log))
        require(1 <= root_der.stat().st_size <= 16384, "Go peer public root DER had an invalid size")
        relay: quic_peers.LoopbackLossRelay | None = None
        try:
            client_port = port
            if loss:
                relay = quic_peers.LoopbackLossRelay(port)
                relay.start()
                client_port = relay.address[1]
            run_client(client, client_port, root_der, scheme_id, issuer, mode, transport, ocsp_mode,
                       case_dir / "good-ocsp.der")
            refused = mode != "accept" or ocsp_refusal(ocsp_mode)
            report = peer.finish("ACK refused" if refused else "ACK accept")
        finally:
            if relay is not None:
                relay.stop()

    if mode == "accept" and not ocsp_refusal(ocsp_mode):
        check_accepted_report(report, scheme_id, issuer, transport, ocsp_mode)
        print(f"PASS Armor client <- quic-go {proof_name}, issuer={issuer}, transport={transport}, ocsp={ocsp_mode}")
    else:
        check_refused_report(report, scheme_id, issuer, mode, ocsp_mode)
        reason = f"ocsp-{ocsp_mode}" if ocsp_refusal(ocsp_mode) else mode
        print(f"PASS Armor client refused {reason}, proof={proof_name}, issuer={issuer}")
    if loss:
        require(relay is not None, "loss case did not create its UDP relay")
        try:
            relay.check(transport)
        except RuntimeError as exc:
            raise HarnessFailure(f"quic-go {transport} loss relay did not meet its evidence checks: {exc}") from exc
        print(relay.summary(transport, "quic-go"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path, help="native Armor QUIC proof client executable")
    parser.add_argument("--go", default="go", help="Go 1.27.5 executable or PATH name (default: go)")
    parser.add_argument("--go-cache", type=Path, help="optional Go build cache directory")
    parser.add_argument("--direct-only", action="store_true",
                        help="run direct cases and direct loss only; skip Retry and Retry loss cases")
    args = parser.parse_args()
    client = args.client.resolve()
    go = resolve_executable(args.go, "Go executable")
    go_cache = args.go_cache.resolve() if args.go_cache is not None else None
    require(client.is_file(), "Armor QUIC proof client does not exist", str(client))
    require(GO_SOURCE.is_file(), "independent Go QUIC peer source is missing", str(GO_SOURCE))
    available_port()

    SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
    if go_cache is not None:
        go_cache.mkdir(mode=0o700, parents=True, exist_ok=True)

    old_umask = os.umask(0o077)
    try:
        env = go_environment(go_cache)
        print(validate_go(go, env))
        with tempfile.TemporaryDirectory(prefix="armor-quic-proof-", dir=SCRATCH) as temp:
            work = Path(temp)
            module = work / "go-module"
            peer_binary = work / "armor_quic_proof_peer"
            write_pinned_module(module)
            build_peer(go, peer_binary, module, env)

            cases = [
                (scheme_id, proof_name, issuer, "accept", "direct", False, "none")
                for issuer in ISSUERS
                for scheme_id, proof_name in PROOFS
            ]
            cases.extend(
                (0x0905, "mldsa65", issuer, "accept", "direct", False, "none")
                for issuer in ("ecdsa-p256", "rsa-pss", "mixed-ecdsa-mldsa65")
            )
            cases.append((0x0807, "ed25519", "mixed-ecdsa-mldsa65", "accept", "direct", False, "none"))
            cases.extend(
                (0x0905, "mldsa65", issuer, mode, "direct", False, "none")
                for issuer in ISSUERS
                for mode in ("wrong-name", "wrong-issuer")
            )
            cases.extend(
                (0x0905, "mldsa65", "mixed-ecdsa-mldsa65", mode, "direct", False, "none")
                for mode in ("wrong-issuer", "wrong-issuer-leaf")
            )
            cases.extend(
                (0x0905, "mldsa65", issuer, "wrong-issuer", "direct", False, "none")
                for issuer in ("ecdsa-p256", "rsa-pss")
            )
            if args.direct_only:
                cases.append((0x0905, "mldsa65", "mldsa65", "accept", "direct", True, "none"))
            else:
                cases.extend(
                    (scheme_id, proof_name, "mldsa65", "accept", "retry", False, "none")
                    for scheme_id, proof_name in (
                        (0x0807, "ed25519"),
                        (0x0904, "mldsa44"),
                        (0x0905, "mldsa65"),
                        (0x0906, "mldsa87"),
                    )
                )
                cases.append((0x0905, "mldsa65", "mixed-ecdsa-mldsa65", "accept", "retry", False, "none"))
                cases.extend(
                    (0x0905, "mldsa65", "mldsa65", "accept", transport, True, "none")
                    for transport in ("direct", "retry")
                )
                cases.append((0x0905, "mldsa65", "mldsa65", "accept", "retry", True, "valid"))
            cases.append((0x0905, "mldsa65", "ed25519", "accept", "direct", False, "valid"))
            cases.append((0x0905, "mldsa65", "mldsa65", "accept", "direct", False, "valid"))
            cases.append((0x0905, "mldsa65", "mixed-ecdsa-mldsa65", "accept", "direct", False, "valid"))
            cases.append((0x0905, "mldsa65", "mldsa65", "accept", "direct", False, "request-missing"))
            cases.extend(
                (0x0905, "mldsa65", issuer, "accept", "direct", False, ocsp_mode)
                for issuer in ("mldsa65", "mixed-ecdsa-mldsa65")
                for ocsp_mode in (
                    "require-missing", "must-staple-missing", "revoked", "wrong-serial", "stale", "wrong-delegate",
                )
            )
            failures: list[str] = []
            passed_positive = 0
            passed_negative = 0
            passed_loss = 0
            passed_ocsp_positive = 0
            passed_ocsp_negative = 0
            for index, (scheme_id, proof_name, issuer, mode, transport, loss, ocsp_mode) in enumerate(cases):
                loss_tag = " loss" if loss else ""
                label = f"{mode} proof={proof_name} issuer={issuer} transport={transport}{loss_tag} ocsp={ocsp_mode}"
                with tempfile.TemporaryDirectory(prefix=f"case-{index:02d}-", dir=work) as case_temp:
                    try:
                        run_case(client, peer_binary, Path(case_temp), scheme_id, proof_name,
                                 issuer, mode, transport, loss, ocsp_mode)
                        if loss:
                            passed_loss += 1
                        elif ocsp_refusal(ocsp_mode):
                            passed_ocsp_negative += 1
                        elif ocsp_mode != "none":
                            passed_ocsp_positive += 1
                        elif mode == "accept":
                            passed_positive += 1
                        else:
                            passed_negative += 1
                    except (HarnessFailure, OSError, subprocess.SubprocessError) as exc:
                        failures.append(f"{label}: {exc}")
                        print(f"FAIL {label}: {exc}")

        expected_positive = 16 if args.direct_only else 21
        expected_loss = 1 if args.direct_only else 3
        expected_counts = (expected_positive, 8, expected_loss, 4, 12)
        actual_counts = (passed_positive, passed_negative, passed_loss, passed_ocsp_positive, passed_ocsp_negative)
        if failures or actual_counts != expected_counts:
            raise HarnessFailure(
                f"QUIC proof interop passed {passed_positive}/{expected_positive} positive, "
                f"{passed_negative}/8 certificate refusals, {passed_loss}/{expected_loss} loss cases, "
                f"{passed_ocsp_positive}/4 OCSP positive/optional cases, and "
                f"{passed_ocsp_negative}/12 OCSP refusals; {len(failures)} failed\n" + "\n".join(failures)
            )
        if args.direct_only:
            print("PASS independent quic-go Armor proof interop: 16 direct positives, 8 certificate refusals, "
                  "direct loss, 4 OCSP positive/optional cases, and 12 OCSP-specific refusals")
        else:
            print("PASS independent quic-go Armor proof interop: 16 direct positives, 5 Retry positives, "
                  "8 certificate refusals, direct loss, unstapled Retry loss, stapled Retry loss, "
                  "4 OCSP positive/optional cases, and 12 OCSP-specific refusals")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_sigterm)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("FAIL Armor QUIC proof interop: interrupted; child processes were stopped")
    except (HarnessFailure, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL Armor QUIC proof interop: {exc}")
