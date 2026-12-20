"""Startup checks for the Linux listener inherited by the mixed Armor peer."""

from __future__ import annotations

import os
from pathlib import Path
import select
import socket
import subprocess

import armor_mixed_crl_interop as crl
from armor_mixed_interop import Identity, check


def check_listener_refusals(
    executable: Path,
    work: Path,
    pq_b: Identity,
    ed_b: Identity,
    updated_pq: tuple[Path, int],
    updated_ed: tuple[Path, int],
    base_pq: Path,
    base_ed: Path,
) -> None:
    # Use valid successors and strictly newer lists. Premature installation
    # of either list would change the saved bytes.
    pq_store, ed_store = crl.clone_states(base_pq, base_ed, work / "listener-refusals")
    records = (crl.state_record(pq_store), crl.state_record(ed_store))
    original = tuple(record.read_bytes() for record in records)
    keys = crl.key_input(pq_b, ed_b)

    def configuration(**overrides) -> list[str]:
        options = dict(count=1, action="stable", pq_crl=updated_pq, ed_crl=updated_ed,
                       pq_state=pq_store, ed_state=ed_store)
        options.update(overrides)
        return crl.server_args(executable, pq_b, ed_b, "prefer-pq", **options)

    base = configuration()
    flag = "--mixed-listener-fd"
    passed = 0
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        inherited = listener.fileno()
        valid = [flag, str(inherited), str(port)]

        def refuse(label: str, expected: str, extra: list[str], *, fd: int = inherited,
                   config: list[str] = base) -> None:
            nonlocal passed
            blocking = os.get_blocking(fd)
            result = subprocess.run(config + extra, input=keys, capture_output=True,
                                    pass_fds=(fd,), timeout=5)
            # Never include unexpected output from the process holding the keys.
            check(result.returncode == 1 and not result.stdout and
                  result.stderr == f"armor_mldsa_server: {expected}\n".encode(),
                  f"{label}: expected pre-listen refusal {expected}")
            check(tuple(record.read_bytes() for record in records) == original,
                  f"{label}: failed adoption changed a retained CRL decision")
            check(os.get_blocking(fd) == blocking, f"{label}: shared descriptor flags changed")
            check(select.select([listener], [], [], 0)[0] == [listener],
                  f"{label}: queued connection disappeared")
            passed += 1

        # The final accept checks that the original connection survived.
        with socket.create_connection(listener.getsockname(), timeout=5) as queued:
            queued.setblocking(True)
            original_peer = queued.getsockname()
            for text in ("0", "1", "2", "-1", "+3", "2147483648", "3x"):
                refuse("descriptor syntax", "InvalidArguments", [flag, text, str(port)])
            for text in ("0", "65536", "-1", "+1", "1x"):
                refuse("port syntax", "InvalidArguments", [flag, str(inherited), text])
            for args in ([flag], valid[:2], valid * 2):
                refuse("incomplete or duplicate options", "InvalidArguments", args)
            for label, config in (
                ("single identity", configuration(mixed_flag=False, initial_flags=False, state_flags=False)),
                ("no state", configuration(initial_flags=False, state_flags=False)),
                ("bootstrap", configuration(bootstrap=True)),
                ("multiple accepts", configuration(count=2)),
                ("manual withdrawal", configuration(action="withdraw")),
            ):
                refuse(label, "InvalidArguments", valid, config=config)
            for side in ("pq", "ed"):
                config = base.copy()
                config[config.index(f"--{side}-crl-state")] = f"--{side}-bootstrap-crl-state"
                refuse("partial bootstrap", "InvalidArguments", valid, config=config)

            invalid = "InvalidInheritedListener"
            wrong_port = 1 if port != 1 else 2
            refuse("wrong port", invalid, [flag, str(inherited), str(wrong_port)])
            with socket.socket() as other:
                other.bind(("127.0.0.2", 0))
                other.listen(1)
                refuse("wrong loopback address", invalid,
                       [flag, str(other.fileno()), str(other.getsockname()[1])], fd=other.fileno())
            refuse("missing descriptor", invalid, [flag, "2147483647", str(port)])
            with (work / "not-a-socket").open("wb") as ordinary:
                refuse("regular file", invalid, [flag, str(ordinary.fileno()), str(port)], fd=ordinary.fileno())
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                with socket.socket(socket.AF_INET, kind) as bound:
                    bound.bind(("127.0.0.1", 0))
                    refuse("bound nonlistener", invalid,
                           [flag, str(bound.fileno()), str(bound.getsockname()[1])], fd=bound.fileno())
            refuse("connected stream", invalid,
                   [flag, str(queued.fileno()), str(original_peer[1])], fd=queued.fileno())
            listener.setblocking(False)
            refuse("nonblocking socket", invalid, valid)
            listener.setblocking(True)

            # A failed second open must leave the first store untouched.
            refuse("missing second store", "PathMissing", valid,
                   config=configuration(ed_state=work / "absent-ed-store"))

            listener.settimeout(5)
            accepted, peer = listener.accept()
            with accepted:
                check(peer == original_peer, "supervisor accepted a different connection")
                queued.settimeout(5)
                queued.sendall(b"x")
                accepted.settimeout(5)
                check(accepted.recv(1) == b"x", "rejected candidate closed the queued connection")
    print(f"PASS {passed} listener startup refusals preserved both issuer records and the queued connection")
