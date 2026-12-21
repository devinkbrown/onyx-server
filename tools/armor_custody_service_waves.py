#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure two bounded groups of local ML-DSA-65 admissions on one listener.

Each wave holds eight real TLS 1.3 HelloRetryRequests at the proof boundary,
then releases the group together. The per-ordinal sample ends after both the
worker's exact signed receipt and the client's verified TLS echo are received.
These combined local timings make no claim about pure signing cost or external
performance.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile
import time

import armor_custody_interop as custody
import armor_custody_listener as inherited
import armor_custody_service as service
import armor_custody_strict as strict
import armor_custody_batch as batch

require = custody.require
ISSUER = "mldsa65"
WAVE_SIZE = 8
WAVE_COUNT = 2


def check_listener(listener, original, label: str) -> None:
    observed = inherited.socket_identity(listener)
    require(observed == original, f"{label}: listener identity, endpoint or flags changed")


def release_wave(stack: ExitStack, args, signer: service.AdmissionControl,
                 identity, listener, original_listener, wave: int) -> tuple[set[int], list[int]]:
    workers = []
    held = []
    first_ordinal = (wave - 1) * WAVE_SIZE + 1
    expected = set(range(first_ordinal, first_ordinal + WAVE_SIZE))

    # Let exactly one process own an accept at a time. Once it accepts, the
    # listener is handed to the next worker while the first TLS retry stays
    # pinned. This gives every client a stable signer-ordinal mapping.
    for index in range(WAVE_SIZE):
        info = inherited.start_worker(stack, args, signer, identity, listener)
        item = service.hold_worker(stack, args, info, identity, index)
        inherited.wait_accepted(listener, info, timeout=8)
        workers.append(info)
        held.append(item)
        check_listener(listener, original_listener, f"wave {wave} accept {index + 1}")

    ordinals = {info[0] for info in workers}
    prior = set(range(1, first_ordinal))
    prior_results = {ordinal: service.SIGNED for ordinal in prior}
    require(ordinals == expected and signer.active == expected and signer.results == prior_results,
            f"wave {wave}: signer pins or ordinals were not exact before release")
    require(len(held) == WAVE_SIZE and all(
        info[1].poll() is None and item[1].poll() is None and item[2].poll() is None
        for info, item in zip(workers, held, strict=True)
    ), f"wave {wave}: not all eight HRR workers and clients were held together")

    release_ns = time.monotonic_ns()
    for item in held:
        item[0].release()

    def finish_one(item) -> int:
        batch.finish_retry(item, identity, success=True)
        return time.monotonic_ns()

    with ThreadPoolExecutor(max_workers=WAVE_SIZE, thread_name_prefix=f"custody-wave-{wave}") as pool:
        finished = {
            info[0]: pool.submit(finish_one, item)
            for info, item in zip(workers, held, strict=True)
        }

        signed_at: dict[int, int] = {}
        deadline = time.monotonic() + service.RESULT_TIMEOUT
        for _ in range(WAVE_SIZE):
            remaining = deadline - time.monotonic()
            require(remaining > 0, f"wave {wave}: signer result deadline expired")
            ordinal, status = signer.result(timeout=remaining)
            require(ordinal in expected and ordinal not in signed_at and status == service.SIGNED,
                    f"wave {wave}: unexpected signer result")
            signed_at[ordinal] = time.monotonic_ns()

        latencies = []
        for ordinal in sorted(expected):
            tls_and_worker_done = finished[ordinal].result(timeout=8)
            completed = max(tls_and_worker_done, signed_at[ordinal])
            require(completed >= release_ns, f"wave {wave}: invalid monotonic latency")
            latencies.append(completed - release_ns)

    require(set(signed_at) == expected and signer.active == set(),
            f"wave {wave}: signer did not retire exactly the eight wave admissions")
    require(len(latencies) == WAVE_SIZE, f"wave {wave}: missing latency samples")
    return ordinals, latencies


def exercise(args, work: Path) -> None:
    work.mkdir(mode=0o700)
    identities, first, _, _ = strict.provision(args.openssl, work, ISSUER)
    identity = identities[ISSUER]

    reference_state = custody.state_directory(work, "reference-state")
    expected_record = strict.accept(
        args, identity, ISSUER, reference_state, first, bootstrap=True,
    )
    state = custody.state_directory(work, "service-state")

    with ExitStack() as stack:
        listener = inherited.create_listener(stack)
        original_listener = inherited.socket_identity(listener)
        listener_address = f"127.0.0.1:{listener.getsockname()[1]}"
        check_listener(listener, original_listener, "initialization")

        with service.AdmissionControl.start(
            args, identity, state, first, WAVE_SIZE * WAVE_COUNT,
        ) as signer:
            all_ordinals: set[int] = set()
            first_wave_record: bytes | None = None

            for wave in range(1, WAVE_COUNT + 1):
                check_listener(listener, original_listener, f"wave {wave} start")
                ordinals, latencies = release_wave(
                    stack, args, signer, identity, listener, original_listener, wave,
                )
                require(not all_ordinals.intersection(ordinals),
                        f"wave {wave}: an admission ordinal was reused")
                all_ordinals.update(ordinals)
                check_listener(listener, original_listener, f"wave {wave} completion")

                record = custody.record_bytes(state)
                require(record == expected_record,
                        f"wave {wave}: issuer state differed from its independent reference")
                if first_wave_record is None:
                    first_wave_record = record
                else:
                    require(record == first_wave_record,
                            "second wave changed the issuer state")

                print("WAVE " + json.dumps({
                    "wave": wave,
                    "listener": listener_address,
                    "ordinals": sorted(ordinals),
                    "verified_tls_handshakes": WAVE_SIZE,
                    "release_to_signed_receipt_and_verified_echo_ns": latencies,
                }, sort_keys=True, separators=(",", ":")), flush=True)

            expected_ordinals = set(range(1, WAVE_SIZE * WAVE_COUNT + 1))
            require(all_ordinals == expected_ordinals and signer.results == {
                ordinal: service.SIGNED for ordinal in expected_ordinals
            }, "service did not return sixteen distinct exact signed results")
            outcomes = signer.finish(failed=False)
            require(outcomes == {ordinal: service.SIGNED for ordinal in expected_ordinals},
                    "signer terminal results were not sixteen exact successes")

        check_listener(listener, original_listener, "final listener check")
        require(custody.record_bytes(state) == expected_record,
                "final issuer state differed from its independent reference")

    print("PASS waves=2 distinct_ordinals=16 verified_tls_handshakes=16 "
          "same_nonblocking_listener=true signer_clean_exit=true state_unchanged=true",
          flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(
        prefix="custody-service-waves-", dir=custody.cache_directory(),
    ) as temporary:
        exercise(args, Path(temporary) / "run")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody concurrent service waves ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
