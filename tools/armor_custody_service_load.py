#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure bounded local admission service capacity with verified TLS work.

The run uses one finite ML-DSA signer and one inherited loopback listener.
Eight real TLS 1.3 HelloRetryRequests stay pinned while four-job cohorts are
released, completed, and replenished from a bounded timestamped FIFO. The
reported intervals include worker startup, signer scheduling, TLS, and local
process scheduling; they do not isolate signing cost or claim remote capacity.
Only aggregate service-level timings are printed.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import threading
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_listener as inherited
import armor_custody_service as service
import armor_custody_strict as strict

require = custody.require
ISSUER = "mldsa65"
DEFAULT_JOBS = 64
MIN_JOBS = 16
MAX_JOBS = 256
QUEUE_CAPACITY = 16
COHORT_SIZE = 4
PINNED_SIZE = 8


@dataclass(frozen=True, slots=True)
class Job:
    sequence: int
    enqueued_ns: int


@dataclass(slots=True)
class Slot:
    job: Job
    side: int
    stack: ExitStack
    info: tuple
    held: tuple
    ordinal: int
    dispatch_ns: int
    ready_ns: int


def valid_jobs(value: object) -> bool:
    return (type(value) is int and MIN_JOBS <= value <= MAX_JOBS and
            value % COHORT_SIZE == 0)


def parse_jobs(raw: str) -> int:
    try:
        value = int(raw, 10)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("jobs must be an integer from 16 through 256") from None
    if not valid_jobs(value):
        raise argparse.ArgumentTypeError("jobs must be from 16 through 256 and a multiple of 4")
    return value


def aggregate(samples: list[int]) -> dict[str, int]:
    require(bool(samples), "cannot summarize an empty service interval")
    require(all(type(value) is int and value >= 0 for value in samples),
            "service interval is not a nonnegative integer")
    ordered = sorted(samples)

    def nearest_rank(percent: int) -> int:
        index = (percent * len(ordered) + 99) // 100 - 1
        return ordered[index]

    return {
        "count": len(ordered),
        "p50_ns": nearest_rank(50),
        "p95_ns": nearest_rank(95),
        "max_ns": ordered[-1],
    }


def check_listener(listener, original, label: str) -> None:
    require(inherited.socket_identity(listener) == original,
            f"{label}: inherited listener identity, endpoint or flags changed")


def cleanup_slots(slots: dict[int, ExitStack]) -> None:
    errors = []
    for stack in tuple(slots.values()):
        try:
            stack.close()
        except Exception as exc:
            errors.append(exc)
    slots.clear()
    if errors:
        raise errors[0]


def pin_is_live(slot: Slot) -> bool:
    relay, worker, peer, _ = slot.held
    return (relay.receipt is not None and worker.poll() is None and peer.poll() is None)


def check_live_set(live: list[Slot], signer: service.AdmissionControl,
                   expected: int, label: str) -> None:
    require(len(live) == expected, f"{label}: unexpected live HRR count")
    ordinals = [slot.ordinal for slot in live]
    require(len(set(ordinals)) == expected and signer.active == set(ordinals) and
            all(pin_is_live(slot) for slot in live),
            f"{label}: live retry pins or signer admissions changed")


def load_jobs(args, work: Path) -> None:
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
        check_listener(listener, original_listener, "initialization")

        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, args.jobs,
        ))
        require(signer.capacity == service.MAX_OUTSTANDING and signer.capacity == PINNED_SIZE,
                "service did not advertise the expected bounded admission capacity")
        require(custody.record_bytes(state) == expected_record,
                "signer activation changed the independently verified issuer record")

        per_slot_stacks: dict[int, ExitStack] = {}
        stack.callback(cleanup_slots, per_slot_stacks)
        fifo: list[Job] = []
        next_sequence = 1
        dispatched: set[int] = set()
        signed_at: dict[int, int] = {}
        verified_at: dict[int, int] = {}
        intervals: dict[str, list[int]] = {
            "enqueue_to_dispatch": [],
            "dispatch_to_worker_ready": [],
            "enqueue_to_worker_ready": [],
            "release_to_signed_receipt": [],
            "release_to_verified_echo_close_worker_exit": [],
            "enqueue_to_verified_completion": [],
        }

        def replenish_fifo() -> None:
            nonlocal next_sequence
            while next_sequence <= args.jobs and len(fifo) < QUEUE_CAPACITY:
                fifo.append(Job(next_sequence, time.monotonic_ns()))
                next_sequence += 1
            require(len(fifo) <= QUEUE_CAPACITY, "synthetic job FIFO exceeded its bound")

        replenish_fifo()
        require(len(fifo) == QUEUE_CAPACITY, "initial synthetic job FIFO was not full")
        run_started_ns = time.monotonic_ns()

        def dispatch(side: int) -> Slot:
            require(bool(fifo), "dispatch attempted with an empty synthetic job FIFO")
            job = fifo.pop(0)
            require(job.sequence not in dispatched, "synthetic job was dispatched twice")
            dispatch_ns = time.monotonic_ns()
            slot_stack = ExitStack()
            per_slot_stacks[job.sequence] = slot_stack
            info = inherited.start_worker(slot_stack, args, signer, identity, listener)
            ready_ns = time.monotonic_ns()
            held = service.hold_worker(slot_stack, args, info, identity, job.sequence - 1)
            inherited.wait_accepted(listener, info, timeout=8)
            check_listener(listener, original_listener, f"job dispatch {job.sequence}")
            require(info[0] == job.sequence,
                    "service admission ordinal did not match sequential dispatch")
            slot = Slot(job, side, slot_stack, info, held, info[0], dispatch_ns, ready_ns)
            require(pin_is_live(slot), "new worker did not retain a genuine live retry pin")
            dispatched.add(job.sequence)
            intervals["enqueue_to_dispatch"].append(dispatch_ns - job.enqueued_ns)
            intervals["dispatch_to_worker_ready"].append(ready_ns - dispatch_ns)
            intervals["enqueue_to_worker_ready"].append(ready_ns - job.enqueued_ns)
            return slot

        live: list[Slot] = []
        for side in (0, 1):
            for _ in range(COHORT_SIZE):
                live.append(dispatch(side))
        check_live_set(live, signer, PINNED_SIZE, "initial overlap")
        max_live_pins = len(live)

        side = 0
        while live:
            cohort = [slot for slot in live if slot.side == side]
            if not cohort:
                side = 1 - side
                cohort = [slot for slot in live if slot.side == side]
            require(len(cohort) == COHORT_SIZE,
                    "alternating release cohort did not contain four workers")
            other = [slot for slot in live if slot not in cohort]
            require(len(live) in (COHORT_SIZE, PINNED_SIZE),
                    "unexpected number of concurrent service workers")
            check_live_set(live, signer, len(live), "cohort before release")

            started: dict[int, threading.Event] = {
                slot.ordinal: threading.Event() for slot in cohort
            }

            def finish_retry(slot: Slot) -> int:
                started[slot.ordinal].set()
                batch.finish_retry(slot.held, identity, success=True)
                return time.monotonic_ns()

            release_at: dict[int, int] = {}
            with ThreadPoolExecutor(max_workers=COHORT_SIZE,
                                    thread_name_prefix="custody-service-load") as pool:
                futures = {pool.submit(finish_retry, slot): slot for slot in cohort}
                launch_deadline = time.monotonic() + service.RESULT_TIMEOUT
                for event in started.values():
                    remaining = launch_deadline - time.monotonic()
                    require(remaining > 0 and event.wait(remaining),
                            "TLS completion thread did not start before release")

                for slot in cohort:
                    release_at[slot.ordinal] = time.monotonic_ns()
                    slot.held[0].release()

                result_deadline = time.monotonic() + service.RESULT_TIMEOUT
                for _ in range(COHORT_SIZE):
                    remaining = result_deadline - time.monotonic()
                    require(remaining > 0, "cohort signer-result deadline expired")
                    ordinal, status = signer.result(timeout=remaining)
                    receipt_ns = time.monotonic_ns()
                    require(ordinal in release_at and ordinal not in signed_at and
                            status == service.SIGNED,
                            "cohort returned an unexpected or duplicate signer result")
                    signed_at[ordinal] = receipt_ns
                    intervals["release_to_signed_receipt"].append(
                        receipt_ns - release_at[ordinal]
                    )

                cohort_ordinals = {slot.ordinal for slot in cohort}
                kept_ordinals = {slot.ordinal for slot in other}
                require(set(signed_at).issuperset(cohort_ordinals) and
                        signer.active == kept_ordinals,
                        "four result receipts did not leave only the other live pins")
                if other:
                    check_live_set(other, signer, COHORT_SIZE,
                                   "held sibling cohort during result drain")

                for future in as_completed(futures):
                    slot = futures[future]
                    completed_ns = future.result()
                    require(slot.ordinal not in verified_at and
                            completed_ns >= release_at[slot.ordinal],
                            "verified completion timestamp was duplicated or invalid")
                    verified_at[slot.ordinal] = completed_ns
                    intervals["release_to_verified_echo_close_worker_exit"].append(
                        completed_ns - release_at[slot.ordinal]
                    )
                    intervals["enqueue_to_verified_completion"].append(
                        completed_ns - slot.job.enqueued_ns
                    )
                    replenish_fifo()

            for slot in cohort:
                slot.stack.close()
                per_slot_stacks.pop(slot.job.sequence, None)
                live.remove(slot)

            check_listener(listener, original_listener, "cohort retirement")
            require(signer.active == {slot.ordinal for slot in live},
                    "retiring a cohort changed outstanding signer admissions")
            require(custody.record_bytes(state) == expected_record,
                    "cohort changed the independently verified issuer record")

            pending_dispatch = len(dispatched) < args.jobs
            if pending_dispatch:
                require(bool(fifo), "job FIFO was empty at a required slot turnover")
                require(len(fifo) >= COHORT_SIZE,
                        "job FIFO could not refill a complete four-worker cohort")
                replacements = [dispatch(side) for _ in range(COHORT_SIZE)]
                live.extend(replacements)
                max_live_pins = max(max_live_pins, len(live))
                check_live_set(live, signer, PINNED_SIZE, "slot refill overlap")
                require(bool(fifo) or len(dispatched) == args.jobs,
                        "job FIFO lost pending work at a turnover")
            else:
                require(not fifo, "finite job source ended with undispatched queued work")
                if live:
                    check_live_set(live, signer, COHORT_SIZE, "tail overlap")

            side = 1 - side

        expected_ordinals = set(range(1, args.jobs + 1))
        expected_results = {ordinal: service.SIGNED for ordinal in expected_ordinals}
        require(dispatched == expected_ordinals and set(signed_at) == expected_ordinals and
                set(verified_at) == expected_ordinals and signer.active == set() and
                signer.results == expected_results,
                "service did not produce exact distinct signed and verified completions")
        require(len(intervals["enqueue_to_dispatch"]) == args.jobs and
                len(intervals["dispatch_to_worker_ready"]) == args.jobs and
                len(intervals["enqueue_to_worker_ready"]) == args.jobs and
                len(intervals["release_to_signed_receipt"]) == args.jobs and
                len(intervals["release_to_verified_echo_close_worker_exit"]) == args.jobs and
                len(intervals["enqueue_to_verified_completion"]) == args.jobs,
                "aggregate interval counts did not match the requested service load")

        outcomes = signer.finish(failed=False)
        require(outcomes == expected_results,
                "finite signer shutdown did not retain exact signed results")
        check_listener(listener, original_listener, "final listener check")
        require(custody.record_bytes(state) == expected_record,
                "final issuer record differed from its independent reference")
        run_finished_ns = max(verified_at.values())
        elapsed_ns = run_finished_ns - run_started_ns
        require(elapsed_ns > 0, "service load elapsed interval was not positive")

    report = {
        "jobs": args.jobs,
        "signed_receipts": len(signed_at),
        "verified_echo_close_worker_exit": len(verified_at),
        "overlapping_live_hrr_pins": max_live_pins,
        "same_inherited_listener": True,
        "issuer_record_unchanged": True,
        "intervals_ns": {name: aggregate(samples) for name, samples in intervals.items()},
        "elapsed_ns": elapsed_ns,
        "throughput_jobs_per_second": round(args.jobs * 1_000_000_000 / elapsed_ns, 3),
    }
    print("LOAD " + json.dumps(report, sort_keys=True, separators=(",", ":")), flush=True)
    print(f"PASS jobs={args.jobs} signed={args.jobs} verified_tls={args.jobs} "
          "same_listener=true issuer_record_unchanged=true", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    parser.add_argument("--jobs", type=parse_jobs, default=DEFAULT_JOBS)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(
        prefix="custody-service-load-", dir=custody.cache_directory(),
    ) as temporary:
        load_jobs(args, Path(temporary) / "run")


def handle_sigterm(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_sigterm)
    try:
        main()
    except KeyboardInterrupt:
        print("FAIL custody service load (interrupted)", file=sys.stderr)
        raise SystemExit(1) from None
    except Exception as exc:
        print(f"FAIL custody service load ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
