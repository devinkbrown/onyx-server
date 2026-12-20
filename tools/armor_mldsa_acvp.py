#!/usr/bin/env python3
"""Run pinned NIST ACVP ML-DSA keyGen/sigGen known-answer tests.

The source data is the public ACVP-Server sample set at the pinned Git commit
below. By default files are downloaded from GitHub. `--source-dir` uses an
existing ACVP JSON tree instead, which supports offline runs. In either mode,
all six upstream file hashes and the selected case metadata are checked before
selected vectors are extracted into a temporary .zig-cache directory and
passed to standalone Zig tests. The ACVP sample secret keys are never written
to tracked files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
REVISION = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
RAW_ROOT = (
    "https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
    f"{REVISION}/gen-val/json-files"
)
DATA_FILES = {
    "ML-DSA-keyGen-FIPS204/prompt.json": "e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953",
    "ML-DSA-keyGen-FIPS204/expectedResults.json": "2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85",
    "ML-DSA-keyGen-FIPS204/internalProjection.json": "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigGen-FIPS204/prompt.json": "ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6",
    "ML-DSA-sigGen-FIPS204/expectedResults.json": "17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261",
    "ML-DSA-sigGen-FIPS204/internalProjection.json": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
}

KEYGEN_CASES = {
    1: ("44", "ML-DSA-44"),
    26: ("65", "ML-DSA-65"),
    51: ("87", "ML-DSA-87"),
}
SIGGEN_CASES = {
    8: ("44_deterministic", "ML-DSA-44", True),
    45: ("65_deterministic", "ML-DSA-65", True),
    66: ("87_deterministic", "ML-DSA-87", True),
    194: ("44_randomized", "ML-DSA-44", False),
    223: ("65_randomized", "ML-DSA-65", False),
    247: ("87_randomized", "ML-DSA-87", False),
}


class DataError(Exception):
    """An upstream file or selected ACVP case did not match the pin."""


def load_bytes(
    source_dir: Path | None,
    relative_path: str,
) -> bytes:
    if source_dir is not None:
        path = source_dir / relative_path
        try:
            return path.read_bytes()
        except OSError as exc:
            raise DataError(f"cannot read source file {path}: {exc.strerror}") from exc

    url = f"{RAW_ROOT}/{relative_path}"
    try:
        with urlopen(url, timeout=60) as response:
            data = response.read()
    except OSError as exc:
        raise DataError(f"download failed for pinned NIST file {relative_path}: {exc}") from exc
    return data


def validate_top_level(document: object, mode: str, relative_path: str) -> dict:
    if not isinstance(document, dict):
        raise DataError(f"{relative_path}: top-level JSON value is not an object")
    expected = {
        "algorithm": "ML-DSA",
        "mode": mode,
        "revision": "FIPS204",
        "vsId": 42,
        "isSample": False,
    }
    for key, value in expected.items():
        if document.get(key) != value:
            raise DataError(f"{relative_path}: unexpected {key} metadata")
    if not isinstance(document.get("testGroups"), list):
        raise DataError(f"{relative_path}: missing testGroups")
    return document


def cases_by_id(document: dict, relative_path: str) -> dict[int, tuple[dict, dict]]:
    found: dict[int, tuple[dict, dict]] = {}
    for group in document["testGroups"]:
        if not isinstance(group, dict) or not isinstance(group.get("tests"), list):
            raise DataError(f"{relative_path}: malformed test group")
        for case in group["tests"]:
            if not isinstance(case, dict) or not isinstance(case.get("tcId"), int):
                raise DataError(f"{relative_path}: malformed test case")
            tc_id = case["tcId"]
            if tc_id in found:
                raise DataError(f"{relative_path}: duplicate tcId {tc_id}")
            found[tc_id] = (group, case)
    return found


def bytes_field(case: dict, key: str, label: str) -> bytes:
    value = case.get(key)
    if not isinstance(value, str) or len(value) % 2 != 0:
        raise DataError(f"{label}: missing or malformed {key}")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise DataError(f"{label}: malformed hexadecimal {key}") from exc


def require_hex_length(case: dict, key: str, size: int, label: str) -> bytes:
    data = bytes_field(case, key, label)
    if len(data) != size:
        raise DataError(f"{label}: unexpected {key} length")
    return data


def require_equal_fields(left: dict, right: dict, keys: tuple[str, ...], label: str) -> None:
    for key in keys:
        if left.get(key) != right.get(key):
            raise DataError(f"{label}: selected prompt/projection {key} differs")


def zig_array(data: bytes, indent: str = "        ") -> str:
    if not data:
        return "[_]u8{}"
    rows = []
    for start in range(0, len(data), 16):
        rows.append(indent + ", ".join(f"0x{byte:02x}" for byte in data[start : start + 16]) + ",")
    return f"[{len(data)}]u8{{\n" + "\n".join(rows) + "\n    }"


def zig_field(name: str, data: bytes) -> str:
    array = zig_array(data)
    return f"    .{name} = {array},"


def write_vectors(
    keygen_vectors: dict[str, dict[str, bytes]],
    siggen_vectors: dict[str, dict[str, bytes | None]],
    output_path: Path,
) -> Path:
    lines = [
        "//! Generated by tools/armor_mldsa_acvp.py from pinned public NIST ACVP samples.",
        "//! This file is cache-only because the sample vectors contain secret-key bytes.",
        "",
    ]
    for suffix, fields in keygen_vectors.items():
        lines.append(f"pub const keygen_{suffix}: struct {{")
        for name in ("seed", "public_key", "secret_key"):
            lines.append(f"    {name}: [{len(fields[name])}]u8,")
        lines.append("} = .{")
        for name in ("seed", "public_key", "secret_key"):
            lines.append(zig_field(name, fields[name]))
        lines.extend(["};", ""])

    for suffix, fields in siggen_vectors.items():
        lines.append(f"pub const siggen_{suffix}: struct {{")
        for name in ("message", "public_key", "secret_key", "context", "signature"):
            lines.append(f"    {name}: [{len(fields[name])}]u8,")
        lines.append("    randomness: ?[32]u8,")
        lines.append("} = .{")
        for name in ("message", "public_key", "secret_key", "context", "signature"):
            lines.append(zig_field(name, fields[name]))
        randomness = fields["randomness"]
        if randomness is None:
            lines.append("    .randomness = null,")
        else:
            lines.append(f"    .randomness = {zig_array(randomness)},")
        lines.extend(["};", ""])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="ascii")
    output_path.chmod(0o600)
    return output_path


def prepare(source_dir: Path | None, work_dir: Path) -> Path:
    documents: dict[tuple[str, str], dict] = {}
    for relative_path, pinned_hash in DATA_FILES.items():
        raw = load_bytes(source_dir, relative_path)
        actual_hash = hashlib.sha256(raw).hexdigest()
        if actual_hash != pinned_hash:
            raise DataError(
                f"SHA-256 mismatch for {relative_path}: expected {pinned_hash}, got {actual_hash}"
            )
        try:
            parsed = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DataError(f"invalid JSON in {relative_path}") from exc
        mode = "keyGen" if "keyGen" in relative_path else "sigGen"
        documents[(mode, Path(relative_path).name)] = validate_top_level(parsed, mode, relative_path)

    indexed = {
        key: cases_by_id(document, f"{key[0]} {key[1]}")
        for key, document in documents.items()
    }
    key_prompt = indexed[("keyGen", "prompt.json")]
    key_expected = indexed[("keyGen", "expectedResults.json")]
    key_projection = indexed[("keyGen", "internalProjection.json")]
    sig_prompt = indexed[("sigGen", "prompt.json")]
    sig_expected = indexed[("sigGen", "expectedResults.json")]
    sig_projection = indexed[("sigGen", "internalProjection.json")]

    keygen_vectors: dict[str, dict[str, bytes]] = {}
    for tc_id, (suffix, parameter_set) in KEYGEN_CASES.items():
        label = f"keyGen tcId {tc_id}"
        prompt_group, prompt = key_prompt[tc_id]
        _, expected = key_expected[tc_id]
        projection_group, projection = key_projection[tc_id]
        if prompt_group.get("testType") != "AFT" or prompt_group.get("parameterSet") != parameter_set:
            raise DataError(f"{label}: unexpected test group")
        if projection_group.get("parameterSet") != parameter_set:
            raise DataError(f"{label}: unexpected internalProjection group")
        require_equal_fields(prompt, projection, ("seed",), label)
        require_equal_fields(expected, projection, ("pk", "sk"), label)
        keygen_vectors[suffix] = {
            "seed": require_hex_length(prompt, "seed", 32, label),
            "public_key": bytes_field(expected, "pk", label),
            "secret_key": bytes_field(expected, "sk", label),
        }

    siggen_vectors: dict[str, dict[str, bytes | None]] = {}
    for tc_id, (suffix, parameter_set, deterministic) in SIGGEN_CASES.items():
        label = f"sigGen tcId {tc_id}"
        prompt_group, prompt = sig_prompt[tc_id]
        _, expected = sig_expected[tc_id]
        projection_group, projection = sig_projection[tc_id]
        for group in (prompt_group, projection_group):
            if (
                group.get("testType") != "AFT"
                or group.get("parameterSet") != parameter_set
                or group.get("deterministic") is not deterministic
                or group.get("signatureInterface") != "external"
                or group.get("preHash") != "pure"
            ):
                raise DataError(f"{label}: case is not the requested external pure mode")
        require_equal_fields(prompt, projection, ("message", "sk", "context"), label)
        if not deterministic:
            require_equal_fields(prompt, projection, ("rnd",), label)
        require_equal_fields(expected, projection, ("signature",), label)
        if prompt.get("context") != "":
            raise DataError(f"{label}: expected empty context")

        randomness = None if deterministic else require_hex_length(prompt, "rnd", 32, label)
        siggen_vectors[suffix] = {
            "message": bytes_field(prompt, "message", label),
            "public_key": bytes_field(projection, "pk", label),
            "secret_key": bytes_field(prompt, "sk", label),
            "context": bytes_field(prompt, "context", label),
            "signature": bytes_field(expected, "signature", label),
            "randomness": randomness,
        }

    return write_vectors(keygen_vectors, siggen_vectors, work_dir / "vectors.zig")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source-dir",
        type=Path,
        help="offline ACVP JSON root (must contain ML-DSA-* directories)",
    )
    parser.add_argument("--zig-exe", default="zig", help="Zig executable (default: zig on PATH)")
    args = parser.parse_args()

    source_dir = args.source_dir.resolve() if args.source_dir is not None else None
    cache_dir = ROOT / ".zig-cache"
    cache_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="armor_mldsa_acvp-", dir=cache_dir) as temporary_dir:
        work_dir = Path(temporary_dir)
        try:
            vector_path = prepare(source_dir, work_dir)
        except DataError as exc:
            print(f"ACVP input error: {exc}", file=sys.stderr)
            return 1

        print(
            f"Validated 6 SHA-256-pinned ACVP files at {REVISION}; "
            "selected 3 keyGen and 6 sigGen cases."
        )
        print("Selected vectors were generated in a temporary .zig-cache directory.")
        zig_env = os.environ.copy()
        zig_cache_root = ROOT / ".zig-cache/armor_mldsa_acvp/zig-cache"
        zig_env["ZIG_LOCAL_CACHE_DIR"] = str(zig_cache_root / "local")
        zig_env["ZIG_GLOBAL_CACHE_DIR"] = str(zig_cache_root / "global")
        for optimize in ("Debug", "ReleaseSafe"):
            command = [
                args.zig_exe,
                "test",
                f"-O{optimize}",
                "--dep",
                "vectors",
                "-Mroot=tools/armor_mldsa_acvp.zig",
                f"-Mvectors={vector_path}",
            ]
            print(f"Running: {' '.join(command)}", flush=True)
            result = subprocess.run(command, cwd=ROOT, env=zig_env, check=False)
            if result.returncode != 0:
                return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
