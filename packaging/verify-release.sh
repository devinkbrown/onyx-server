#!/usr/bin/env bash
# Independently verify an Onyx Server release is reproducible and untampered.
#
# Three checks, in order:
#   1. REPRODUCIBILITY — rebuild the CURRENT checkout from source with a clean
#      cache and confirm the static binary is byte-for-byte identical to the
#      SHA256SUMS manifest. Because the build is hermetic and deterministic, a
#      matching hash proves the published artifact was built from exactly this
#      source — no trust in the release machine required.
#   2. MANIFEST INTEGRITY — confirm every other published artifact (SBOM,
#      provenance) still matches SHA256SUMS, catching post-publish tampering.
#   3. SIGNATURE — if a cosign signature is present, verify it.
#
# Requires git, zig, sha256sum, and Python 3. cosign is optional (skipped if absent).
#
# Usage: packaging/verify-release.sh [path/to/SHA256SUMS] [target]
#         (default: dist/SHA256SUMS)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

SUMS="${1:-dist/SHA256SUMS}"
TARGET="${2:-x86_64-linux-musl}"
case "$TARGET" in
  x86_64-linux-musl) ARCH=x86_64 ;;
  aarch64-linux-musl) ARCH=aarch64 ;;
  *) echo "verify: unsupported target" >&2; exit 2 ;;
esac
CPU=baseline
OPTIMIZE_MODE="${ONYX_RELEASE_OPTIMIZE:-safe}"
case "$OPTIMIZE_MODE" in
  safe|fast)
    ZIG_RELEASE_FLAG="--release=${OPTIMIZE_MODE}"
    ;;
  *)
    echo "verify: unsupported ONYX_RELEASE_OPTIMIZE=$OPTIMIZE_MODE (expected safe or fast)" >&2
    exit 2
    ;;
esac

if [ ! -f "$SUMS" ]; then
  echo "verify: no manifest at $SUMS — run packaging/release.sh first (or pass its path)" >&2
  exit 2
fi
if ! GIT_STATUS="$(git status --porcelain 2>/dev/null)"; then
  echo "verify: cannot inspect working tree" >&2
  exit 2
fi
if [ -n "$GIT_STATUS" ]; then
  echo "verify: working tree is dirty — a reproducible check must run on a clean checkout" >&2
  exit 2
fi

SUMS_DIR="$(cd "$(dirname "$SUMS")" && pwd)"
SUMS_FILE="$(basename "$SUMS")"

# Bind exactly one target-specific artifact and metadata entry. No first-line guess.
FULLSHA="$(git rev-parse HEAD)"
VERSION="$(grep -oE '\.version = "[^"]+"' build.zig.zon | head -1 | sed -E 's/.*"([^"]+)".*/\1/')"
[[ "$FULLSHA" =~ ^[0-9a-f]{40,64}$ && "$VERSION" =~ ^[0-9A-Za-z.+_-]+$ ]] || { echo "verify: invalid source metadata" >&2; exit 2; }
ARTIFACT="onyx-server-${VERSION}-${TARGET}"
ZIG_BIN="${ZIG_BIN:-$(command -v zig)}"
ZIGVER="$("$ZIG_BIN" version)"
ZIG_SHA256="$(sha256sum "$ZIG_BIN" | cut -d' ' -f1)"
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"
EXPECTED="$(python3 - "$SUMS" "$SUMS_DIR/onyx-server.build.json" "$TARGET" "$ARCH" "$CPU" "$VERSION" "$FULLSHA" "$ZIGVER" "$ZIG_SHA256" "$ARTIFACT" "$SOURCE_DATE_EPOCH" "$ZIG_RELEASE_FLAG" <<'PYMETA'
import hashlib, json, re, sys
sums, path, target, arch, cpu, version, commit, zigver, zigsha, artifact, epoch, release_flag = sys.argv[1:]
try:
    entries = {}
    with open(sums, encoding='utf-8') as f:
        for line in f:
            match = re.fullmatch(r'([0-9a-f]{64}) [ *]([^/\\\n]+)\n?', line)
            if not match or match.group(2) in entries:
                raise ValueError('manifest')
            entries[match.group(2)] = match.group(1)
    with open(path, 'rb') as f:
        raw = f.read(65537)
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != entries.get('onyx-server.build.json'):
        raise ValueError('metadata digest')
    data = json.loads(raw)
    expected_digest = entries[artifact]
    expected = {'format': 1, 'target': target, 'architecture': arch, 'cpu': cpu,
                'version': version, 'commit': commit, 'zig_version': zigver,
                'zig_sha256': zigsha, 'artifact': artifact, 'sha256': expected_digest,
                'source_date_epoch': epoch,
                'flags': ['build', '-Dtarget=' + target, '-Dcpu=' + cpu, release_flag]}
    if data != expected:
        raise ValueError('metadata mismatch')
    print(expected_digest)
except (OSError, ValueError, KeyError, TypeError, UnicodeError):
    print('verify: invalid manifest or build metadata', file=sys.stderr)
    sys.exit(1)
PYMETA
)"
echo "verify: expected $EXPECTED  ($ARTIFACT)"
echo "verify: rebuilding from source @ $(git rev-parse --short HEAD) with a clean cache…"

CACHE="$(mktemp -d)"
trap 'rm -rf "$CACHE"' EXIT
"$ZIG_BIN" build -Dtarget="$TARGET" -Dcpu="$CPU" "$ZIG_RELEASE_FLAG" --cache-dir "$CACHE" --prefix "$CACHE/out" >/dev/null

ACTUAL="$(sha256sum "$CACHE/out/bin/onyx-server" | cut -d' ' -f1)"
echo "verify: rebuilt  $ACTUAL"

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "❌ verify: MISMATCH — the rebuild does not match the manifest (different source, toolchain, or tampering)." >&2
  exit 1
fi
echo "✅ verify: REPRODUCIBLE — the rebuild is byte-identical to the published artifact."

# --- Shipped-binary integrity: bind the DOWNLOADED binary to the manifest -----
# The check above proves the manifest reproduces from source, but hashes the
# freshly-rebuilt binary — NOT the one that shipped. Independently bind the
# shipped binary (when present) so a tampered download cannot pass on the
# strength of a clean rebuild alone.
if [ -f "$SUMS_DIR/$ARTIFACT" ]; then
  SHIPPED="$(sha256sum "$SUMS_DIR/$ARTIFACT" | cut -d' ' -f1)"
  if [ "$SHIPPED" != "$EXPECTED" ]; then
    echo "❌ verify: the SHIPPED binary $ARTIFACT does not match SHA256SUMS (tampering)." >&2
    exit 1
  fi
  echo "✅ verify: shipped binary matches SHA256SUMS."
fi

# --- Manifest integrity: SBOM + provenance still match SHA256SUMS -------------
# Validate every SHA256SUMS entry present alongside the manifest in Python so
# verification never depends on localized coreutils output strings.
python3 - "$SUMS" "$SUMS_DIR" <<'PYMANI'
import hashlib, os, re, sys
sums_path, sums_dir = sys.argv[1], sys.argv[2]
verified = 0
missing = 0
with open(sums_path, encoding='utf-8') as f:
    for line in f:
        match = re.fullmatch(r'([0-9a-f]{64}) [ *]([^/\\\n]+)\n?', line)
        if not match:
            print('❌ verify: malformed SHA256SUMS entry', file=sys.stderr)
            sys.exit(1)
        expected_hex, filename = match.group(1), match.group(2)
        target = os.path.join(sums_dir, filename)
        if not os.path.isfile(target):
            missing += 1
            continue
        h = hashlib.sha256()
        with open(target, 'rb') as tf:
            while True:
                chunk = tf.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        actual_hex = h.hexdigest()
        if actual_hex != expected_hex:
            print(f'❌ verify: {filename}: FAILED (expected {expected_hex}, got {actual_hex})', file=sys.stderr)
            sys.exit(1)
        verified += 1
if verified == 0:
    print('❌ verify: no manifest artifacts present to verify', file=sys.stderr)
    sys.exit(1)
if missing == 0:
    print(f'✅ verify: manifest integrity OK — all {verified} artifacts match SHA256SUMS.')
else:
    print(f'verify: (note) {missing} optional artifacts absent — verified all {verified} present artifacts.')
PYMANI

# --- Signature check ----------------------------------------------------------
# Key-file: set COSIGN_PUBKEY. Keyless (Fulcio/Rekor): set COSIGN_IDENTITY +
# COSIGN_OIDC_ISSUER (verified against the bundle release.sh emitted). Fail
# closed against signature stripping whenever verifier identity vars are set or
# ONYX_REQUIRE_SIGNATURE=1, and whenever signature material is present without
# valid verification.
SIG="$SUMS_DIR/SHA256SUMS.sig"
BUNDLE="$SUMS_DIR/SHA256SUMS.cosign.bundle"
VERIFIER_CONFIGURED=0
if [ -n "${COSIGN_PUBKEY:-}" ] || [ -n "${COSIGN_IDENTITY:-}" ] || [ -n "${COSIGN_OIDC_ISSUER:-}" ]; then
  VERIFIER_CONFIGURED=1
fi
if [ "$VERIFIER_CONFIGURED" -eq 1 ]; then
  if ! command -v cosign >/dev/null 2>&1; then
    echo "❌ verify: verifier configured but cosign is not installed." >&2
    exit 1
  fi
  if [ -n "${COSIGN_PUBKEY:-}" ]; then
    [ -f "$SIG" ] || { echo "❌ verify: COSIGN_PUBKEY is set but $SIG is missing (possible signature stripping)." >&2; exit 1; }
    cosign verify-blob --key "$COSIGN_PUBKEY" --signature "$SIG" -- "$SUMS" \
      && echo "✅ verify: signature valid" || { echo "❌ verify: BAD signature" >&2; exit 1; }
  elif [ -n "${COSIGN_IDENTITY:-}" ] && [ -n "${COSIGN_OIDC_ISSUER:-}" ]; then
    [ -f "$BUNDLE" ] || { echo "❌ verify: COSIGN_IDENTITY is set but $BUNDLE is missing (possible signature stripping)." >&2; exit 1; }
    cosign verify-blob --bundle "$BUNDLE" \
      --certificate-identity "$COSIGN_IDENTITY" \
      --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" -- "$SUMS" \
      && echo "✅ verify: keyless signature valid" || { echo "❌ verify: BAD signature" >&2; exit 1; }
  else
    echo "❌ verify: both COSIGN_IDENTITY and COSIGN_OIDC_ISSUER must be set together." >&2
    exit 1
  fi
elif [ -f "$SIG" ] || [ -f "$BUNDLE" ]; then
  if ! command -v cosign >/dev/null 2>&1; then
    if [ "${ONYX_ALLOW_UNSIGNED:-0}" = "1" ]; then
      echo "⚠️  verify: signature present but cosign not installed (allowed via ONYX_ALLOW_UNSIGNED=1)." >&2
    else
      echo "❌ verify: signature present but cosign not installed — refusing unverified release." >&2
      exit 1
    fi
  elif [ "${ONYX_ALLOW_UNSIGNED:-0}" = "1" ]; then
    echo "⚠️  verify: signature present but NOT verified (allowed via ONYX_ALLOW_UNSIGNED=1)." >&2
  else
    echo "❌ verify: signature present but verifier identity is unset — set COSIGN_PUBKEY or COSIGN_IDENTITY + COSIGN_OIDC_ISSUER." >&2
    exit 1
  fi
elif [ "${ONYX_REQUIRE_SIGNATURE:-0}" = "1" ]; then
  echo "❌ verify: ONYX_REQUIRE_SIGNATURE=1 but neither SHA256SUMS.sig nor SHA256SUMS.cosign.bundle is present." >&2
  exit 1
fi
