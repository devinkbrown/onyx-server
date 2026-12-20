#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# tools/openssl_interop.sh — TCP TLS interoperability between Armor and the
# system OpenSSL, in both directions (audit 2026-11-07 Phase 4 item 4).
#
#   Server side: boots a private onyx-server daemon (temp config, temp PKI,
#   loopback ports — like tools/upgrade_smoke.py) and runs `openssl s_client`
#   against its [tls] listener for every TLS 1.3 cipher suite, every supported
#   group (X25519, secp256r1, X25519MLKEM768 when this OpenSSL has it, plus a
#   HelloRetryRequest case), every enabled TLS 1.2 suite (ECDSA and RSA
#   leaves), 1.3 and 1.2 session resumption (-sess_out / -sess_in), ALPN, and
#   an OCSP status_request (-status). Also check WSS, ML-DSA-44/-65/-87 client
#   proofs, disabled/declined proof controls and the hybrid-only listener. Each
#   successful IRC handshake verifies the chain (-verify_return_error) and carries
#   IRC application data (NICK/USER -> 001).
#
#   Client side: builds tools/openssl_interop_client.zig (the daemon's real
#   `http_fetch` outbound path: TLS 1.3 client with the hardened TLS 1.2
#   fallback, chain verified against the test CA) and fetches from
#   `openssl s_server -www` pinned to each suite / group / version. The
#   s_server status page names what OpenSSL negotiated, which is asserted.
#
# Requirements: openssl >= 3.0, python3 (free-port probe only), and a real
# Zig 0.17 on PATH when the client helper or daemon must be built. Nothing
# here touches an installed service; everything lives in one mktemp dir.
#
# Usage:
#   tools/openssl_interop.sh [path-to-onyx-server]
# Env:
#   ONYX_BIN            daemon binary (default zig-out/bin/onyx-server; built
#                       with `zig build -Doptimize=ReleaseSafe` when missing)
#   OPENSSL             openssl binary (default: openssl on PATH)
#   INTEROP_KEEP=1      keep the temp dir (logs, PKI) for inspection
#   ONYX_INTEROP_STRICT=1  release-gate mode: any SKIP is a FAIL
#
# Exit 0 = every required case passed. Optional cases (a group this OpenSSL
# lacks) are reported as SKIP and fail the run only in strict mode.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPENSSL="${OPENSSL:-openssl}"
ONYX_BIN="${1:-${ONYX_BIN:-${repo_root}/zig-out/bin/onyx-server}}"
# The daemon is exec'd from its own temp dir, so a relative path must be
# anchored to the caller's cwd now.
[[ "${ONYX_BIN}" == /* ]] || ONYX_BIN="${PWD}/${ONYX_BIN}"
STRICT="${ONYX_INTEROP_STRICT:-0}"

work="$(mktemp -d "${TMPDIR:-/tmp}/onyx-openssl-interop.XXXXXX")"
pids=()
cleanup() {
  local pid
  for pid in "${pids[@]:-}"; do
    [[ -n "${pid}" ]] && kill "${pid}" 2>/dev/null && wait "${pid}" 2>/dev/null
  done
  if [[ "${INTEROP_KEEP:-0}" == "1" ]]; then
    echo "[interop] kept ${work}"
  else
    rm -rf "${work}"
  fi
}
trap cleanup EXIT

pass=0
fail=0
skip=0
results=()
record() { # record PASS|FAIL|SKIP "name" "detail"
  local status="$1" detail="${3:-}"
  if [[ "${status}" == SKIP && "${STRICT}" == "1" ]]; then
    status=FAIL
    detail="${detail} (SKIP is a failure under ONYX_INTEROP_STRICT=1)"
  fi
  results+=("$(printf '%-5s %-46s %s' "${status}" "$2" "${detail}")")
  case "${status}" in
    PASS) pass=$((pass + 1)) ;;
    FAIL) fail=$((fail + 1)) ;;
    SKIP) skip=$((skip + 1)) ;;
  esac
  printf '[interop] %-5s %s %s\n' "${status}" "$2" "${detail}"
}

die() {
  echo "[interop] $*" >&2
  exit 2
}

command -v "${OPENSSL}" >/dev/null || die "openssl not found"
command -v python3 >/dev/null || die "python3 not found"
ossl_version="$("${OPENSSL}" version)"
echo "[interop] ${ossl_version}"
case "${ossl_version}" in
  "OpenSSL 3."*) ;;
  *) die "need OpenSSL 3.x (got: ${ossl_version})" ;;
esac

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

wait_port() { # wait_port port seconds
  local port="$1" deadline=$((SECONDS + $2))
  while ((SECONDS < deadline)); do
    if python3 -c 'import socket,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1])),0.5); s.close()' "${port}" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

# What s_client prints for the negotiated group: classic ECDHE groups show as
# the peer's temporary key, KEM/hybrid groups as "Negotiated TLS1.3 group".
group_evidence() {
  case "$1" in
    x25519) echo "Peer Temp Key: X25519" ;;
    secp256r1) echo "Peer Temp Key: ECDH, prime256v1" ;;
    *) echo "Negotiated TLS1.3 group: $1" ;;
  esac
}

group_supported() { # does this OpenSSL offer TLS group $1?
  "${OPENSSL}" list -tls-groups 2>/dev/null | tr ':' '\n' | grep -qix "$1"
}

# ── Build ────────────────────────────────────────────────────────────────────

if [[ ! -x "${ONYX_BIN}" ]]; then
  echo "[interop] building onyx-server (ReleaseSafe)"
  (cd "${repo_root}" && zig build -Doptimize=ReleaseSafe) || die "daemon build failed"
fi
[[ -x "${ONYX_BIN}" ]] || die "daemon binary not found: ${ONYX_BIN}"

client_bin="${work}/openssl_interop_client"
cat >"${work}/build_info.zig" <<'EOF'
pub const git_commit: []const u8 = "interop";
pub const version: []const u8 = "0.0.0+interop";
pub const windows_rollover_smoke: bool = false;
EOF
echo "[interop] building the http_fetch client helper"
(cd "${repo_root}" && zig build-exe -OReleaseSafe \
  --dep onyx_server -Mroot=tools/openssl_interop_client.zig \
  --dep build_info -Monyx_server=src/root.zig \
  -Mbuild_info="${work}/build_info.zig" \
  --cache-dir "${work}/zig-cache" \
  -femit-bin="${client_bin}") || die "client helper build failed"

# Bounded interactive s_client driver. IRC, SASL, and TLS 1.3 ticket messages
# are advanced only after the expected server line has arrived; the complete
# -msg transcript stays in the private per-case file under ${work}.
s_client_driver="${work}/s_client_driver.py"
cat >"${s_client_driver}" <<'PY'
import os
import re
import hashlib
import secrets
import select
import ssl
import subprocess
import sys
import time

openssl, port, ca, logfile, mode, nick, *extra = sys.argv[1:]
expect_proof = None
if mode == "external":
    if not extra or extra[0] not in ("yes", "no"):
        raise SystemExit("external mode needs expect_proof=yes|no")
    expect_proof = extra.pop(0)

if mode == "cert-lifecycle":
    if len(extra) != 2:
        raise SystemExit("cert-lifecycle mode needs a client certificate and key path")
    client_cert, client_key = extra
    account = "interopcert" + secrets.token_hex(4)
    password = secrets.token_urlsafe(19)
    with open(client_cert, "r", encoding="ascii") as cert_file:
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_file.read())).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise SystemExit("failed to calculate a lowercase SHA-256 certificate fingerprint")

    def lifecycle_connection(phase, phase_index, log):
        connection_nick = "cert" + secrets.token_hex(5)
        cmd = [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
               "-CAfile", ca, "-verify_return_error", "-verify_hostname", "localhost",
               "-nocommands", "-tls1_3", "-groups", "X25519MLKEM768", "-alpn", "irc", "-msg",
               "-cert", client_cert, "-key", client_key]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, bufsize=0)
        fd = proc.stdout.fileno()
        transcript = bytearray()

        def read_chunk(deadline, what):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"timeout waiting for {what}")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise RuntimeError(f"timeout waiting for {what}")
            chunk = os.read(fd, 65536)
            if not chunk:
                raise RuntimeError(f"s_client exited before {what}")
            transcript.extend(chunk)
            log.write(chunk)
            log.flush()

        def expect(pattern, what, timeout=10):
            regex = re.compile(pattern)
            deadline = time.monotonic() + timeout
            while not regex.search(transcript):
                if proc.poll() is not None:
                    raise RuntimeError(f"s_client exited before {what} (status {proc.returncode})")
                read_chunk(deadline, what)

        def send(line):
            payload = line.encode("ascii")
            view = memoryview(payload)
            while view:
                written = os.write(proc.stdin.fileno(), view)
                view = view[written:]

        def register():
            send(f"NICK {connection_nick}\r\nUSER interop 0 * :certificate lifecycle\r\n")
            expect(rb"(?m)^:[^ \r\n]+ 001 " + re.escape(connection_nick.encode()) + rb" :", "IRC 001")

        def caps_and_sasl():
            send("CAP LS 302\r\n")
            expect(rb"(?m)^:[^ \r\n]+ CAP \* LS(?:[ \r\n])", "CAP LS")
            send("CAP REQ :sasl standard-replies\r\n")
            expect(rb"(?m)^:[^ \r\n]+ CAP \* ACK :[^\r\n]*\bsasl(?:=[^ \r\n]+)?(?:[ \r\n]|$)",
                   "CAP ACK sasl")
            expect(rb"(?m)^:[^ \r\n]+ CAP \* ACK :[^\r\n]*\bstandard-replies(?:[ \r\n]|$)",
                   "CAP ACK standard-replies")

        def authenticate(expect_success):
            caps_and_sasl()
            send("AUTHENTICATE EXTERNAL\r\n")
            expect(rb"(?m)^(?:[^\r\n ]+ )?AUTHENTICATE \+\r?$", "SASL EXTERNAL challenge +")
            send("AUTHENTICATE +\r\n")
            target = rb"(?:\*|" + re.escape(connection_nick.encode()) + rb")"
            if expect_success:
                expect(rb"(?m)^:[^ \r\n]+ 900 " + target + rb" [^\r\n]*" + re.escape(account.encode()) +
                       rb"[^\r\n]*\r?$", "account-specific SASL 900", timeout=60)
                expect(rb"(?m)^:[^ \r\n]+ 903 " + target + rb" :[^\r\n]*\r?$", "SASL 903", timeout=60)
            else:
                expect(rb"(?m)^:[^ \r\n]+ 904 " + target + rb" :[^\r\n]*\r?$", "SASL 904", timeout=60)
                if re.search(rb"(?m)^:[^ \r\n]+ (?:900|903|330) " + target + rb" ", transcript):
                    raise RuntimeError("removed certificate unexpectedly authenticated an account")

        def finish():
            try:
                send("QUIT :done\r\n")
            except (BrokenPipeError, OSError):
                pass
            try:
                proc.stdin.close()
            except OSError:
                pass
            deadline = time.monotonic() + 1.5
            while proc.poll() is None and time.monotonic() < deadline:
                ready, _, _ = select.select([fd], [], [], max(0.0, min(0.1, deadline - time.monotonic())))
                if ready:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    transcript.extend(chunk)
                    log.write(chunk)
                    log.flush()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            return proc.returncode

        try:
            expect(b"Verification: OK", "verified TLS certificate")
            expect(b"Negotiated TLS1.3 group: X25519MLKEM768", "hybrid TLS group")
            expect(rb"(?m)^<<< .*Handshake.*CertificateRequest", "server CertificateRequest")
            expect(rb"(?m)^>>> .*Handshake.*CertificateVerify", "client CertificateVerify")
            if phase == "enroll":
                caps_and_sasl()
                send("CAP END\r\n")
                register()
                send(f"REGISTER {account} * {password}\r\n")
                expect(rb"(?m)^:[^\r\n]*REGISTER SUCCESS " + re.escape(account.encode()) + rb"(?:[ \r\n]|$)",
                       "REGISTER SUCCESS", timeout=60)
                send(f"CERTADD {password}\r\n")
                expect(rb"(?mi)^:[^\r\n]*fingerprint " + fingerprint.encode() + rb" bound to " +
                       re.escape(account.encode()) + rb"[^\r\n]*\r?$", "CERTADD binding", timeout=60)
                send("CERTLIST\r\n")
                expect(rb"(?mi)^[^\r\n]*CERTLIST[^\r\n]*" + fingerprint.encode() + rb"[^\r\n]*\r?$",
                       "CERTLIST fingerprint", timeout=60)
                certlist_lines = [line for line in transcript.splitlines() if b"CERTLIST" in line]
                fingerprints = [value for line in certlist_lines for value in
                                re.findall(rb"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", line)]
                if fingerprints != [fingerprint.encode()]:
                    raise RuntimeError("CERTLIST did not return exactly the lowercase SHA-256 DER fingerprint")
            elif phase == "bound":
                authenticate(True)
                send("CAP END\r\n")
                register()
                send(f"CERTDEL {fingerprint}\r\n")
                expect(rb"(?mi)^:[^\r\n]*fingerprint " + fingerprint.encode() + rb" removed from " +
                       re.escape(account.encode()) + rb"[^\r\n]*\r?$", "CERTDEL removal", timeout=60)
                send("CERTLIST\r\n")
                expect(rb"(?m)^[^\r\n]*CERTLIST: no certificate fingerprints bound[^\r\n]*\r?$",
                       "empty CERTLIST", timeout=60)
            elif phase == "removed":
                authenticate(False)
                send("CAP END\r\n")
                register()
                if re.search(rb"(?m)^:[^ \r\n]+ (?:900|903|330) (?:\*|" +
                             re.escape(connection_nick.encode()) + rb") ", transcript):
                    raise RuntimeError("removed certificate received account success before IRC 001")
            else:
                raise RuntimeError("unknown certificate lifecycle phase")

            process_output = bytes(transcript)
            if b"Verification: OK" not in process_output or b"Negotiated TLS1.3 group: X25519MLKEM768" not in process_output or \
                    not re.search(rb"(?m)^>>> .*Handshake.*CertificateVerify", process_output):
                raise RuntimeError("fresh connection lacked verified hybrid client CertificateVerify")
            if password.encode() in process_output:
                raise RuntimeError("synthetic password appeared in the server transcript")
            if finish() != 0:
                raise RuntimeError("OpenSSL client failed to close the certificate lifecycle connection")
            log.write(f"\n[certificate lifecycle phase {phase_index}: {phase} passed]\n".encode("ascii"))
            log.flush()
        except Exception:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            raise

    try:
        with open(logfile, "wb") as log:
            lifecycle_connection("enroll", 1, log)
            lifecycle_connection("bound", 2, log)
            lifecycle_connection("removed", 3, log)
    except Exception as exc:
        print(f"s_client certificate lifecycle driver: {exc}", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

cmd = [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
       "-CAfile", ca, "-verify_return_error", "-verify_hostname", "localhost",
       "-nocommands", *extra]
proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, bufsize=0)
fd = proc.stdout.fileno()
transcript = bytearray()

def read_chunk(deadline, what):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError(f"timeout waiting for {what}")
    ready, _, _ = select.select([fd], [], [], remaining)
    if not ready:
        raise RuntimeError(f"timeout waiting for {what}")
    chunk = os.read(fd, 65536)
    if not chunk:
        raise RuntimeError(f"s_client exited before {what}")
    transcript.extend(chunk)
    log.write(chunk)
    log.flush()

def expect(pattern, what, timeout=10):
    regex = re.compile(pattern)
    deadline = time.monotonic() + timeout
    while not regex.search(transcript):
        if proc.poll() is not None:
            raise RuntimeError(f"s_client exited before {what} (status {proc.returncode})")
        read_chunk(deadline, what)

def send(line):
    payload = line.encode("ascii")
    view = memoryview(payload)
    while view:
        n = os.write(proc.stdin.fileno(), view)
        view = view[n:]

def register():
    send(f"NICK {nick}\r\nUSER interop 0 * :openssl interop\r\n")
    expect(rb"(?m)^:[^ \r\n]+ 001 " + re.escape(nick.encode()) + rb" :", "IRC 001")

def finish():
    try:
        send("QUIT :done\r\n")
    except (BrokenPipeError, OSError):
        pass
    try:
        proc.stdin.close()
    except OSError:
        pass
    deadline = time.monotonic() + 1.5
    while proc.poll() is None and time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], max(0.0, min(0.1, deadline - time.monotonic())))
        if ready:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            transcript.extend(chunk)
            log.write(chunk)
            log.flush()
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

try:
    with open(logfile, "wb") as log:
        if mode == "external":
            send("CAP LS 302\r\n")
            expect(rb"(?m)^:[^ \r\n]+ CAP \* LS(?:[ \r\n])", "CAP LS")
            send("CAP REQ :sasl\r\n")
            expect(rb"(?m)^:[^ \r\n]+ CAP \* ACK :[^\r\n]*\bsasl(?:=[^ \r\n]+)?(?:[ \r\n]|$)", "CAP ACK sasl")
            send("AUTHENTICATE EXTERNAL\r\n")
            target = re.escape(nick.encode())
            if expect_proof == "yes":
                expect(rb"(?m)^(?:[^\r\n ]+ )?AUTHENTICATE \+\r?$", "SASL EXTERNAL challenge +")
                send("AUTHENTICATE +\r\n")
                expect(rb"(?m)^:[^ \r\n]+ 904 (?:\*|" + target + rb") :", "anchored server 904")
            elif expect_proof == "no":
                expect(rb"(?m)^:onyx\.local 904 \* :Unsupported SASL mechanism\r?$", "immediate SASL EXTERNAL refusal")
                if re.search(rb"(?m)^(?:[^\r\n ]+ )?AUTHENTICATE \+\r?$", transcript):
                    raise RuntimeError("no-proof SASL refusal unexpectedly sent a challenge")
            if re.search(rb"(?m)^:[^ \r\n]+ (?:900|903|330) (?:\*|" + target + rb") ", transcript):
                raise RuntimeError("SASL refusal transcript also contained 900, 903, or 330")
            send("CAP END\r\n")
            register()
        elif mode in ("irc", "irc-ticket"):
            if mode == "irc-ticket":
                expect(rb"(?m)^<<< .*Handshake.*NewSessionTicket(?:\r?$|\r?\n)", "TLS 1.3 NewSessionTicket")
            register()
        else:
            raise RuntimeError(f"unknown driver mode {mode}")
        finish()
except Exception as exc:
    print(f"s_client driver: {exc}", file=sys.stderr)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    sys.exit(1)
PY

# The proxy counts actual client TCP accepts and forwards the bytes. It has no
# readiness probe; the helper's first accepted socket is its first connection.
counter_proxy="${work}/counter_proxy.py"
cat >"${counter_proxy}" <<'PY'
import signal
import socket
import sys
import threading

listen_port, target_port, count_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
stopping = False
count = 0

def stop(_signum, _frame):
    global stopping
    stopping = True

signal.signal(signal.SIGTERM, stop)

def bridge(client):
    try:
        upstream = socket.create_connection(("127.0.0.1", target_port), timeout=3)
    except OSError:
        client.close()
        return
    def copy(source, destination):
        try:
            while True:
                chunk = source.recv(65536)
                if not chunk:
                    break
                destination.sendall(chunk)
        except OSError:
            pass
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    left = threading.Thread(target=copy, args=(client, upstream), daemon=True)
    right = threading.Thread(target=copy, args=(upstream, client), daemon=True)
    left.start()
    right.start()
    left.join()
    right.join()
    client.close()
    upstream.close()

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", listen_port))
listener.listen()
listener.settimeout(0.2)
print("READY", flush=True)
try:
    while not stopping:
        try:
            client, _ = listener.accept()
        except TimeoutError:
            continue
        count += 1
        threading.Thread(target=bridge, args=(client,), daemon=True).start()
finally:
    listener.close()
    with open(count_path, "w", encoding="ascii") as out:
        out.write(str(count) + "\n")
PY

# ── PKI: one CA, an ECDSA P-256 leaf and an RSA-2048 leaf for localhost ──────

pki="${work}/pki"
mkdir -p "${pki}"
leaf_ext="${pki}/leaf.ext"
printf '%s\n' \
  'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=serverAuth' >"${leaf_ext}"
"${OPENSSL}" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "${pki}/ca.key" -out "${pki}/ca.pem" -days 2 -subj /CN=onyx-interop-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  >/dev/null 2>&1 || die "CA generation failed"
make_leaf() { # make_leaf name keygen-args...
  local name="$1"
  shift
  "${OPENSSL}" req -newkey "$@" -nodes -keyout "${pki}/${name}.key" \
    -out "${pki}/${name}.csr" -subj /CN=localhost >/dev/null 2>&1 &&
    "${OPENSSL}" x509 -req -in "${pki}/${name}.csr" -CA "${pki}/ca.pem" \
      -CAkey "${pki}/ca.key" -CAcreateserial -out "${pki}/${name}.pem" -days 2 \
      -extfile "${leaf_ext}" >/dev/null 2>&1 || die "leaf ${name} generation failed"
  # PKCS#8 PEM, the form tls_certs.loadFromDisk documents.
  "${OPENSSL}" pkcs8 -topk8 -nocrypt -in "${pki}/${name}.key" -out "${pki}/${name}.p8" ||
    die "leaf ${name} key conversion failed"
}
make_signed_leaf() { # make_signed_leaf name ca-name keygen-args...
  local name="$1" ca_name="$2"
  shift 2
  "${OPENSSL}" req -newkey "$@" -nodes -keyout "${pki}/${name}.key" \
    -out "${pki}/${name}.csr" -subj /CN=localhost >/dev/null 2>&1 &&
    "${OPENSSL}" x509 -req -in "${pki}/${name}.csr" -CA "${pki}/${ca_name}.pem" \
      -CAkey "${pki}/${ca_name}.key" -CAcreateserial -out "${pki}/${name}.pem" \
      -days 2 -extfile "${leaf_ext}" >/dev/null 2>&1 || return 1
}
make_leaf ecdsa ec -pkeyopt ec_paramgen_curve:P-256
make_leaf rsa rsa:2048
ca_der_b64="$("${OPENSSL}" x509 -in "${pki}/ca.pem" -outform DER | base64 -w0)"

# These PKI pairs prove the independent outbound ML-DSA policies: an ML-DSA
# leaf signed by the ordinary CA for require_mldsa, and an ECDSA leaf signed by
# an ML-DSA CA for require_mldsa_issuers.
mldsa_pki_ready=false
mldsa_ca_der_b64=""
make_mldsa_policy_pki() {
  "${OPENSSL}" req -x509 -newkey ML-DSA-65 -nodes -keyout "${pki}/mldsa-ca.key" \
    -out "${pki}/mldsa-ca.pem" -days 2 -subj /CN=onyx-interop-mldsa-ca \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1 || return 1
  make_signed_leaf server-mldsa ca ML-DSA-65 || return 1
  make_signed_leaf server-classical-from-mldsa mldsa-ca ec \
    -pkeyopt ec_paramgen_curve:P-256 || return 1
  mldsa_ca_der_b64="$("${OPENSSL}" x509 -in "${pki}/mldsa-ca.pem" -outform DER | base64 -w0)"
  mldsa_pki_ready=true
}

# ── Daemon ───────────────────────────────────────────────────────────────────

daemon_tls_port=""
daemon_ws_port=""
start_daemon() { # start_daemon leaf-name [hybrid]
  local name="$1" dir="${work}/daemon-$1-${2:-compat}"
  local tls12=true hybrid=false request=false ws_setting=""
  if [[ "${name}" == "rsa" ]]; then
    request=true
    daemon_ws_port="$(free_port)"
    ws_setting="ws = ${daemon_ws_port}"
  fi
  if [[ "${2:-}" == "hybrid" ]]; then
    tls12=false
    hybrid=true
    request=true
  fi
  mkdir -p "${dir}"
  local irc_port tls_port
  irc_port="$(free_port)"
  tls_port="$(free_port)"
  cat >"${dir}/onyx.toml" <<EOF
[node]
id = 1
[limits]
num_shards = 1
[listen]
host = "127.0.0.1"
irc = ${irc_port}
${ws_setting}
[sasl]
enabled = true
account_db = "${dir}/accounts.wal"
[tls]
enabled = true
port = ${tls_port}
cert_path = "${pki}/${name}.pem"
key_path = "${pki}/${name}.p8"
dns_name = "localhost"
enable_tls12 = ${tls12}
require_hybrid_kex = ${hybrid}
request_client_cert = ${request}
allow_mldsa_client_cert = ${hybrid}
enable_resumption = true
alpn = ["irc"]
EOF
  # Leave the setting absent for the default mismatch checks.
  if [[ "${name}" == "rsa" ]]; then
    echo "strict_alpn = false" >>"${dir}/onyx.toml"
  fi
  (
    cd "${dir}" || exit 1
    # A Debug daemon with [tls] enabled needs a large stack (upgrade_smoke.py).
    ulimit -s unlimited 2>/dev/null || ulimit -s 524288 2>/dev/null || true
    umask 077
    exec "${ONYX_BIN}" "${dir}/onyx.toml"
  ) >"${dir}/daemon.log" 2>&1 &
  pids+=("$!")
  if ! wait_port "${tls_port}" 20; then
    tail -20 "${dir}/daemon.log" >&2
    die "daemon (${name} leaf) did not open its TLS port"
  fi
  daemon_tls_port="${tls_port}"
  echo "[interop] daemon (${name} leaf) tls=127.0.0.1:${tls_port} log=${dir}/daemon.log"
}

stop_last_daemon() {
  local last=$((${#pids[@]} - 1))
  kill "${pids[${last}]}" 2>/dev/null
  wait "${pids[${last}]}" 2>/dev/null
  unset "pids[${last}]"
  pids=("${pids[@]}")
}

# s_client wrapper: runs one IRC registration over TLS and captures both the
# handshake summary (stderr with -brief, plus -sess_out etc.) and app data.
s_client_irc() { # s_client_irc outfile s_client-args...
  local out="$1"
  shift
  {
    printf 'NICK interop%s\r\nUSER interop 0 * :openssl interop\r\n' "$RANDOM"
    sleep 1.5
    printf 'QUIT :done\r\n'
    sleep 0.5
  } | timeout 20 "${OPENSSL}" s_client -connect "127.0.0.1:${daemon_tls_port}" \
    -servername localhost -CAfile "${pki}/ca.pem" -verify_return_error \
    -verify_hostname localhost "$@" >"${out}" 2>&1
}

# Assert helpers over one s_client transcript.
expect_in() { grep -qF -- "$2" "$1"; }

server_case() { # server_case name expect-substring s_client-args...
  local name="$1" want="$2"
  shift 2
  local out="${work}/s_client.$(echo "${name}" | tr -c 'A-Za-z0-9' '_').log"
  s_client_irc "${out}" "$@"
  if ! expect_in "${out}" "Verify return code: 0 (ok)" && ! expect_in "${out}" "Verification: OK"; then
    record FAIL "${name}" "chain did not verify ($(grep -m1 -iE 'error|alert' "${out}" | tr -d '\r'))"
  elif ! expect_in "${out}" "${want}"; then
    record FAIL "${name}" "missing '${want}' ($(grep -m1 -iE 'error|alert' "${out}" | tr -d '\r'))"
  elif ! grep -qE '^:[^ ]+ 001 ' "${out}"; then
    record FAIL "${name}" "handshake ok but no IRC 001 over TLS"
  else
    record PASS "${name}" "${want}"
  fi
}

client_sig_supported() { # OpenSSL's TLS scheme registry uses mldsa44/mldsa65/mldsa87.
  "${OPENSSL}" list -tls-signature-algorithms 2>/dev/null |
    tr ':' '\n' | grep -qi "^mldsa$1$"
}

make_client_leaf() { # make_client_leaf 44|65|87
  local variant="$1" name="mldsa${1}" key="${pki}/client-${1}.key" cert="${pki}/client-${1}.pem"
  [[ -s "${cert}" && -s "${key}" ]] && return 0
  if ! "${OPENSSL}" req -x509 -newkey "ML-DSA-${variant}" -nodes \
      -subj "/CN=onyx-interop-client-${variant}" -days 1 \
      -addext extendedKeyUsage=clientAuth -addext keyUsage=digitalSignature \
      -keyout "${key}" -out "${cert}" >/dev/null 2>&1; then
    record FAIL "s_client ${name} credential generation" "OpenSSL advertised ${name} TLS support but could not generate its disposable leaf"
    return 1
  fi
}

s_client_irc_external() { # s_client_irc_external outfile expect-proof [s_client-args...]
  local out="$1" expect_proof="$2"
  shift 2
  python3 "${s_client_driver}" "${OPENSSL}" "${daemon_tls_port}" "${pki}/ca.pem" \
    "${out}" external "interop${RANDOM}" "${expect_proof}" "$@"
}

s_client_irc_interactive() { # s_client_irc_interactive outfile irc|irc-ticket [s_client-args...]
  local out="$1" mode="$2"
  shift 2
  python3 "${s_client_driver}" "${OPENSSL}" "${daemon_tls_port}" "${pki}/ca.pem" \
    "${out}" "${mode}" "interop${RANDOM}" "$@"
}

s_client_irc_cert_lifecycle() { # s_client_irc_cert_lifecycle outfile
  local out="$1"
  make_client_leaf 65 || return 1
  python3 "${s_client_driver}" "${OPENSSL}" "${daemon_tls_port}" "${pki}/ca.pem" \
    "${out}" cert-lifecycle "interop${RANDOM}" "${pki}/client-65.pem" "${pki}/client-65.key"
}

check_client_proof() { # check_client_proof 44|65|87 yes|no present|declined [check-login [mode]]
  local variant="$1" expect_proof="$2" credential="$3" check_login="${4:-0}" mode="${5:-$3}"
  local name="s_client ML-DSA-${variant} ${mode} proof ${expect_proof}"
  local out="${work}/client-proof-${variant}-${credential}-${mode}-proof-${expect_proof}.log"
  if ! client_sig_supported "${variant}"; then
    record SKIP "${name}" "TLS signature scheme unavailable in this OpenSSL"
    return
  fi

  local -a args=(-tls1_3 -msg)
  if [[ "${credential}" == present ]]; then
    make_client_leaf "${variant}" || return
    args+=(-cert "${pki}/client-${variant}.pem" -key "${pki}/client-${variant}.key")
  fi
  if [[ "${check_login}" == 1 ]]; then
    if ! s_client_irc_external "${out}" "${expect_proof}" "${args[@]}"; then
      record FAIL "${name}" "interactive s_client driver failed"
      return
    fi
  else
    if ! s_client_irc "${out}" "${args[@]}"; then
      record FAIL "${name}" "s_client failed"
      return
    fi
  fi

  local proof=no
  if grep -qE '^>>> .*Handshake.*CertificateVerify' "${out}"; then proof=yes; fi
  if ! grep -qE '^<<< .*Handshake.*CertificateRequest' "${out}" ||
      ! grep -qE '^:[^ ]+ 001 ' "${out}" || [[ "${proof}" != "${expect_proof}" ]]; then
    record FAIL "${name}" "client CertificateVerify=${proof}; expected request, proof=${expect_proof}, and IRC registration"
    return
  fi
  if [[ "${check_login}" == 1 ]]; then
    if ! grep -qE '^:[^ ]+ 904 (\*|interop[0-9]+) :' "${out}" ||
        grep -qE '^:[^ ]+ (900|903|330) (\*|interop[0-9]+) ' "${out}"; then
      record FAIL "${name}" "unenrolled certificate did not fail SASL EXTERNAL without login"
      return
    fi
    record PASS "${name}" "client CertificateVerify=${proof}; IRC 001; SASL EXTERNAL refused (no 900/903/330)"
  else
    record PASS "${name}" "client CertificateVerify=${proof}; IRC 001"
  fi
}

run_server_side() {
  start_daemon ecdsa

  local suite
  for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
    server_case "s_client tls1.3 ${suite}" "Ciphersuite: ${suite}" \
      -tls1_3 -ciphersuites "${suite}" -brief
  done

  local group
  for group in x25519 secp256r1 X25519MLKEM768; do
    if ! group_supported "${group}"; then
      record SKIP "s_client tls1.3 group ${group}" "not in this OpenSSL"
      continue
    fi
    server_case "s_client tls1.3 group ${group}" "$(group_evidence "${group}")" \
      -tls1_3 -groups "${group}"
  done
  # With an explicit list OpenSSL sends a key share only for the first group;
  # secp384r1 is unsupported, so completing on X25519 requires the server's
  # HelloRetryRequest (RFC 8446 §4.1.4) — the -msg trace must show two
  # ServerHello-type messages (HRR is encoded as a ServerHello).
  server_case "s_client tls1.3 HRR secp384r1->x25519" "$(group_evidence x25519)" \
    -tls1_3 -groups secp384r1:x25519 -msg
  local hrr_log="${work}/s_client.s_client_tls1_3_HRR_secp384r1__x25519_.log"
  if [[ -f "${hrr_log}" ]] && (($(grep -c 'Handshake.*ServerHello' "${hrr_log}") < 2)); then
    record FAIL "s_client tls1.3 HRR round trip" "expected HelloRetryRequest + ServerHello in the -msg trace"
  elif [[ -f "${hrr_log}" ]]; then
    record PASS "s_client tls1.3 HRR round trip" "HelloRetryRequest observed"
  fi

  for suite in ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-CHACHA20-POLY1305; do
    server_case "s_client tls1.2 ${suite}" "Ciphersuite: ${suite}" \
      -tls1_2 -cipher "${suite}" -brief
  done

  # Resumption: first connection saves the session (TLS 1.3 tickets arrive
  # after the handshake, which the 2 s IRC exchange gives time to read).
  local v
  for v in tls1_3 tls1_2; do
    local sess="${work}/sess.${v}.pem"
    local out1="${work}/s_client.resume1.${v}.log" out2="${work}/s_client.resume2.${v}.log"
    s_client_irc "${out1}" "-${v}" -sess_out "${sess}"
    if [[ ! -s "${sess}" ]]; then
      record FAIL "s_client ${v} resumption" "no session saved ($(grep -m1 -iE 'error|alert' "${out1}" | tr -d '\r'))"
      continue
    fi
    s_client_irc "${out2}" "-${v}" -sess_in "${sess}"
    if expect_in "${out2}" "Reused, TLSv1"; then
      record PASS "s_client ${v} resumption" "$(grep -m1 -F 'Reused, TLSv1' "${out2}" | tr -d '\r')"
    else
      record FAIL "s_client ${v} resumption" "second connection was not resumed ($(grep -m1 -E '^(New|Reused), ' "${out2}" | tr -d '\r'))"
    fi
  done

  # (-brief omits the ALPN line, so these use the full summary.)
  server_case "s_client tls1.3 ALPN irc" "ALPN protocol: irc" -tls1_3 -alpn irc
  server_case "s_client tls1.2 ALPN irc" "ALPN protocol: irc" -tls1_2 -alpn irc
  # RFC 7301 §3.2 requires a fatal alert before any application data.
  for v in tls1_3 tls1_2; do
    local mismatch="${work}/alpn-strict-${v}.log"
    if ! s_client_irc "${mismatch}" "-${v}" -alpn h2 -brief &&
        grep -qiE 'no application protocol|alert number 120' "${mismatch}" &&
        ! grep -qE '^:[^ ]+ 001 ' "${mismatch}"; then
      record PASS "s_client ${v} default ALPN mismatch" "no_application_protocol"
    else
      record FAIL "s_client ${v} default ALPN mismatch" "expected alert 120 before IRC registration"
    fi
  done

  # OCSP status_request: no responder is configured for the test CA, so the
  # server must simply not staple (RFC 6066 §8) and the handshake proceeds.
  server_case "s_client tls1.3 status_request" "OCSP response: no response sent" -tls1_3 -status
  server_case "s_client tls1.2 status_request" "OCSP response: no response sent" -tls1_2 -status

  stop_last_daemon
  start_daemon rsa
  server_case "s_client explicit ALPN compatibility" "No ALPN negotiated" -tls1_3 -alpn h2
  local variant
  for variant in 44 65 87; do
    check_client_proof "${variant}" no present 1 disabled
  done
  # The same daemon requests client credentials on IRC. Neither WSS engine
  # may send a CertificateRequest, even to a client that could answer one.
  for v in tls1_3 tls1_2; do
    local ws_log="${work}/wss-${v}.log"
    if timeout 15 "${OPENSSL}" s_client -connect "127.0.0.1:${daemon_ws_port}" \
        -servername localhost -CAfile "${pki}/ca.pem" -verify_hostname localhost \
        -verify_return_error "-${v}" -alpn h2,http/1.1 -msg </dev/null >"${ws_log}" 2>&1 &&
        expect_in "${ws_log}" "ALPN protocol: http/1.1" &&
        expect_in "${ws_log}" "Verify return code: 0 (ok)" &&
        ! grep -qE '^<<< .*Handshake.*CertificateRequest' "${ws_log}"; then
      record PASS "s_client ${v} WSS" "http/1.1 without CertificateRequest"
    else
      record FAIL "s_client ${v} WSS" "expected verified http/1.1 without client auth"
    fi
  done
  server_case "s_client tls1.3 RSA leaf (rsa_pss_rsae)" "Ciphersuite: TLS_AES_128_GCM_SHA256" \
    -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -brief
  for suite in ECDHE-RSA-AES128-GCM-SHA256 ECDHE-RSA-AES256-GCM-SHA384 ECDHE-RSA-CHACHA20-POLY1305; do
    server_case "s_client tls1.2 ${suite}" "Ciphersuite: ${suite}" \
      -tls1_2 -cipher "${suite}" -brief
  done
  stop_last_daemon

  if group_supported X25519MLKEM768; then
    start_daemon ecdsa hybrid
    for variant in 44 65 87; do
      check_client_proof "${variant}" yes present 1 enabled
    done
    check_client_proof 65 no declined 1 declined
    local lifecycle_log="${work}/client-cert-lifecycle.log"
    if client_sig_supported 65; then
      if s_client_irc_cert_lifecycle "${lifecycle_log}"; then
        record PASS "s_client ML-DSA-65 certificate lifecycle" \
          "three verified hybrid CertificateVerify connections; register, bind, authenticate, delete, then refuse"
      else
        record FAIL "s_client ML-DSA-65 certificate lifecycle" \
          "expected verified register/bind, account-specific SASL EXTERNAL success, removal, and later refusal"
      fi
    else
      record SKIP "s_client ML-DSA-65 certificate lifecycle" "TLS signature scheme unavailable in this OpenSSL"
    fi

    local hybrid_sess="${work}/hybrid-session.pem"
    local hybrid_new="${work}/s_client.hybrid-resume-new.log"
    local hybrid_reused="${work}/s_client.hybrid-resume-reused.log"
    if s_client_irc_interactive "${hybrid_new}" irc-ticket -tls1_3 \
        -groups X25519MLKEM768 -alpn irc -sess_out "${hybrid_sess}" -msg &&
        [[ -s "${hybrid_sess}" ]] &&
        expect_in "${hybrid_new}" "New, TLSv1.3" &&
        expect_in "${hybrid_new}" "Verify return code: 0 (ok)" &&
        expect_in "${hybrid_new}" "$(group_evidence X25519MLKEM768)" &&
        expect_in "${hybrid_new}" "ALPN protocol: irc" &&
        grep -qE '^:[^ ]+ 001 interop[0-9]+ ' "${hybrid_new}"; then
      record PASS "s_client hybrid TLS 1.3 initial session" "verified New, X25519MLKEM768, ALPN irc, ticket received before QUIT, IRC 001"
    else
      record FAIL "s_client hybrid TLS 1.3 initial session" "missing verified New, hybrid group, ALPN, ticket-before-QUIT, or IRC 001"
    fi
    if s_client_irc_interactive "${hybrid_reused}" irc -tls1_3 \
        -groups X25519MLKEM768 -alpn irc -sess_in "${hybrid_sess}" -msg &&
        expect_in "${hybrid_reused}" "Reused, TLSv1.3" &&
        expect_in "${hybrid_reused}" "Verify return code: 0 (ok)" &&
        expect_in "${hybrid_reused}" "$(group_evidence X25519MLKEM768)" &&
        expect_in "${hybrid_reused}" "ALPN protocol: irc" &&
        grep -qE '^:[^ ]+ 001 interop[0-9]+ ' "${hybrid_reused}" &&
        ! grep -qE '^<<< .*Handshake.*CertificateVerify' "${hybrid_reused}"; then
      record PASS "s_client hybrid TLS 1.3 resumption" "verified Reused, X25519MLKEM768, ALPN irc, no server CertificateVerify, IRC 001"
    else
      record FAIL "s_client hybrid TLS 1.3 resumption" "missing verified Reused, hybrid group, ALPN, no server CertificateVerify, or IRC 001"
    fi
    local hybrid_classical_retry="${work}/s_client.hybrid-resume-classical.log"
    if [[ -s "${hybrid_sess}" ]] &&
        ! s_client_irc "${hybrid_classical_retry}" -tls1_3 -groups X25519 \
          -alpn irc -sess_in "${hybrid_sess}" -brief &&
        grep -qiE 'alert handshake failure|alert number 40' "${hybrid_classical_retry}" &&
        ! grep -qE '^:[^ ]+ 001 ' "${hybrid_classical_retry}"; then
      record PASS "s_client hybrid ticket rejects classical retry" "fatal handshake_failure before IRC 001"
    else
      record FAIL "s_client hybrid ticket rejects classical retry" "expected fatal handshake_failure before IRC registration"
    fi
    server_case "s_client hybrid-only IRC listener" "$(group_evidence X25519MLKEM768)" \
      -tls1_3 -groups X25519MLKEM768
    local denied="${work}/s_client.hybrid-only-denied.log"
    if ! s_client_irc "${denied}" -tls1_3 -groups X25519 -brief &&
        grep -qiE 'alert handshake failure|alert number 40' "${denied}" &&
        ! grep -qE '^:[^ ]+ 001 ' "${denied}"; then
      record PASS "s_client hybrid-only excludes X25519" "fatal handshake_failure"
    else
      record FAIL "s_client hybrid-only excludes X25519" "expected handshake_failure before IRC registration"
    fi
    stop_last_daemon
  else
    record SKIP "s_client hybrid-only listener" "no hybrid group in this OpenSSL"
  fi
}

# ── Client side: http_fetch against openssl s_server -www ───────────────────

client_case() { # client_case name expect-substring leaf s_server-args...
  local name="$1" want="$2" leaf="$3"
  shift 3
  local port log out
  port="$(free_port)"
  log="${work}/s_server.$(echo "${name}" | tr -c 'A-Za-z0-9' '_').log"
  out="${log%.log}.body"
  "${OPENSSL}" s_server -accept "127.0.0.1:${port}" -www -naccept 2 \
    -cert "${pki}/${leaf}.pem" -key "${pki}/${leaf}.key" "$@" >"${log}" 2>&1 &
  local spid=$!
  pids+=("${spid}")
  # s_server prints ACCEPT once it listens (a TCP probe would consume an
  # accept slot). Two slots: a TLS-1.2-only server rejects http_fetch's first
  # (TLS 1.3) ClientHello, and the client retries with its 1.2 fallback.
  local deadline=$((SECONDS + 10))
  while ! grep -q '^ACCEPT' "${log}" 2>/dev/null; do
    if ((SECONDS >= deadline)) || ! kill -0 "${spid}" 2>/dev/null; then
      record FAIL "${name}" "s_server did not start ($(head -1 "${log}"))"
      return
    fi
    sleep 0.1
  done
  if timeout 20 "${client_bin}" "${port}" "${ca_der_b64}" localhost >"${out}" 2>&1; then
    if grep -qF -- "${want}" "${out}"; then
      record PASS "${name}" "${want}"
    else
      record FAIL "${name}" "response lacks '${want}': $(grep -m1 -E '^(New|Reused), ' "${out}" | tr -d '\r')"
    fi
  else
    record FAIL "${name}" "$(tail -1 "${out}" | tr -d '\r'); s_server: $(grep -m1 -iE 'error' "${log}" | tr -d '\r')"
  fi
  kill "${spid}" 2>/dev/null
  wait "${spid}" 2>/dev/null
}

client_policy_case() { # name pass|refuse marker expected-accepts leaf ca-b64 policy s_server-args...
  local name="$1" outcome="$2" marker="$3" accepts="$4" leaf="$5" trust="$6" policy="$7"
  shift 7
  local port proxy_port log out count_file proxy_log deadline rc=0 actual_count
  port="$(free_port)"
  local stem="$(echo "${name}" | tr -c 'A-Za-z0-9' '_')"
  log="${work}/s_server.policy.${stem}.log"
  out="${work}/http_fetch.policy.${stem}.out"
  count_file="${work}/tcp-accepts.${stem}.txt"
  proxy_log="${work}/tcp-counter.${stem}.log"
  "${OPENSSL}" s_server -accept "127.0.0.1:${port}" -www -naccept 8 -msg \
    -cert "${pki}/${leaf}.pem" -key "${pki}/${leaf}.key" "$@" >"${log}" 2>&1 &
  local spid=$! spid_index=${#pids[@]}
  pids+=("${spid}")
  deadline=$((SECONDS + 10))
  while ! grep -q '^ACCEPT' "${log}" 2>/dev/null; do
    if ((SECONDS >= deadline)) || ! kill -0 "${spid}" 2>/dev/null; then
      record FAIL "${name}" "s_server did not start ($(head -1 "${log}"))"
      kill "${spid}" 2>/dev/null
      wait "${spid}" 2>/dev/null
      pids[${spid_index}]=""
      return
    fi
    sleep 0.1
  done

  proxy_port="$(free_port)"
  python3 "${counter_proxy}" "${proxy_port}" "${port}" "${count_file}" >"${proxy_log}" 2>&1 &
  local proxy_pid=$! proxy_index=${#pids[@]}
  pids+=("${proxy_pid}")
  deadline=$((SECONDS + 5))
  while ! grep -q '^READY$' "${proxy_log}" 2>/dev/null; do
    if ((SECONDS >= deadline)) || ! kill -0 "${proxy_pid}" 2>/dev/null; then
      record FAIL "${name}" "TCP accept counter did not start ($(tail -1 "${proxy_log}"))"
      kill "${proxy_pid}" "${spid}" 2>/dev/null
      wait "${proxy_pid}" 2>/dev/null
      wait "${spid}" 2>/dev/null
      pids[${proxy_index}]=""
      pids[${spid_index}]=""
      return
    fi
    sleep 0.1
  done

  if timeout 18 "${client_bin}" "${proxy_port}" "${trust}" localhost "${policy}" >"${out}" 2>&1; then
    rc=0
  else
    rc=$?
  fi
  kill "${proxy_pid}" 2>/dev/null
  wait "${proxy_pid}" 2>/dev/null
  pids[${proxy_index}]=""
  actual_count="$(cat "${count_file}" 2>/dev/null || echo missing)"
  kill "${spid}" 2>/dev/null
  wait "${spid}" 2>/dev/null
  pids[${spid_index}]=""

  if [[ "${actual_count}" != "${accepts}" ]]; then
    record FAIL "${name}" "expected exactly ${accepts} TCP accepts, counted ${actual_count}; helper exit=${rc}"
  elif [[ "${outcome}" == pass && "${rc}" == 0 ]] && grep -qF -- "${marker}" "${out}"; then
    record PASS "${name}" "${marker}; exactly ${actual_count} TCP accept(s)"
  elif [[ "${outcome}" == refuse && "${rc}" == 1 ]] && grep -qF -- "openssl_interop_client: ${marker}" "${out}"; then
    record PASS "${name}" "exact ${marker} refusal; exactly ${actual_count} TCP accept(s)"
  else
    record FAIL "${name}" "expected ${outcome} marker '${marker}', helper exit=${rc}, accepts=${actual_count}; helper: $(tail -1 "${out}" | tr -d '\r')"
  fi
}

run_client_side() {
  local suite
  for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
    client_case "http_fetch tls1.3 ${suite}" "New, TLSv1.3, Cipher is ${suite}" ecdsa \
      -tls1_3 -ciphersuites "${suite}"
  done
  local group
  for group in x25519 secp256r1 X25519MLKEM768; do
    if ! group_supported "${group}"; then
      record SKIP "http_fetch tls1.3 group ${group}" "not in this OpenSSL"
      continue
    fi
    # s_server limited to one group: success means that group was negotiated
    # (directly or via HelloRetryRequest).
    client_case "http_fetch tls1.3 group ${group}" "New, TLSv1.3, Cipher is" ecdsa \
      -tls1_3 -groups "${group}"
  done
  client_case "http_fetch tls1.3 RSA leaf" "New, TLSv1.3, Cipher is" rsa -tls1_3
  for suite in ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-CHACHA20-POLY1305; do
    client_case "http_fetch tls1.2 ${suite}" "New, TLSv1.2, Cipher is ${suite}" ecdsa \
      -tls1_2 -cipher "${suite}"
  done
  for suite in ECDHE-RSA-AES128-GCM-SHA256 ECDHE-RSA-AES256-GCM-SHA384 ECDHE-RSA-CHACHA20-POLY1305; do
    client_case "http_fetch tls1.2 ${suite}" "New, TLSv1.2, Cipher is ${suite}" rsa \
      -tls1_2 -cipher "${suite}"
  done

  # A default request retries TLS 1.2 once; every independent minimum must
  # refuse that server after one TLS 1.3 attempt, with an alert rather than a
  # socket/read timeout.
  client_policy_case "http_fetch default TLS 1.2 fallback" pass \
    "New, TLSv1.2, Cipher is" 2 ecdsa "${ca_der_b64}" default -tls1_2
  local policy
  for policy in tls13 hybrid mldsa mldsa_issuers; do
    client_policy_case "http_fetch TLS 1.2 refuses ${policy}" refuse TlsAlert \
      1 ecdsa "${ca_der_b64}" "${policy}" -tls1_2
  done

  client_policy_case "http_fetch TLS 1.3 policy positive" pass \
    "New, TLSv1.3, Cipher is" 1 ecdsa "${ca_der_b64}" tls13 -tls1_3 -groups x25519

  if group_supported X25519MLKEM768; then
    client_policy_case "http_fetch hybrid policy positive" pass \
      "New, TLSv1.3, Cipher is" 1 ecdsa "${ca_der_b64}" hybrid \
      -tls1_3 -groups X25519MLKEM768
  else
    record SKIP "http_fetch hybrid policy positive" "X25519MLKEM768 unavailable in this OpenSSL"
  fi
  client_policy_case "http_fetch hybrid policy rejects classical group" refuse TlsAlert \
    1 ecdsa "${ca_der_b64}" hybrid -tls1_3 -groups X25519

  client_policy_case "http_fetch ML-DSA proof rejects classical leaf" refuse TlsAlert \
    1 ecdsa "${ca_der_b64}" mldsa -tls1_3 -groups x25519
  client_policy_case "http_fetch ML-DSA issuer rejects classical chain" refuse TlsAlert \
    1 ecdsa "${ca_der_b64}" mldsa_issuers -tls1_3 -groups x25519

  if client_sig_supported 65; then
    if make_mldsa_policy_pki; then
      client_policy_case "http_fetch ML-DSA proof policy positive" pass \
        "New, TLSv1.3, Cipher is" 1 server-mldsa "${ca_der_b64}" mldsa \
        -tls1_3 -groups x25519
      client_policy_case "http_fetch ML-DSA issuer policy positive" pass \
        "New, TLSv1.3, Cipher is" 1 server-classical-from-mldsa "${mldsa_ca_der_b64}" \
        mldsa_issuers -tls1_3 -groups x25519
    else
      record FAIL "http_fetch ML-DSA proof policy positive" "OpenSSL advertises ML-DSA-65 but could not create the required PKI"
      record FAIL "http_fetch ML-DSA issuer policy positive" "OpenSSL advertises ML-DSA-65 but could not create the required PKI"
    fi
  else
    record SKIP "http_fetch ML-DSA proof policy positive" "ML-DSA-65 unavailable in this OpenSSL"
    record SKIP "http_fetch ML-DSA issuer policy positive" "ML-DSA-65 unavailable in this OpenSSL"
  fi
}

run_server_side
run_client_side

echo
echo "[interop] ===== summary (${ossl_version}) ====="
printf '%s\n' "${results[@]}"
echo "[interop] ${pass} passed; ${fail} failed; ${skip} skipped"
((fail == 0 && pass > 0))
