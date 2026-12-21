#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Add disposable RFC 9162 carriers to Ed25519-signed fixture objects.

The helper only edits bounded DER envelopes. Ed25519 signatures are created by
the OpenSSL executable already used by ``armor_quic_status_interop.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import os

try:
    import armor_quic_status_interop as vec
except ModuleNotFoundError:
    from tools import armor_quic_status_interop as vec


TRANSPARENCY_INFO_OID = bytes((0x2B, 0x65, 0x4B))  # 1.3.101.75
OCSP_BASIC_RESPONSE_OID = bytes((0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01))
ED25519_OID = bytes((0x2B, 0x65, 0x70))
MAX_CARRIER_DER = 4 * 1024 * 1024
MAX_INFO_BYTES = 65535
MAX_SEQUENCE_CHILDREN = 256


@dataclass(frozen=True)
class Tlv:
    tag: int
    value: bytes
    raw: bytes


def _need(condition: bool, reason: str) -> None:
    vec.require(condition, reason)


def _read_tlv(data: bytes, offset: int = 0) -> tuple[Tlv, int]:
    _need(len(data) <= MAX_CARRIER_DER, "CT v2 DER exceeds the carrier limit")
    _need(0 <= offset < len(data), "truncated CT v2 DER")
    start = offset
    tag = data[offset]
    offset += 1
    _need((tag & 0x1F) != 0x1F, "unsupported high-tag-number CT v2 DER")
    _need(offset < len(data), "truncated CT v2 DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        _need(count != 0, "indefinite CT v2 DER length")
        _need(count <= 4 and offset + count <= len(data), "invalid CT v2 DER length")
        _need(data[offset] != 0, "noncanonical CT v2 DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
        _need(length >= 0x80, "noncanonical CT v2 DER length")
        _need(length.bit_length() > 8 * (count - 1), "noncanonical CT v2 DER length")
    end = offset + length
    _need(end <= len(data), "truncated CT v2 DER value")
    return Tlv(tag, data[offset:end], data[start:end]), end


def _one(data: bytes, tag: int) -> Tlv:
    _need(len(data) <= MAX_CARRIER_DER, "CT v2 DER exceeds the carrier limit")
    tlv, end = _read_tlv(data)
    _need(end == len(data), "trailing CT v2 DER data")
    _need(tlv.tag == tag, "unexpected CT v2 DER tag")
    return tlv


def _children(parent: Tlv) -> list[Tlv]:
    children: list[Tlv] = []
    offset = 0
    while offset < len(parent.value):
        _need(len(children) < MAX_SEQUENCE_CHILDREN, "too many CT v2 DER fields")
        child, offset = _read_tlv(parent.value, offset)
        children.append(child)
    return children


def _encode_tlv(tag: int, value: bytes) -> bytes:
    _need((tag & 0x1F) != 0x1F and 0 <= tag <= 0xFF, "unsupported CT v2 DER tag")
    _need(len(value) <= MAX_CARRIER_DER, "CT v2 DER value exceeds the carrier limit")
    if len(value) < 0x80:
        length = bytes((len(value),))
    else:
        encoded = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
        length = bytes((0x80 | len(encoded),)) + encoded
    result = bytes((tag,)) + length + value
    _need(len(result) <= MAX_CARRIER_DER, "CT v2 DER exceeds the carrier limit")
    return result


def _expect_ed25519_algorithm(algorithm: Tlv) -> None:
    _need(algorithm.tag == 0x30, "signature algorithm is not an AlgorithmIdentifier")
    fields = _children(algorithm)
    _need(len(fields) == 1 and fields[0].tag == 0x06, "signature algorithm is not Ed25519")
    _need(fields[0].value == ED25519_OID, "signature algorithm is not Ed25519")


def _check_signature_bit_string(signature: Tlv) -> None:
    _need(signature.tag == 0x03 and len(signature.value) > 1, "invalid Ed25519 signature BIT STRING")
    _need(signature.value[0] == 0, "invalid Ed25519 signature BIT STRING padding")


def _extension_fields(extension: Tlv) -> tuple[bytes, Tlv]:
    _need(extension.tag == 0x30, "invalid X.509 Extension")
    fields = _children(extension)
    _need(len(fields) in (2, 3) and fields[0].tag == 0x06, "invalid X.509 Extension fields")
    value_index = 1
    if fields[1].tag == 0x01:
        _need(len(fields[1].value) == 1 and fields[1].value[0] in (0x00, 0xFF), "invalid Extension critical BOOLEAN")
        value_index = 2
    _need(value_index < len(fields) and value_index == len(fields) - 1, "invalid Extension field order")
    _need(fields[value_index].tag == 0x04, "invalid Extension extnValue")
    return fields[0].value, fields[value_index]


def _make_transparency_extension(info: bytes) -> bytes:
    _need(0 < len(info) <= MAX_INFO_BYTES, "invalid CT v2 TransItemList size")
    inner = _encode_tlv(0x04, info)
    body = _encode_tlv(0x06, TRANSPARENCY_INFO_OID) + _encode_tlv(0x04, inner)
    return _encode_tlv(0x30, body)


def _append_extension_wrapper(existing: Tlv | None, extension: bytes) -> bytes:
    extensions: list[bytes] = []
    seen: set[bytes] = set()
    if existing is not None:
        _need(existing.tag == 0xA1, "invalid singleExtensions wrapper")
        sequence = _one(existing.value, 0x30)
        for item in _children(sequence):
            oid, _value = _extension_fields(item)
            _need(oid not in seen, "duplicate OCSP singleExtension OID")
            seen.add(oid)
            extensions.append(item.raw)
    oid, _value = _extension_fields(_one(extension, 0x30))
    _need(oid not in seen, "duplicate CT v2 carrier OID")
    extensions.append(extension)
    return _encode_tlv(0xA1, _encode_tlv(0x30, b"".join(extensions)))


def _write_private(path: Path, content: bytes) -> None:
    path.write_bytes(content)
    os.chmod(path, 0o600)


def _sign_ed25519(openssl: str, env: dict[str, str], private: Path, data: bytes, label: str) -> bytes:
    _need(private.is_dir(), "CT v2 fixture private directory is unavailable")
    input_path = private / f"armor-ct-v2-{label}.input"
    signature_path = private / f"armor-ct-v2-{label}.signature"
    _write_private(input_path, data)
    vec.run(
        (
            openssl,
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            private / "ca.key",
            "-in",
            input_path,
            "-out",
            signature_path,
        ),
        cwd=private,
        env=env,
    )
    signature = signature_path.read_bytes()
    _need(0 < len(signature) <= 256, "invalid OpenSSL Ed25519 signature size")
    return signature


def _verify_leaf(openssl: str, env: dict[str, str], private: Path, leaf_der: bytes) -> None:
    der_path = private / "armor-ct-v2-leaf.der"
    pem_path = private / "armor-ct-v2-leaf.pem"
    _write_private(der_path, leaf_der)
    vec.run((openssl, "x509", "-inform", "DER", "-in", der_path, "-out", pem_path), cwd=private, env=env)
    result = vec.run(
        (
            openssl,
            "verify",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "localhost",
            "-trusted",
            private / "ca.pem",
            pem_path,
        ),
        cwd=private,
        env=env,
    )
    _need(result.strip().endswith(b"armor-ct-v2-leaf.pem: OK"), "OpenSSL did not verify the CT v2 leaf")


def embed_leaf(openssl: str, env: dict[str, str], private: Path, leaf_der: bytes, info: bytes) -> bytes:
    """Add a Transparency Information extension and re-sign an Ed25519 leaf."""
    _need(0 < len(leaf_der) <= MAX_CARRIER_DER, "invalid CT v2 leaf DER size")
    certificate = _one(leaf_der, 0x30)
    certificate_fields = _children(certificate)
    _need(len(certificate_fields) == 3, "invalid X.509 Certificate fields")
    tbs, outer_algorithm, old_signature = certificate_fields
    _expect_ed25519_algorithm(outer_algorithm)
    _check_signature_bit_string(old_signature)
    _need(tbs.tag == 0x30, "invalid TBSCertificate")

    tbs_fields = _children(tbs)
    offset = 1 if tbs_fields and tbs_fields[0].tag == 0xA0 else 0
    _need(len(tbs_fields) >= offset + 6, "incomplete TBSCertificate")
    _need(tbs_fields[offset].tag == 0x02, "invalid TBSCertificate serialNumber")
    _expect_ed25519_algorithm(tbs_fields[offset + 1])

    extension_indexes = [i for i, field in enumerate(tbs_fields) if field.tag == 0xA3]
    _need(len(extension_indexes) <= 1, "duplicate TBSCertificate extensions block")
    extension_bytes = _make_transparency_extension(info)
    rebuilt_fields = list(tbs_fields)
    if extension_indexes:
        index = extension_indexes[0]
        _need(index == len(tbs_fields) - 1, "TBSCertificate extensions are not the final field")
        wrapper = tbs_fields[index]
        _need(wrapper.tag == 0xA3, "invalid TBSCertificate extensions wrapper")
        extensions_sequence = _one(wrapper.value, 0x30)
        extensions = list(_children(extensions_sequence))
        seen: set[bytes] = set()
        for ext in extensions:
            oid, _value = _extension_fields(ext)
            _need(oid not in seen, "duplicate X.509 extension OID")
            seen.add(oid)
        _need(TRANSPARENCY_INFO_OID not in seen, "leaf already has a Transparency Information extension")
        extensions.append(_one(extension_bytes, 0x30))
        new_wrapper = _encode_tlv(0xA3, _encode_tlv(0x30, b"".join(ext.raw for ext in extensions)))
        rebuilt_fields[index] = Tlv(0xA3, b"", new_wrapper)
    else:
        rebuilt_fields.append(Tlv(0xA3, b"", _encode_tlv(0xA3, _encode_tlv(0x30, extension_bytes))))

    new_tbs = _encode_tlv(0x30, b"".join(field.raw for field in rebuilt_fields))
    signature = _sign_ed25519(openssl, env, private, new_tbs, "leaf")
    new_certificate = _encode_tlv(
        0x30,
        new_tbs + outer_algorithm.raw + _encode_tlv(0x03, b"\x00" + signature),
    )
    _verify_leaf(openssl, env, private, new_certificate)
    return new_certificate


def _validate_ocsp_responder_id(responder_id: Tlv) -> None:
    _need(responder_id.tag in (0xA1, 0x82), "invalid OCSP responderID")
    if responder_id.tag == 0xA1:
        _one(responder_id.value, 0x30)
    else:
        _need(len(responder_id.value) == 20, "invalid OCSP responderID byKey")


def _append_single_extension(single_response: Tlv, extension: bytes) -> bytes:
    _need(single_response.tag == 0x30, "invalid OCSP SingleResponse")
    fields = _children(single_response)
    _need(len(fields) >= 3, "incomplete OCSP SingleResponse")
    cert_id, cert_status, this_update = fields[:3]
    _need(cert_id.tag == 0x30, "invalid OCSP CertID")
    cert_id_fields = _children(cert_id)
    _need(
        len(cert_id_fields) == 4
        and cert_id_fields[0].tag == 0x30
        and cert_id_fields[1].tag == 0x04
        and cert_id_fields[2].tag == 0x04
        and cert_id_fields[3].tag == 0x02,
        "invalid OCSP CertID fields",
    )
    _need(cert_status.tag == 0x80 and not cert_status.value, "OCSP response is not good")
    _need(this_update.tag in (0x17, 0x18) and this_update.value, "invalid OCSP thisUpdate")

    existing_extensions: Tlv | None = None
    seen_optional: set[int] = set()
    for field in fields[3:]:
        _need(field.tag in (0xA0, 0xA1), "unexpected OCSP SingleResponse field")
        _need(field.tag not in seen_optional, "duplicate OCSP SingleResponse field")
        _need(field.tag != 0xA0 or 0xA1 not in seen_optional, "OCSP nextUpdate follows singleExtensions")
        seen_optional.add(field.tag)
        if field.tag == 0xA0:
            next_update = _one(field.value, 0x18)
            _need(next_update.value, "empty OCSP nextUpdate")
        else:
            existing_extensions = field

    new_extensions = _append_extension_wrapper(existing_extensions, extension)
    new_fields = [field.raw for field in fields if field.tag != 0xA1]
    new_fields.append(new_extensions)
    return _encode_tlv(0x30, b"".join(new_fields))


def _append_response_extension(response_data: Tlv, extension: bytes) -> bytes:
    _need(response_data.tag == 0x30, "invalid OCSP ResponseData")
    fields = _children(response_data)
    index = 0
    if fields and fields[0].tag == 0xA0:
        version = _one(fields[0].value, 0x02)
        _need(version.value in (b"\x00", b"\x01", b"\x02"), "invalid OCSP version")
        index = 1
    _need(index + 2 < len(fields), "incomplete OCSP ResponseData")
    responder_id = fields[index]
    _validate_ocsp_responder_id(responder_id)
    produced_at = fields[index + 1]
    responses = fields[index + 2]
    _need(produced_at.tag == 0x18 and produced_at.value, "invalid OCSP producedAt")
    _need(responses.tag == 0x30, "invalid OCSP responses sequence")
    response_items = _children(responses)
    _need(len(response_items) == 1, "expected exactly one OCSP SingleResponse")
    new_single = _append_single_extension(response_items[0], extension)
    new_responses = _encode_tlv(0x30, new_single)

    tail = fields[index + 3 :]
    _need(len(tail) <= 1, "unexpected OCSP ResponseData fields")
    if tail:
        response_extensions = tail[0]
        _need(response_extensions.tag == 0xA1, "invalid OCSP responseExtensions")
        sequence = _one(response_extensions.value, 0x30)
        seen: set[bytes] = set()
        for item in _children(sequence):
            oid, _value = _extension_fields(item)
            _need(oid not in seen, "duplicate OCSP responseExtension OID")
            seen.add(oid)

    rebuilt = [field.raw for field in fields[: index + 2]] + [new_responses]
    rebuilt.extend(field.raw for field in tail)
    return _encode_tlv(0x30, b"".join(rebuilt))


def _verify_status(openssl: str, env: dict[str, str], private: Path, status_der: bytes) -> None:
    response_path = private / "armor-ct-v2-status.der"
    _write_private(response_path, status_der)
    result = vec.run(
        (
            openssl,
            "ocsp",
            "-issuer",
            private / "ca.pem",
            "-cert",
            private / "leaf.pem",
            "-respin",
            response_path,
            "-CAfile",
            private / "ca.pem",
            "-verify_other",
            private / "ca.pem",
            "-no_nonce",
        ),
        cwd=private,
        env=env,
    )
    _need(b"Response verify OK" in result and b": good" in result, "OpenSSL did not verify the CT v2 OCSP response")


def embed_status(openssl: str, env: dict[str, str], private: Path, good_der: bytes, info: bytes) -> bytes:
    """Add Transparency Information to the sole SingleResponse and re-sign it."""
    _need(0 < len(good_der) <= MAX_CARRIER_DER, "invalid CT v2 OCSP response size")
    outer = _one(good_der, 0x30)
    outer_fields = _children(outer)
    _need(
        len(outer_fields) == 2
        and outer_fields[0].tag == 0x0A
        and outer_fields[0].value == b"\x00"
        and outer_fields[1].tag == 0xA0,
        "expected a successful OCSPResponse",
    )

    response_bytes = _one(outer_fields[1].value, 0x30)
    response_bytes_fields = _children(response_bytes)
    _need(
        len(response_bytes_fields) == 2
        and response_bytes_fields[0].tag == 0x06
        and response_bytes_fields[0].value == OCSP_BASIC_RESPONSE_OID
        and response_bytes_fields[1].tag == 0x04,
        "expected an id-pkix-ocsp-basic response",
    )

    basic = _one(response_bytes_fields[1].value, 0x30)
    basic_fields = _children(basic)
    _need(len(basic_fields) == 3, "OCSP BasicOCSPResponse must not carry certificates")
    response_data, signature_algorithm, old_signature = basic_fields
    _expect_ed25519_algorithm(signature_algorithm)
    _check_signature_bit_string(old_signature)

    extension = _make_transparency_extension(info)
    new_response_data = _append_response_extension(response_data, extension)
    signature = _sign_ed25519(openssl, env, private, new_response_data, "ocsp")
    new_basic = _encode_tlv(
        0x30,
        new_response_data + signature_algorithm.raw + _encode_tlv(0x03, b"\x00" + signature),
    )
    new_response_bytes = _encode_tlv(
        0x30,
        response_bytes_fields[0].raw + _encode_tlv(0x04, new_basic),
    )
    new_outer = _encode_tlv(
        0x30,
        outer_fields[0].raw + _encode_tlv(0xA0, new_response_bytes),
    )
    _verify_status(openssl, env, private, new_outer)
    return new_outer
