#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""Mint ephemeral ML-DSA-65 lab credentials for one TLSfuzzer run.

Usage:
  tlsfuzzer-mldsa-mint.py <ca.pem> <ca.key> <client_prefix> <server_dir> <lab_name> <not_before> <not_after>

Writes:
  <client_prefix>.pem, <client_prefix>.key  (profile 1 client leaf signed by the lab RSA CA)
  <server_dir>/cert.pem, <server_dir>/key.pem  (profile 14 self-signed ML-DSA-65 server cert)

Uses the staged dilithium-py wheel (already installed in the TLSfuzzer venv) for ML-DSA-65
key derivation and signing, and host openssl for signing the client leaf with the lab RSA CA.
Private keys are encoded in RFC 9881 PKCS#8 v1 seed form (OCTET STRING containing [0] <32-byte seed>),
which both aws-lc-rs (PqdsaKeyPair::from_pkcs8) and tlslite-ng (dilithium-py) parse directly.
"""

import base64
import datetime
import os
import subprocess
import sys
import tempfile


# RFC 9881 id-ml-dsa-65 = 2.16.840.1.101.3.4.3.18
OID_ML_DSA_65 = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])
# sha256WithRSAEncryption = 1.2.840.113549.1.1.11
OID_SHA256_RSA = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])
OID_COMMON_NAME = bytes([0x55, 0x04, 0x03])
OID_KEY_USAGE = bytes([0x55, 0x1D, 0x0F])
OID_SUBJECT_ALT_NAME = bytes([0x55, 0x1D, 0x11])
OID_BASIC_CONSTRAINTS = bytes([0x55, 0x1D, 0x13])
OID_CRL_DIST_POINTS = bytes([0x55, 0x1D, 0x1F])
OID_EXT_KEY_USAGE = bytes([0x55, 0x1D, 0x25])
OID_EKU_SERVER_AUTH = bytes([0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])
OID_EKU_CLIENT_AUTH = bytes([0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def set_of(*parts: bytes) -> bytes:
    return tlv(0x31, b"".join(parts))


def oid(encoded: bytes) -> bytes:
    return tlv(0x06, encoded)


def der_int(val: int) -> bytes:
    if val == 0:
        return tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def bit_string(data: bytes, unused: int = 0) -> bytes:
    return tlv(0x03, bytes([unused]) + data)


def octet_string(data: bytes) -> bytes:
    return tlv(0x04, data)


def utf8_string(text: str) -> bytes:
    return tlv(0x0C, text.encode("utf-8"))


def der_time(date_str: str) -> bytes:
    dt = datetime.datetime.strptime(date_str, "%Y-%m-%d")
    if 1950 <= dt.year <= 2049:
        return tlv(0x17, dt.strftime("%y%m%d000000Z").encode("ascii"))
    return tlv(0x18, dt.strftime("%Y%m%d000000Z").encode("ascii"))


def der_cn(cn: str) -> bytes:
    return seq(set_of(seq(oid(OID_COMMON_NAME), utf8_string(cn))))


def encode_pem(label: str, data: bytes) -> str:
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def decode_pem(pem_text: str, label: str) -> bytes:
    begin = f"-----BEGIN {label}-----"
    end = f"-----END {label}-----"
    lines = pem_text.splitlines()
    start = None
    chunks = []
    for line in lines:
        s = line.strip()
        if s == begin:
            start = True
            continue
        if s == end and start:
            break
        if start:
            chunks.append(s)
    if not chunks:
        raise ValueError(f"missing PEM block {label}")
    return base64.b64decode("".join(chunks))


def read_tlv(buf: bytes, offset: int):
    tag = buf[offset]
    offset += 1
    first = buf[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        length = int.from_bytes(buf[offset : offset + nbytes], "big")
        offset += nbytes
    end = offset + length
    return tag, buf[offset:end], end


def extract_cert_subject_der(cert_der: bytes) -> bytes:
    tag, cert_body, _ = read_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("certificate is not a SEQUENCE")
    tag, tbs_body, _ = read_tlv(cert_body, 0)
    if tag != 0x30:
        raise ValueError("tbsCertificate is not a SEQUENCE")
    pos = 0
    fields = []
    while pos < len(tbs_body):
        start = pos
        ftag, _, next_pos = read_tlv(tbs_body, pos)
        fields.append((ftag, tbs_body[start:next_pos]))
        pos = next_pos
    idx = 1 if fields and fields[0][0] == 0xA0 else 0
    # After optional [0] version: 0=serial, 1=sigAlg, 2=issuer, 3=validity, 4=subject
    if len(fields) <= idx + 4:
        raise ValueError("tbsCertificate has too few fields")
    return fields[idx + 4][1]


def mldsa65_keygen():
    from dilithium_py.ml_dsa import ML_DSA_65

    seed = os.urandom(32)
    derive = getattr(ML_DSA_65, "key_derive", None) or getattr(ML_DSA_65, "_keygen_internal")
    pk, sk = derive(seed)
    return seed, pk, sk


def mldsa65_sign(sk: bytes, msg: bytes) -> bytes:
    from dilithium_py.ml_dsa import ML_DSA_65

    return ML_DSA_65.sign(sk, msg)


def mldsa65_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    from dilithium_py.ml_dsa import ML_DSA_65

    return bool(ML_DSA_65.verify(pk, msg, sig))


def mldsa65_pkcs8_der(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("ML-DSA-65 seed must be 32 bytes")
    alg_id = seq(oid(OID_ML_DSA_65))
    # RFC 9881 / AWS-LC PqdsaKeyPair::to_pkcs8v1 seed form: OCTET STRING { [0] IMPLICIT seed }
    priv_key = octet_string(tlv(0x80, seed))
    return seq(der_int(0), alg_id, priv_key)


def mldsa65_spki_der(pk: bytes) -> bytes:
    return seq(seq(oid(OID_ML_DSA_65)), bit_string(pk, 0))


def ext(ext_oid: bytes, value_der: bytes, critical: bool = False) -> bytes:
    parts = [oid(ext_oid)]
    if critical:
        parts.append(tlv(0x01, b"\xFF"))
    parts.append(octet_string(value_der))
    return seq(*parts)


def make_extensions(is_server: bool, lab_name: str) -> bytes:
    exts = [
        # basicConstraints = critical, CA:FALSE (default cA is FALSE, omitted in DER)
        ext(OID_BASIC_CONSTRAINTS, seq(), critical=True),
        # keyUsage = critical, digitalSignature (bit 0 = 0x80 with 7 unused bits)
        ext(OID_KEY_USAGE, bit_string(b"\x80", unused=7), critical=True),
        # extendedKeyUsage = serverAuth or clientAuth
        ext(
            OID_EXT_KEY_USAGE,
            seq(oid(OID_EKU_SERVER_AUTH if is_server else OID_EKU_CLIENT_AUTH)),
            critical=False,
        ),
    ]
    if is_server:
        san = seq(
            tlv(0x82, lab_name.encode("ascii")),
            tlv(0x82, b"localhost"),
            tlv(0x87, bytes([127, 0, 0, 1])),
        )
        exts.append(ext(OID_SUBJECT_ALT_NAME, san, critical=False))
        uri = f"http://{lab_name}/lab.crl".encode("ascii")
        dp = seq(seq(tlv(0xA0, tlv(0xA0, tlv(0x86, uri)))))
        exts.append(ext(OID_CRL_DIST_POINTS, dp, critical=False))
    return tlv(0xA3, seq(*exts))


def random_serial() -> bytes:
    raw = bytearray(os.urandom(16))
    raw[0] &= 0x7F
    if raw[0] == 0:
        raw[0] = 1
    return der_int(int.from_bytes(raw, "big"))


def build_tbs(
    sig_alg_der: bytes,
    issuer_der: bytes,
    subject_der: bytes,
    spki_der: bytes,
    not_before: str,
    not_after: str,
    exts_der: bytes,
) -> bytes:
    version = tlv(0xA0, der_int(2))
    validity = seq(der_time(not_before), der_time(not_after))
    return seq(
        version,
        random_serial(),
        sig_alg_der,
        issuer_der,
        validity,
        subject_der,
        spki_der,
        exts_der,
    )


def rsa_sign_sha256(ca_key_path: str, tbs: bytes) -> bytes:
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(tbs)
        tbs_path = tf.name
    try:
        return subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", ca_key_path, tbs_path],
            stderr=subprocess.PIPE,
        )
    finally:
        os.unlink(tbs_path)


def verify_tlslite_reads_key(key_pem: str) -> None:
    from tlslite.utils.keyfactory import parsePEMKey

    parsed = parsePEMKey(key_pem, private=True)
    if parsed is None:
        raise RuntimeError("tlslite parsePEMKey returned None for ML-DSA-65 private key")


def main(argv: list[str]) -> int:
    if len(argv) != 7:
        sys.stderr.write(
            "usage: tlsfuzzer-mldsa-mint.py <ca.pem> <ca.key> <client_prefix> <server_dir> <lab_name> <not_before> <not_after>\n"
        )
        return 1
    ca_cert_path, ca_key_path, client_prefix, server_dir, lab_name, not_before, not_after = argv

    with open(ca_cert_path, "r", encoding="ascii") as f:
        ca_der = decode_pem(f.read(), "CERTIFICATE")
    ca_subject_der = extract_cert_subject_der(ca_der)

    # 1. Profile 1 client leaf (ML-DSA-65 key, signed by the lab RSA CA)
    c_seed, c_pk, _c_sk = mldsa65_keygen()
    c_key_pem = encode_pem("PRIVATE KEY", mldsa65_pkcs8_der(c_seed))
    verify_tlslite_reads_key(c_key_pem)
    rsa_sig_alg = seq(oid(OID_SHA256_RSA), tlv(0x05, b""))
    c_tbs = build_tbs(
        rsa_sig_alg,
        ca_subject_der,
        der_cn("tlsfuzzer-client-mldsa65"),
        mldsa65_spki_der(c_pk),
        not_before,
        not_after,
        make_extensions(is_server=False, lab_name=lab_name),
    )
    c_sig = rsa_sign_sha256(ca_key_path, c_tbs)
    c_cert_der = seq(c_tbs, rsa_sig_alg, bit_string(c_sig, 0))
    c_cert_pem = encode_pem("CERTIFICATE", c_cert_der)

    # 2. Profile 14 self-signed ML-DSA-65 server certificate
    s_seed, s_pk, s_sk = mldsa65_keygen()
    s_key_pem = encode_pem("PRIVATE KEY", mldsa65_pkcs8_der(s_seed))
    verify_tlslite_reads_key(s_key_pem)
    mldsa_sig_alg = seq(oid(OID_ML_DSA_65))
    s_dn = der_cn(lab_name)
    s_tbs = build_tbs(
        mldsa_sig_alg,
        s_dn,
        s_dn,
        mldsa65_spki_der(s_pk),
        not_before,
        not_after,
        make_extensions(is_server=True, lab_name=lab_name),
    )
    s_sig = mldsa65_sign(s_sk, s_tbs)
    if not mldsa65_verify(s_pk, s_tbs, s_sig):
        raise RuntimeError("self-signed ML-DSA-65 certificate signature failed self-verification")
    s_cert_der = seq(s_tbs, mldsa_sig_alg, bit_string(s_sig, 0))
    s_cert_pem = encode_pem("CERTIFICATE", s_cert_der)

    def write_private(path: str, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(text)

    write_private(f"{client_prefix}.key", c_key_pem)
    with open(f"{client_prefix}.pem", "w", encoding="ascii") as f:
        f.write(c_cert_pem)
    os.makedirs(server_dir, exist_ok=True)
    write_private(os.path.join(server_dir, "key.pem"), s_key_pem)
    with open(os.path.join(server_dir, "cert.pem"), "w", encoding="ascii") as f:
        f.write(s_cert_pem)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as exc:
        sys.stderr.write(f"tlsfuzzer-mldsa-mint: {exc}\n")
        raise SystemExit(1)
