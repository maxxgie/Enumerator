"""APK signing health analysis and signature verification.

Certificate extraction (v1 JAR/PKCS#7 and v2/v3 signing block) lives in
``apk.py``. This module evaluates the *health* of those certificates
(debug keys, weak signature algorithms, undersized keys, expiry) and
performs the verifiable parts of v1 signature checking:

* MANIFEST.MF entry digests recomputed over the actual ZIP contents.
* The .SF whole-manifest digest recomputed over MANIFEST.MF bytes.
* The PKCS#7 (SignerInfo) signature over the .SF file, verified with
  the signer certificate's public key, including the messageDigest
  authenticated attribute.

v2/v3 content-digest recomputation is intentionally not attempted;
presence of the signing block and its signer certificates is recorded.
"""

from __future__ import annotations

import base64
import hashlib
import zipfile
from datetime import UTC, datetime

from .models import CertificateInfo

# signature_algorithm_oid dotted string -> human name (weak set)
_WEAK_SIG_ALGS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.3.14.3.2.29": "sha1WithRSAEncryption",
    "1.2.840.10040.4.3": "dsaWithSHA1",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
}

_DIGEST_OIDS = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "1.3.14.3.2.26": "sha1",
    "1.2.840.113549.2.5": "md5",
    "2.16.840.1.101.3.4.2.4": "sha224",
    "1.3.36.3.2.1": "ripemd160",
}

_HASH_CTORS = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha1": hashlib.sha1,
    "md5": hashlib.md5,
    "sha224": hashlib.sha224,
}


def _parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def is_debug_certificate(info: CertificateInfo) -> bool:
    """Heuristic Android debug-key detection from DN + validity window."""
    subject = (info.subject or "").lower()
    issuer = (info.issuer or "").lower()
    if "debug" in subject or "debug" in issuer:
        return True
    nb, na = _parse_iso(info.not_before), _parse_iso(info.not_after)
    if nb and na and "android" in subject:
        if (na - nb).days in (364, 365, 366):
            return True
    return False


def cert_health(info: CertificateInfo) -> dict:
    """Per-certificate signing health flags."""
    sig_alg = info.signature_algorithm or ""
    weak_name = _WEAK_SIG_ALGS.get(sig_alg)
    key_alg = (info.key_algorithm or "").upper()
    key_size = info.key_size or 0
    small_key = (key_alg == "RSA" and 0 < key_size < 2048) or (
        key_alg == "EC" and 0 < key_size < 224
    )
    nb, na = _parse_iso(info.not_before), _parse_iso(info.not_after)
    now = datetime.now(UTC)
    validity_days = (na - nb).days if nb and na else 0
    return {
        "sha256": info.sha256,
        "subject": info.subject,
        "issuer": info.issuer,
        "scheme": info.scheme,
        "signature_algorithm": sig_alg,
        "weak_signature_algorithm": weak_name,
        "key_algorithm": info.key_algorithm,
        "key_size": key_size,
        "small_key": small_key,
        "self_signed": bool(info.subject) and info.subject == info.issuer,
        "is_debug": is_debug_certificate(info),
        "expired": na is not None and na < now,
        "not_yet_valid": nb is not None and nb > now,
        "validity_days": validity_days,
    }


# ---------------------------------------------------------------------------
# MANIFEST.MF / .SF parsing
# ---------------------------------------------------------------------------


def _parse_jar_manifest(data: bytes) -> list[dict[str, str]]:
    """Parse a JAR manifest/SF file into attribute dicts (one per section)."""
    sections: list[dict[str, str]] = []
    current: dict[str, str] = {}
    last_key: str | None = None
    text = data.decode("utf-8", errors="replace")
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw_line == "":
            if current:
                sections.append(current)
                current = {}
                last_key = None
            continue
        if raw_line.startswith(" ") and last_key and last_key in current:
            current[last_key] += raw_line[1:]
            continue
        if ":" in raw_line:
            key, _, value = raw_line.partition(":")
            current[key.strip()] = value.strip()
            last_key = key.strip()
    if current:
        sections.append(current)
    return sections


def _digest_name(attr: str) -> str | None:
    """Map 'SHA-256-Digest' style attribute names to hashlib names."""
    a = attr.upper().replace("-", "").replace("_", "")
    return {
        "SHA256": "sha256",
        "SHA384": "sha384",
        "SHA512": "sha512",
        "SHA1": "sha1",
        "MD5": "md5",
        "SHA224": "sha224",
    }.get(a)


def verify_v1_manifest(archive: zipfile.ZipFile) -> dict:
    """Recompute MANIFEST.MF entry digests and the .SF manifest digest."""
    result: dict = {
        "present": False,
        "checked": 0,
        "mismatched": [],
        "missing": [],
        "manifest_digest_verified": None,
        "verified": None,
    }
    try:
        manifest_bytes = archive.read("META-INF/MANIFEST.MF")
    except KeyError:
        return result
    result["present"] = True
    sections = _parse_jar_manifest(manifest_bytes)
    names = set(archive.namelist())

    for section in sections[1:]:
        entry = section.get("Name")
        if not entry:
            continue
        if entry not in names:
            result["missing"].append(entry)
            continue
        try:
            content = archive.read(entry)
        except Exception:
            continue
        for attr, value in section.items():
            if not attr.lower().endswith("-digest"):
                continue
            digest_name = _digest_name(attr[: -len("-Digest")])
            if digest_name is None or digest_name not in _HASH_CTORS:
                continue
            result["checked"] += 1
            actual = base64.b64encode(_HASH_CTORS[digest_name](content).digest()).decode()
            if actual != value.strip():
                result["mismatched"].append(entry)

    # Whole-manifest digest from any .SF main section.
    for name in names:
        if not (name.upper().startswith("META-INF/") and name.upper().endswith(".SF")):
            continue
        try:
            sf = _parse_jar_manifest(archive.read(name))
        except Exception:
            continue
        if not sf:
            continue
        for attr, value in sf[0].items():
            if attr.lower() == "sha-256-digest-manifest":
                actual = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode()
                result["manifest_digest_verified"] = actual == value.strip()
            elif attr.lower() == "sha1-digest-manifest":
                actual = base64.b64encode(hashlib.sha1(manifest_bytes).digest()).decode()
                result["manifest_digest_verified"] = actual == value.strip()

    result["mismatched"] = sorted(set(result["mismatched"]))[:20]
    result["missing"] = sorted(set(result["missing"]))[:20]
    ok = not result["mismatched"] and not result["missing"]
    if result["manifest_digest_verified"] is False:
        ok = False
    result["verified"] = ok if result["checked"] or result["manifest_digest_verified"] is not None else None
    return result


# ---------------------------------------------------------------------------
# Minimal DER reader + PKCS#7 verification
# ---------------------------------------------------------------------------


def _tlv(data: bytes, off: int):
    """Return (tag, value_start, value_len, total_len) or None."""
    if off + 2 > len(data):
        return None
    tag = data[off]
    pos = off + 1
    if tag & 0x1F == 0x1F:  # multi-byte tag (rare here); consume until <0x80
        while pos < len(data) and data[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= len(data):
        return None
    first_len = data[pos]
    pos += 1
    if first_len & 0x80:
        nbytes = first_len & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(data):
            return None
        length = int.from_bytes(data[pos : pos + nbytes], "big")
        pos += nbytes
    else:
        length = first_len
    if pos + length > len(data):
        return None
    return tag, pos, length, (pos + length) - off


def _children(data: bytes, start: int, end: int):
    out = []
    off = start
    while off < end:
        parsed = _tlv(data, off)
        if parsed is None:
            break
        tag, vstart, vlen, total = parsed
        out.append((tag, off, vstart, vlen, total))
        off += total
    return out


def _oid_str(data: bytes, vstart: int, vlen: int) -> str:
    raw = data[vstart : vstart + vlen]
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _hash_alg(name: str):
    from cryptography.hazmat.primitives import hashes

    return {
        "sha256": hashes.SHA256(),
        "sha384": hashes.SHA384(),
        "sha512": hashes.SHA512(),
        "sha1": hashes.SHA1(),
        "md5": hashes.MD5(),
        "sha224": hashes.SHA224(),
    }[name]


def verify_pkcs7_signature(pkcs7_der: bytes, sf_bytes: bytes) -> dict:
    """Verify a PKCS#7 SignedData signature over the .SF bytes.

    Returns {"verified": True|False|None, "signer_subject": str,
    "digest_algorithm": str|None, "detail": str}. None means the
    structure could not be parsed confidently."""
    result: dict = {
        "verified": None,
        "signer_subject": "",
        "digest_algorithm": None,
        "detail": "",
    }
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives.asymmetric.dsa import DSAPublicKey

        top = _tlv(pkcs7_der, 0)
        if top is None or top[0] != 0x30:
            result["detail"] = "not a SEQUENCE"
            return result
        kids = _children(pkcs7_der, top[1], top[1] + top[2])
        if len(kids) < 2 or kids[1][0] != 0xA0:
            result["detail"] = "missing SignedData wrapper"
            return result
        wrap_kids = _children(pkcs7_der, kids[1][2], kids[1][2] + kids[1][3])
        if not wrap_kids:
            result["detail"] = "empty SignedData wrapper"
            return result
        _, _, vs, vl, _ = wrap_kids[0]
        sd_kids = _children(pkcs7_der, vs, vs + vl)
        # sd_kids: version, digestAlgorithms SET, contentInfo, [0] certs?, signerInfos SET
        signer_infos = None
        cert_ders: list[bytes] = []
        for tag, _off, vstart, vlen, _total in sd_kids:
            if tag == 0x31:
                signer_infos = (vstart, vlen)
            elif tag == 0xA0:
                off2 = vstart
                end2 = vstart + vlen
                while off2 < end2:
                    c = _tlv(pkcs7_der, off2)
                    if c is None:
                        break
                    cert_ders.append(pkcs7_der[off2 : off2 + c[3]])
                    off2 += c[3]
        if signer_infos is None:
            result["detail"] = "signerInfos not found"
            return result
        si_list = _children(pkcs7_der, signer_infos[0], signer_infos[0] + signer_infos[1])
        if not si_list:
            result["detail"] = "no SignerInfo"
            return result
        _, _si_off, si_vs, si_vl, _ = si_list[0]
        si = _children(pkcs7_der, si_vs, si_vs + si_vl)
        # version, issuerAndSerial, digestAlg, [0] authAttrs?, signatureAlg, signature
        issuer_serial = None
        digest_alg_oid = ""
        auth_attrs = None
        _enc_alg_oid = ""
        signature = b""
        for tag, off, vstart, vlen, _total in si:
            if tag == 0x30 and issuer_serial is None:
                issuer_serial = (off, vstart, vlen)
            elif tag == 0x30 and not digest_alg_oid:
                ak = _children(pkcs7_der, vstart, vstart + vlen)
                if ak:
                    digest_alg_oid = _oid_str(pkcs7_der, ak[0][2], ak[0][3])
            elif tag == 0xA0:
                auth_attrs = (off, vstart, vlen)
            elif tag == 0x30:
                ak = _children(pkcs7_der, vstart, vstart + vlen)
                if ak:
                    _enc_alg_oid = _oid_str(pkcs7_der, ak[0][2], ak[0][3])
            elif tag == 0x04:
                signature = pkcs7_der[vstart : vstart + vlen]
        digest_name = _DIGEST_OIDS.get(digest_alg_oid, "")
        result["digest_algorithm"] = digest_name or None
        if not digest_name or digest_name not in _HASH_CTORS:
            result["detail"] = "unknown digest algorithm"
            return result

        # Match signer cert by issuer Name DER + serial.
        signer_cert = None
        if issuer_serial is not None:
            _is_off, is_vs, is_vl = issuer_serial
            is_kids = _children(pkcs7_der, is_vs, is_vs + is_vl)
            if len(is_kids) >= 2:
                _, n_off, _n_vs, _n_vl, n_total = is_kids[0]
                issuer_der = pkcs7_der[n_off : n_off + n_total]
                serial_bytes = pkcs7_der[is_kids[1][2] : is_kids[1][2] + is_kids[1][3]]
                serial_val = int.from_bytes(serial_bytes, "big", signed=False)
                for der in cert_ders:
                    try:
                        cand = x509.load_der_x509_certificate(der)
                    except Exception:
                        continue
                    if cand.serial_number == serial_val:
                        from cryptography.hazmat.primitives.serialization import Encoding

                        if cand.issuer.public_bytes(Encoding.DER) == issuer_der:
                            signer_cert = cand
                            break
        if signer_cert is None and cert_ders:
            try:
                signer_cert = x509.load_der_x509_certificate(cert_ders[0])
            except Exception:
                signer_cert = None
        if signer_cert is None:
            result["detail"] = "signer certificate not found"
            return result
        result["signer_subject"] = signer_cert.subject.rfc4514_string()

        if auth_attrs is not None:
            _a_off, a_vs, a_vl = auth_attrs
            # messageDigest attribute check
            expected_md = _HASH_CTORS[digest_name](sf_bytes).digest()
            attrs = _children(pkcs7_der, a_vs, a_vs + a_vl)
            md_ok = None
            for _atag, _aoff, avs, avl, _at in attrs:
                ak = _children(pkcs7_der, avs, avs + avl)
                if len(ak) >= 2 and _oid_str(pkcs7_der, ak[0][2], ak[0][3]) == "1.2.840.113549.1.9.4":
                    vk = _children(pkcs7_der, ak[1][2], ak[1][2] + ak[1][3])
                    if vk:
                        md_ok = pkcs7_der[vk[0][2] : vk[0][2] + vk[0][3]] == expected_md
            if md_ok is False:
                result["verified"] = False
                result["detail"] = "messageDigest mismatch"
                return result
            signed_bytes = b"\x31" + _encode_length(a_vl) + pkcs7_der[a_vs : a_vs + a_vl]
        else:
            signed_bytes = sf_bytes

        pub = signer_cert.public_key()
        hash_alg = _hash_alg(digest_name)
        try:
            if isinstance(pub, rsa.RSAPublicKey):
                pub.verify(signature, signed_bytes, padding.PKCS1v15(), hash_alg)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(signature, signed_bytes, ec.ECDSA(hash_alg))
            elif isinstance(pub, DSAPublicKey):
                pub.verify(signature, signed_bytes, hash_alg)
            else:
                result["detail"] = "unsupported signer key type"
                return result
        except Exception as exc:  # InvalidSignature etc.
            result["verified"] = False
            result["detail"] = f"signature verification failed: {exc}"
            return result
        result["verified"] = True
        result["detail"] = "signature valid"
        return result
    except Exception as exc:
        result["detail"] = f"pkcs7 parse error: {exc}"
        return result


def verify_pkcs7_in_archive(archive: zipfile.ZipFile) -> dict:
    """Find META-INF/*.SF + matching signature block and verify."""
    result: dict = {"present": False, "verified": None, "signer_subject": "", "detail": ""}
    names = archive.namelist()
    sf_names = [
        n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith(".SF")
    ]
    if not sf_names:
        return result
    result["present"] = True
    for sf_name in sf_names:
        stem = sf_name[:-3]  # strip .SF
        sig_name = None
        for ext in (".RSA", ".EC", ".DSA"):
            cand = stem + ext
            if cand in names:
                sig_name = cand
                break
            upper_map = {n.upper(): n for n in names}
            if cand.upper() in upper_map:
                sig_name = upper_map[cand.upper()]
                break
        if sig_name is None:
            result["detail"] = f"no signature block for {sf_name}"
            continue
        try:
            outcome = verify_pkcs7_signature(archive.read(sig_name), archive.read(sf_name))
        except Exception as exc:
            outcome = {"verified": None, "signer_subject": "", "detail": str(exc)}
        result.update(outcome)
        result["present"] = True
        result["sf"] = sf_name
        if outcome.get("verified") is True:
            break
    return result


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


def analyze_signing(
    certificates: list[CertificateInfo],
    archive: zipfile.ZipFile | None = None,
    data: bytes = b"",
) -> dict:
    """Full signing-health report for one APK."""
    healths = [cert_health(c) for c in certificates]
    schemes: list[str] = []
    for h in healths:
        if h["scheme"] and h["scheme"] not in schemes:
            schemes.append(h["scheme"])
    has_sig_block = b"APK Sig Block 42" in data if data else False

    issues: list[str] = []
    for h in healths:
        if h["is_debug"]:
            issues.append("debug-certificate")
        if h["weak_signature_algorithm"]:
            issues.append(f"weak-signature-algorithm:{h['weak_signature_algorithm']}")
        if h["small_key"]:
            issues.append(f"small-key:{h['key_algorithm']}-{h['key_size']}")
        if h["expired"]:
            issues.append("expired-certificate")
        if h["not_yet_valid"]:
            issues.append("certificate-not-yet-valid")

    v1 = verify_v1_manifest(archive) if archive is not None else {"present": False, "verified": None}
    pkcs7 = verify_pkcs7_in_archive(archive) if archive is not None else {"present": False, "verified": None}
    if v1.get("mismatched"):
        issues.append("v1-digest-mismatch")
    if v1.get("manifest_digest_verified") is False:
        issues.append("v1-manifest-digest-mismatch")
    if pkcs7.get("verified") is False:
        issues.append("pkcs7-verification-failed")
    if not certificates and not has_sig_block:
        issues.append("unsigned")

    checks_ran = v1.get("verified") is not None or pkcs7.get("verified") is not None
    verified: bool | None = None
    if checks_ran:
        verified = v1.get("verified") is not False and pkcs7.get("verified") is not False

    return {
        "schemes": schemes,
        "has_signing_block": has_sig_block,
        "certificates": healths,
        "v1": v1,
        "pkcs7": {k: pkcs7.get(k) for k in ("present", "verified", "signer_subject", "detail")},
        "verified": verified,
        "issues": sorted(set(issues)),
    }
