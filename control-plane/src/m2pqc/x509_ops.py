from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from .errors import ServiceError
from .hsm import HSM

ALGORITHM_OIDS = {
    "Ed25519": "1.3.101.112",
    "CKM_EDDSA": "1.3.101.112",
    "RSA-SHA256": "1.2.840.113549.1.1.11",
    "CKM_SHA256_RSA_PKCS": "1.2.840.113549.1.1.11",
    "ECDSA-SHA256": "1.2.840.10045.4.3.2",
    "CKM_ECDSA_SHA256": "1.2.840.10045.4.3.2",
}
REVOCATION_REASONS = {
    "unspecified": 0, "key-compromise": 1, "ca-compromise": 2,
    "affiliation-changed": 3, "superseded": 4, "cessation-of-operation": 5,
    "privilege-withdrawn": 9,
}
USAGE_EKU = {
    "server-authentication": [ExtendedKeyUsageOID.SERVER_AUTH],
    "client-authentication": [ExtendedKeyUsageOID.CLIENT_AUTH],
    "code-signing": [ExtendedKeyUsageOID.CODE_SIGNING],
    "firmware-signing": [ExtendedKeyUsageOID.CODE_SIGNING],
    "machine-identity": [ExtendedKeyUsageOID.CLIENT_AUTH],
    "user-identity": [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.EMAIL_PROTECTION],
}


def _length(size: int) -> bytes:
    if size < 128:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def seq(*items: bytes) -> bytes:
    return der(0x30, b"".join(items))


def integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative DER integer")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return der(0x02, raw)


def oid(value: str) -> bytes:
    parts = [int(item) for item in value.split(".")]
    if len(parts) < 2 or parts[0] > 2:
        raise ValueError("invalid OID")
    encoded = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        encoded.extend(reversed(chunk))
    return der(0x06, bytes(encoded))


def boolean(value: bool) -> bytes:
    return der(0x01, b"\xff" if value else b"\0")


def octet(value: bytes) -> bytes:
    return der(0x04, value)


def bit_string(value: bytes, unused: int = 0) -> bytes:
    return der(0x03, bytes([unused]) + value)


def _time(value: datetime) -> bytes:
    value = value.astimezone(timezone.utc).replace(microsecond=0)
    if 1950 <= value.year < 2050:
        return der(0x17, value.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return der(0x18, value.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def _algorithm(mechanism: str) -> bytes:
    identifier = ALGORITHM_OIDS.get(mechanism)
    if identifier is None:
        raise ServiceError(503, "CERTIFICATE_PROVIDER_INVALID", "The X.509 signature algorithm is not implemented.")
    parameters = der(0x05, b"") if mechanism in {"RSA-SHA256", "CKM_SHA256_RSA_PKCS"} else b""
    return seq(oid(identifier), parameters)


def _extension(identifier: str, value: bytes, critical: bool = False) -> bytes:
    return seq(oid(identifier), boolean(True) if critical else b"", octet(value))


def _usage_bits(indices: set[int]) -> bytes:
    highest = max(indices)
    size = highest // 8 + 1
    raw = bytearray(size)
    for index in indices:
        raw[index // 8] |= 1 << (7 - index % 8)
    unused = size * 8 - highest - 1
    return bit_string(bytes(raw), unused)


def _general_names(subject: dict[str, Any]) -> bytes:
    names = []
    for value in subject.get("rfc822Names", []):
        names.append(der(0x81, value.encode("ascii")))
    for value in subject.get("dnsNames", []):
        names.append(der(0x82, value.encode("ascii")))
    for value in subject.get("uris", []):
        names.append(der(0x86, value.encode("ascii")))
    for value in subject.get("ipAddresses", []):
        names.append(der(0x87, ipaddress.ip_address(value).packed))
    return seq(*names)


def _subject_name(subject: dict[str, Any]) -> x509.Name:
    common_name = subject.get("commonName")
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)] if common_name else []
    return x509.Name(attributes)


def _verify_certificate_signature(certificate: x509.Certificate, issuer_public: Any) -> None:
    if isinstance(issuer_public, ed25519.Ed25519PublicKey):
        issuer_public.verify(certificate.signature, certificate.tbs_certificate_bytes)
    elif isinstance(issuer_public, rsa.RSAPublicKey):
        issuer_public.verify(certificate.signature, certificate.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(issuer_public, ec.EllipticCurvePublicKey):
        issuer_public.verify(certificate.signature, certificate.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    else:
        raise ServiceError(503, "CERTIFICATE_PROVIDER_INVALID", "Issuing public key type is not supported by this verifier.")


@dataclass(frozen=True)
class CertificateAuthority:
    key_id: str
    mechanism: str
    certificate_pem: bytes

    def certificate(self) -> x509.Certificate:
        try:
            certificate = x509.load_pem_x509_certificate(self.certificate_pem)
            constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not constraints.ca:
                raise ValueError("not a CA")
            return certificate
        except (ValueError, x509.ExtensionNotFound) as exc:
            raise ServiceError(503, "ISSUING_CERTIFICATE_INVALID", "Issuing CA certificate is invalid or lacks CA constraints.") from exc


def issue_x509(
    authority: CertificateAuthority, hsm: HSM, *, subject: dict[str, Any], usage: str,
    subject_public_key_info: bytes, not_before: datetime, not_after: datetime, serial: int,
) -> x509.Certificate:
    issuer = authority.certificate()
    if not_before.tzinfo is None or not_after.tzinfo is None or not_after <= not_before:
        raise ServiceError(422, "CERTIFICATE_VALIDITY_INVALID", "Certificate validity is invalid.")
    if not_before < issuer.not_valid_before_utc - timedelta(minutes=5) or not_after > issuer.not_valid_after_utc:
        raise ServiceError(422, "CERTIFICATE_VALIDITY_EXCEEDS_CA", "Certificate validity must remain within the issuing CA validity.")
    try:
        public = serialization.load_der_public_key(subject_public_key_info)
        spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if spki != subject_public_key_info:
            raise ValueError("non-canonical SPKI")
        hsm_spki = serialization.load_pem_public_key(hsm.public_key(authority.key_id)).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        issuer_spki = issuer.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if hsm_spki != issuer_spki:
            raise ValueError("HSM key does not match issuing certificate")
        serial = int(serial)
        if not 1 <= serial < 2**159:
            raise ValueError("serial")
        names = _general_names(subject)
        key_usage = {0, 2} if usage == "server-authentication" and isinstance(public, rsa.RSAPublicKey) else {0}
        extensions = [
            _extension("2.5.29.19", seq(), True),
            _extension("2.5.29.15", _usage_bits(key_usage), True),
            _extension("2.5.29.37", seq(*(oid(item.dotted_string) for item in USAGE_EKU[usage]))),
            _extension("2.5.29.14", octet(x509.SubjectKeyIdentifier.from_public_key(public).digest)),
            _extension("2.5.29.35", seq(der(0x80, x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()).digest))),
        ]
        if names != seq():
            extensions.append(_extension("2.5.29.17", names))
        algorithm = _algorithm(authority.mechanism)
        tbs = seq(
            der(0xA0, integer(2)), integer(serial), algorithm, issuer.subject.public_bytes(),
            seq(_time(not_before), _time(not_after)), _subject_name(subject).public_bytes(), spki,
            der(0xA3, seq(*extensions)),
        )
        signature = hsm.sign(authority.key_id, tbs, authority.mechanism)
        certificate = x509.load_der_x509_certificate(seq(tbs, algorithm, bit_string(signature)))
        if certificate.issuer != issuer.subject or certificate.subject != _subject_name(subject) or certificate.serial_number != serial:
            raise ValueError("certificate content mismatch")
        if certificate.not_valid_after_utc.replace(microsecond=0) != not_after.astimezone(timezone.utc).replace(microsecond=0):
            raise ValueError("certificate validity mismatch")
        _verify_certificate_signature(certificate, issuer.public_key())
        return certificate
    except ServiceError:
        raise
    except Exception as exc:
        raise ServiceError(503, "CERTIFICATE_ASSEMBLY_FAILED", "Issued certificate could not be assembled and verified safely.", retryable=False) from exc


def create_development_ca(hsm: HSM, key_id: str, common_name: str, now: datetime | None = None) -> bytes:
    """Create a clearly development-only CA cert while the key stays in the dev adapter."""
    now = now or datetime.now(timezone.utc)
    public = serialization.load_pem_public_key(hsm.public_key(key_id))
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    serial = x509.random_serial_number()
    algorithm = _algorithm("Ed25519")
    ski = x509.SubjectKeyIdentifier.from_public_key(public).digest
    extensions = [
        _extension("2.5.29.19", seq(boolean(True)), True),
        _extension("2.5.29.15", _usage_bits({5, 6}), True),
        _extension("2.5.29.14", octet(ski)),
    ]
    tbs = seq(
        der(0xA0, integer(2)), integer(serial), algorithm, name.public_bytes(),
        seq(_time(now - timedelta(minutes=1)), _time(now + timedelta(days=365))),
        name.public_bytes(), spki, der(0xA3, seq(*extensions)),
    )
    certificate = x509.load_der_x509_certificate(seq(tbs, algorithm, bit_string(hsm.sign(key_id, tbs, "Ed25519"))))
    _verify_certificate_signature(certificate, public)
    return certificate.public_bytes(serialization.Encoding.PEM)


def create_crl(
    authority: CertificateAuthority, hsm: HSM, revoked: list[dict[str, Any]],
    *, this_update: datetime, next_update: datetime, crl_number: int,
) -> x509.CertificateRevocationList:
    issuer = authority.certificate()
    entries = []
    for item in sorted(revoked, key=lambda value: int(value["serialNumber"], 16)):
        reason = REVOCATION_REASONS.get(item["reason"])
        if reason is None:
            raise ServiceError(422, "REVOCATION_REASON_INVALID", "Revocation reason is invalid.")
        reason_extension = _extension("2.5.29.21", der(0x0A, bytes([reason])))
        entries.append(seq(
            integer(int(item["serialNumber"], 16)), _time(datetime.fromisoformat(item["revokedAt"].replace("Z", "+00:00"))),
            seq(reason_extension),
        ))
    algorithm = _algorithm(authority.mechanism)
    aki = _extension("2.5.29.35", seq(der(0x80, x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()).digest)))
    number = _extension("2.5.29.20", integer(crl_number))
    tbs = seq(
        integer(1), algorithm, issuer.subject.public_bytes(), _time(this_update), _time(next_update),
        seq(*entries), der(0xA0, seq(aki, number)),
    )
    try:
        crl = x509.load_der_x509_crl(seq(tbs, algorithm, bit_string(hsm.sign(authority.key_id, tbs, authority.mechanism))))
        if not crl.is_signature_valid(issuer.public_key()) or len(crl) != len(entries):
            raise ValueError("CRL verification failed")
        return crl
    except ServiceError:
        raise
    except Exception as exc:
        raise ServiceError(503, "CRL_ASSEMBLY_FAILED", "CRL could not be assembled and verified safely.", retryable=False) from exc
