from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization

from .errors import ServiceError
from .models import canonical_json, parse_time
from .signature_crypto import verify_public_signature

CERTIFICATE_REQUEST_DOMAIN = b"M2PQC-CERTIFICATE-REQUEST-V1\0"
CERTIFICATE_POP_DOMAIN = b"M2PQC-CERTIFICATE-POP-V1\0"
USAGES = {"server-authentication", "client-authentication", "code-signing", "firmware-signing", "machine-identity", "user-identity"}
PUBLIC_KEY_ALGORITHMS = {"Ed25519", "RSA-SHA256", "ECDSA-SHA256"}
DNS_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _b64(value: Any, maximum: int) -> bytes:
    if not isinstance(value, str) or len(value) > maximum * 2:
        raise ServiceError(400, "INVALID_BASE64", "Certificate public-key fields must be bounded base64.")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ServiceError(400, "INVALID_BASE64", "Certificate public-key fields must use standard padded base64.") from exc
    if not 1 <= len(raw) <= maximum or base64.b64encode(raw).decode("ascii") != value:
        raise ServiceError(400, "INVALID_BASE64", "Certificate public-key encoding is not canonical.")
    return raw


def validate_dns(value: str, *, allow_wildcard: bool = True) -> None:
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or value.endswith("."):
        raise ServiceError(422, "DNS_IDENTITY_INVALID", "DNS identities must be bounded absolute names without a trailing dot.")
    labels = value.split(".")
    if len(labels) < 2:
        raise ServiceError(422, "DNS_IDENTITY_INVALID", "Single-label DNS identities are denied.")
    if "*" in value:
        if not allow_wildcard or labels[0] != "*" or "*" in "".join(labels[1:]):
            raise ServiceError(422, "WILDCARD_IDENTITY_INVALID", "Only a complete leftmost wildcard label is permitted.")
        labels = labels[1:]
    if any(not DNS_LABEL.fullmatch(label) for label in labels):
        raise ServiceError(422, "DNS_IDENTITY_INVALID", "DNS identity contains an invalid label.")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return
    raise ServiceError(422, "DNS_IDENTITY_INVALID", "IP addresses must use the IP SAN field.")


def validate_subject(value: Any) -> None:
    if not isinstance(value, dict) or set(value) - {"commonName", "dnsNames", "ipAddresses", "uris", "rfc822Names"}:
        raise ServiceError(400, "CERTIFICATE_SUBJECT_INVALID", "Certificate subject contains unsupported fields.")
    common_name = value.get("commonName")
    if common_name is not None and (not isinstance(common_name, str) or not 1 <= len(common_name) <= 255 or any(ord(c) < 32 for c in common_name)):
        raise ServiceError(422, "COMMON_NAME_INVALID", "Common name is invalid.")
    for field_name in ("dnsNames", "ipAddresses", "uris", "rfc822Names"):
        items = value.get(field_name, [])
        if (
            not isinstance(items, list) or len(items) > 100
            or any(not isinstance(item, str) for item in items) or len(set(items)) != len(items)
        ):
            raise ServiceError(400, "CERTIFICATE_SUBJECT_INVALID", f"{field_name} must be a bounded unique string array.")
    for item in value.get("dnsNames", []):
        validate_dns(item)
    for item in value.get("ipAddresses", []):
        try:
            ipaddress.ip_address(item)
        except ValueError as exc:
            raise ServiceError(422, "IP_IDENTITY_INVALID", "IP SAN is invalid.") from exc
    for item in value.get("uris", []):
        parsed = urlsplit(item)
        if len(item) > 2048 or not parsed.scheme or any(ord(c) < 32 or c == " " for c in item) or parsed.username or parsed.password:
            raise ServiceError(422, "URI_IDENTITY_INVALID", "URI SAN is invalid or contains credentials.")
    for item in value.get("rfc822Names", []):
        if not 3 <= len(item) <= 320 or item.count("@") != 1 or any(ord(c) < 32 or c == " " for c in item):
            raise ServiceError(422, "EMAIL_IDENTITY_INVALID", "Email SAN is invalid.")
        validate_dns(item.rsplit("@", 1)[1], allow_wildcard=False)
    if not common_name and not any(value.get(name) for name in ("dnsNames", "ipAddresses", "uris", "rfc822Names")):
        raise ServiceError(422, "CERTIFICATE_IDENTITY_REQUIRED", "At least one certificate identity is required.")


@dataclass(frozen=True)
class CertificateInput:
    environment: str
    project: str
    usage: str
    algorithm_profile: str
    subject: dict[str, Any]
    public_key: dict[str, Any]
    requested_lifetime_seconds: int
    external_references: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "CertificateInput":
        if not isinstance(value, dict):
            raise ServiceError(400, "INVALID_REQUEST", "Certificate request must be an object.")
        try:
            result = cls(
                environment=value["environment"], project=value["project"], usage=value["usage"],
                algorithm_profile=value["algorithmProfile"], subject=value["subject"], public_key=value["publicKey"],
                requested_lifetime_seconds=value["requestedLifetimeSeconds"],
                external_references=value.get("externalReferences", []),
            )
        except KeyError as exc:
            raise ServiceError(400, "MISSING_FIELD", f"Missing required field: {exc.args[0]}.") from exc
        result.validate()
        return result

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "environment": self.environment, "project": self.project, "usage": self.usage,
            "algorithmProfile": self.algorithm_profile, "subject": self.subject, "publicKey": self.public_key,
            "requestedLifetimeSeconds": self.requested_lifetime_seconds, "externalReferences": self.external_references,
        }

    def validate(self) -> None:
        for name in ("environment", "project", "algorithm_profile"):
            item = getattr(self, name)
            if not isinstance(item, str) or not 1 <= len(item) <= 128:
                raise ServiceError(400, "INVALID_FIELD", f"{name} must be a bounded string.")
        if self.usage not in USAGES or isinstance(self.requested_lifetime_seconds, bool) or not isinstance(self.requested_lifetime_seconds, int) or not 300 <= self.requested_lifetime_seconds <= 31_622_400:
            raise ServiceError(400, "CERTIFICATE_REQUEST_INVALID", "Usage or requested lifetime is invalid.")
        if not re.fullmatch(r"[a-z][a-z0-9.-]{1,127}", self.algorithm_profile):
            raise ServiceError(400, "CERTIFICATE_PROFILE_INVALID", "Certificate profile identifier is invalid.")
        validate_subject(self.subject)
        if not isinstance(self.public_key, dict) or set(self.public_key) != {"algorithm", "subjectPublicKeyInfo", "proofOfPossession"}:
            raise ServiceError(400, "PUBLIC_KEY_INVALID", "Public key must contain algorithm, SPKI, and proof of possession.")
        if self.public_key["algorithm"] not in PUBLIC_KEY_ALGORITHMS:
            raise ServiceError(422, "SUBSCRIBER_ALGORITHM_DENIED", "Subscriber public-key algorithm is not implemented.")
        spki = _b64(self.public_key["subjectPublicKeyInfo"], 16_384)
        try:
            public = serialization.load_der_public_key(spki)
            canonical = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            if canonical != spki:
                raise ValueError("non-canonical SPKI")
        except ValueError as exc:
            raise ServiceError(422, "PUBLIC_KEY_INVALID", "Subject public-key info is malformed.") from exc
        pop = self.public_key["proofOfPossession"]
        if not isinstance(pop, dict) or set(pop) != {"type", "value"} or pop["type"] != "detailed-profile-pop":
            raise ServiceError(400, "POP_INVALID", "Detailed-profile proof of possession is required.")
        _b64(pop["value"], 16_384)
        if not isinstance(self.external_references, list) or len(self.external_references) > 32 or any(
            not isinstance(item, str) or not 1 <= len(item) <= 2048 for item in self.external_references
        ):
            raise ServiceError(400, "EXTERNAL_REFERENCES_INVALID", "External references must be bounded strings.")

    def pop_message(self) -> bytes:
        value = self.canonical_dict()
        value["publicKey"] = {
            "algorithm": self.public_key["algorithm"], "subjectPublicKeyInfo": self.public_key["subjectPublicKeyInfo"],
        }
        return CERTIFICATE_POP_DOMAIN + canonical_json(value)

    def verify_pop(self) -> None:
        try:
            spki = base64.b64decode(self.public_key["subjectPublicKeyInfo"], validate=True)
            signature = base64.b64decode(self.public_key["proofOfPossession"]["value"], validate=True)
            public = serialization.load_der_public_key(spki)
            pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            verify_public_signature(pem, self.public_key["algorithm"], self.pop_message(), signature)
        except ServiceError as exc:
            raise ServiceError(422, "POP_VERIFICATION_FAILED", "Subscriber proof of possession failed.") from exc

    def request_hash(self) -> str:
        return hashlib.sha256(CERTIFICATE_REQUEST_DOMAIN + canonical_json(self.canonical_dict())).hexdigest()


@dataclass
class CertificateRequest:
    id: str
    version: int
    request_hash: str
    requester_id: str
    tenant_id: str
    input: CertificateInput
    state: str
    policy_bundle_hash: str
    approval_count: int
    created_at: str
    updated_at: str
    predecessor_id: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    serial_number: str | None = None
    certificate_ref: str | None = None
    chain_ref: str | None = None
    revocation: dict[str, Any] | None = None
    failure_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "id": self.id, "version": self.version, "requestHash": self.request_hash,
            **self.input.canonical_dict(), "state": self.state, "policyBundleHash": self.policy_bundle_hash,
            "approvalCount": self.approval_count, "createdAt": self.created_at, "updatedAt": self.updated_at,
        }
        for key, value in (
            ("predecessorId", self.predecessor_id), ("notBefore", self.not_before), ("notAfter", self.not_after),
            ("serialNumber", self.serial_number), ("certificateRef", self.certificate_ref), ("chainRef", self.chain_ref),
            ("revocation", self.revocation), ("failureCode", self.failure_code),
        ):
            if value is not None:
                result[key] = value
        return result

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "CertificateRequest":
        return cls(
            id=value["id"], version=value["version"], request_hash=value["requestHash"],
            requester_id=value["requesterId"], tenant_id=value["tenantId"], input=CertificateInput.from_dict(value),
            state=value["state"], policy_bundle_hash=value["policyBundleHash"], approval_count=value["approvalCount"],
            created_at=value["createdAt"], updated_at=value["updatedAt"], predecessor_id=value.get("predecessorId"),
            not_before=value.get("notBefore"), not_after=value.get("notAfter"), serial_number=value.get("serialNumber"),
            certificate_ref=value.get("certificateRef"), chain_ref=value.get("chainRef"),
            revocation=value.get("revocation"), failure_code=value.get("failureCode"),
        )


def format_serial(value: int) -> str:
    return f"{value:X}"
