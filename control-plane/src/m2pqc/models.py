from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import base64
import hashlib
import json
import re
from typing import Any

from .errors import ServiceError

ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise ServiceError(400, "INVALID_TIMESTAMP", "Timestamp must be RFC 3339.") from exc
    if parsed.tzinfo is None:
        raise ServiceError(400, "INVALID_TIMESTAMP", "Timestamp must include a timezone.")
    return parsed.astimezone(timezone.utc)


def sha256_digest(data: bytes) -> dict[str, str]:
    return {"algorithm": "sha256", "value": hashlib.sha256(data).hexdigest()}


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ServiceError(400, "INVALID_BASE64", "Expected standard padded base64.") from exc


@dataclass(frozen=True)
class Identity:
    actor_id: str
    kind: str
    tenant_id: str
    environments: frozenset[str]
    projects: frozenset[str]
    roles: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def workload(
        cls, actor_id: str, tenant: str, environments: set[str], projects: set[str],
        roles: set[str] | None = None,
    ) -> "Identity":
        assigned = roles if roles is not None else {"signing-requester"}
        return cls(actor_id, "workload", tenant, frozenset(environments), frozenset(projects), frozenset(assigned))

    @classmethod
    def human(
        cls, actor_id: str, tenant: str, environments: set[str], projects: set[str],
        roles: set[str] | None = None,
    ) -> "Identity":
        assigned = roles if roles is not None else {"signing-approver", "audit-reader"}
        return cls(actor_id, "human", tenant, frozenset(environments), frozenset(projects), frozenset(assigned))


@dataclass(frozen=True)
class SigningInput:
    environment: str
    project: str
    purpose: str
    algorithm_profile: str
    signature_format: str
    artifact: dict[str, Any]
    provenance: dict[str, Any]
    expires_at: str
    metadata: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "SigningInput":
        if not isinstance(value, dict):
            raise ServiceError(400, "INVALID_REQUEST", "JSON body must be an object.")
        try:
            result = cls(
                environment=value["environment"],
                project=value["project"],
                purpose=value["purpose"],
                algorithm_profile=value["algorithmProfile"],
                signature_format=value["signatureFormat"],
                artifact=value["artifact"],
                provenance=value["provenance"],
                expires_at=value["expiresAt"],
                metadata=value.get("metadata", {}),
            )
        except KeyError as exc:
            raise ServiceError(400, "MISSING_FIELD", f"Missing required field: {exc.args[0]}.") from exc
        result.validate()
        return result

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "environment": self.environment,
            "project": self.project,
            "purpose": self.purpose,
            "algorithmProfile": self.algorithm_profile,
            "signatureFormat": self.signature_format,
            "artifact": self.artifact,
            "provenance": self.provenance,
            "expiresAt": self.expires_at,
            "metadata": self.metadata,
        }

    def request_hash(self) -> str:
        return hashlib.sha256(b"M2PQC-REQUEST-V1\0" + canonical_json(self.canonical_dict())).hexdigest()

    def validate(self) -> None:
        for name in ("environment", "project", "purpose", "algorithm_profile", "signature_format"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ServiceError(400, "INVALID_FIELD", f"{name} must be a non-empty string.")
        if len(self.environment) > 64 or len(self.project) > 128:
            raise ServiceError(400, "INVALID_FIELD", "Environment or project exceeds its length limit.")
        if self.purpose not in {"code", "firmware", "container", "release-metadata"}:
            raise ServiceError(400, "INVALID_PURPOSE", "Unsupported signing purpose.")
        if self.signature_format not in {"cms", "cose", "raw"}:
            raise ServiceError(400, "INVALID_SIGNATURE_FORMAT", "Unsupported signature envelope.")
        parse_time(self.expires_at)
        _validate_digest(self.artifact.get("digest", {}))
        if not isinstance(self.artifact.get("sizeBytes"), int) or self.artifact["sizeBytes"] < 1:
            raise ServiceError(400, "INVALID_ARTIFACT_SIZE", "artifact.sizeBytes must be a positive integer.")
        if not isinstance(self.artifact.get("sourceRef"), str) or len(self.artifact["sourceRef"]) > 2048:
            raise ServiceError(400, "INVALID_ARTIFACT_SOURCE", "artifact.sourceRef is required and must be bounded.")
        if not isinstance(self.artifact.get("mediaType"), str) or len(self.artifact["mediaType"]) > 255:
            raise ServiceError(400, "INVALID_MEDIA_TYPE", "artifact.mediaType is required and must be bounded.")
        _validate_digest(self.provenance.get("digest", {}))
        if not isinstance(self.provenance.get("uri"), str) or len(self.provenance["uri"]) > 2048:
            raise ServiceError(400, "INVALID_PROVENANCE_SOURCE", "provenance.uri is required and must be bounded.")
        if not isinstance(self.metadata, dict) or len(self.metadata) > 32:
            raise ServiceError(400, "INVALID_METADATA", "metadata must be an object with at most 32 entries.")
        if any(not isinstance(k, str) or not isinstance(v, str) or len(k) > 128 or len(v) > 512 for k, v in self.metadata.items()):
            raise ServiceError(400, "INVALID_METADATA", "metadata keys and values must be bounded strings.")
        forbidden_keys = {"authorization", "token", "secret", "password", "private_key", "private-key", "hsm_pin"}
        if any(key.lower() in forbidden_keys for key in self.metadata):
            raise ServiceError(400, "SENSITIVE_METADATA_DENIED", "Credential-like metadata fields are forbidden.")


@dataclass
class SigningRequest:
    id: str
    version: int
    request_hash: str
    requester_id: str
    tenant_id: str
    input: SigningInput
    state: str
    policy_bundle_hash: str
    approval_count: int
    created_at: str
    updated_at: str
    signature_ref: str | None = None
    failure_code: str | None = None
    receipt_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "id": self.id,
            "version": self.version,
            "requestHash": self.request_hash,
            **self.input.canonical_dict(),
            "state": self.state,
            "policyBundleHash": self.policy_bundle_hash,
            "approvalCount": self.approval_count,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
        }
        for key, value in (
            ("signatureRef", self.signature_ref),
            ("failureCode", self.failure_code),
            ("receiptRef", self.receipt_ref),
        ):
            if value is not None:
                result[key] = value
        return result

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "SigningRequest":
        return cls(
            id=value["id"], version=value["version"], request_hash=value["requestHash"],
            requester_id=value["requesterId"], tenant_id=value["tenantId"],
            input=SigningInput.from_dict(value), state=value["state"],
            policy_bundle_hash=value["policyBundleHash"], approval_count=value["approvalCount"],
            created_at=value["createdAt"], updated_at=value["updatedAt"],
            signature_ref=value.get("signatureRef"), failure_code=value.get("failureCode"),
            receipt_ref=value.get("receiptRef"),
        )


def _validate_digest(digest: dict[str, Any]) -> None:
    if not isinstance(digest, dict) or digest.get("algorithm") != "sha256":
        raise ServiceError(400, "UNSUPPORTED_DIGEST", "The local profile requires SHA-256 digests.")
    if not isinstance(digest.get("value"), str) or not HASH_PATTERN.fullmatch(digest["value"]):
        raise ServiceError(400, "INVALID_DIGEST", "SHA-256 digest must be 64 lowercase hexadecimal characters.")
