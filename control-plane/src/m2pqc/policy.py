from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from .errors import ServiceError
from .models import Identity, SigningInput, canonical_json, parse_time, utc_now
from .signature_crypto import verify_public_signature

POLICY_SIGNATURE_DOMAIN = b"M2PQC-POLICY-BUNDLE-V1\0"
MAX_POLICY_BYTES = 1_048_576


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _bounded_json(path: Path) -> tuple[bytes, Any]:
    raw = path.read_bytes()
    if not 1 <= len(raw) <= MAX_POLICY_BYTES:
        raise ValueError("policy document size")
    return raw, json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)


class PolicyEngine:
    """Fail-closed, versioned policy evaluation with optional signed promotion.

    Production configures at least two pinned policy signer keys. Every reload
    authenticates the exact canonical bundle before making it authoritative.
    """

    def __init__(
        self,
        policy_path: Path,
        *,
        signature_path: Path | None = None,
        signer_public_keys: dict[str, bytes] | None = None,
        required_signatures: int = 0,
    ) -> None:
        self.policy_path = policy_path
        self.signature_path = signature_path
        self.signer_public_keys = signer_public_keys or {}
        self.required_signatures = required_signatures
        if required_signatures and (signature_path is None or required_signatures < 2):
            raise ServiceError(503, "POLICY_SIGNATURE_CONFIGURATION_INVALID", "Signed production policy requires a signature file and threshold of at least two.")
        self.reload()

    def _verify_signatures(self, policy: dict[str, Any]) -> None:
        if not self.required_signatures:
            return
        try:
            assert self.signature_path is not None
            _, envelope = _bounded_json(self.signature_path)
            if not isinstance(envelope, dict) or envelope.get("policyBundleHash") != hashlib.sha256(
                b"M2PQC-POLICY-V1\0" + canonical_json(policy)
            ).hexdigest():
                raise ValueError("policy hash binding")
            signatures = envelope.get("signatures")
            if not isinstance(signatures, list) or not self.required_signatures <= len(signatures) <= 64:
                raise ValueError("signature threshold")
            seen: set[str] = set()
            message = POLICY_SIGNATURE_DOMAIN + canonical_json(policy)
            for item in signatures:
                if not isinstance(item, dict) or set(item) != {"keyId", "algorithm", "signature"}:
                    raise ValueError("signature fields")
                key_id = item["keyId"]
                if not isinstance(key_id, str) or key_id in seen or key_id not in self.signer_public_keys:
                    raise ValueError("unknown or duplicate policy signer")
                seen.add(key_id)
                signature = base64.b64decode(item["signature"], validate=True)
                if len(signature) > 16_384:
                    raise ValueError("signature size")
                verify_public_signature(self.signer_public_keys[key_id], item["algorithm"], message, signature)
            if len(seen) < self.required_signatures:
                raise ValueError("distinct signer threshold")
        except (OSError, ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError, ServiceError) as exc:
            raise ServiceError(503, "POLICY_SIGNATURE_INVALID", "Signed policy bundle verification failed.", retryable=True) from exc

    def reload(self) -> None:
        try:
            raw, policy = _bounded_json(self.policy_path)
            if not isinstance(policy, dict):
                raise ValueError("policy object required")
        except (OSError, ValueError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "POLICY_UNAVAILABLE", "Policy bundle cannot be loaded.", retryable=True) from exc
        if policy.get("schemaVersion") != 1 or not isinstance(policy.get("environments"), dict):
            raise ServiceError(503, "POLICY_INVALID", "Policy bundle schema is invalid.")
        self._verify_signatures(policy)
        self._raw = raw
        self._policy = policy
        self.bundle_hash = hashlib.sha256(b"M2PQC-POLICY-V1\0" + canonical_json(policy)).hexdigest()

    @property
    def bundle_version(self) -> str:
        return self._policy["bundleVersion"]

    def environment(self, name: str) -> dict[str, Any]:
        try:
            return self._policy["environments"][name]
        except KeyError as exc:
            raise ServiceError(403, "ENVIRONMENT_DENIED", "Environment is not enabled by policy.") from exc

    def authorize_create(self, identity: Identity, request: SigningInput) -> dict[str, Any]:
        if identity.kind != "workload":
            raise ServiceError(403, "WORKLOAD_IDENTITY_REQUIRED", "Signing requests require workload identity.")
        if "signing-requester" not in identity.roles:
            raise ServiceError(403, "SIGNING_REQUESTER_ROLE_REQUIRED", "Workload identity lacks the signing-requester role.")
        environment = self.environment(request.environment)
        if request.environment not in identity.environments or request.project not in identity.projects:
            raise ServiceError(403, "SCOPE_DENIED", "Workload identity is not authorized for this environment and project.")
        if request.project not in environment.get("allowedProjects", []):
            raise ServiceError(403, "PROJECT_DENIED", "Project is not enabled by policy.")
        if request.purpose not in environment.get("allowedPurposes", []):
            raise ServiceError(403, "PURPOSE_DENIED", "Signing purpose is not enabled by policy.")
        profile = self.profile(request.algorithm_profile)
        if profile["signatureFormat"] != request.signature_format:
            raise ServiceError(422, "PROFILE_FORMAT_MISMATCH", "Signature envelope does not match the immutable profile.")
        if profile.get("developmentOnly") and request.environment != "development":
            raise ServiceError(403, "DEVELOPMENT_PROFILE_DENIED", "Development cryptography cannot be used outside development.")
        if request.artifact["sizeBytes"] > environment["maxArtifactBytes"]:
            raise ServiceError(413, "ARTIFACT_TOO_LARGE", "Declared artifact exceeds the policy size limit.")
        lifetime = (parse_time(request.expires_at) - parse_time(utc_now())).total_seconds()
        if lifetime <= 0:
            raise ServiceError(422, "REQUEST_EXPIRED", "Request expiry must be in the future.")
        if lifetime > environment["maxRequestLifetimeSeconds"]:
            raise ServiceError(422, "REQUEST_LIFETIME_EXCESS", "Request expiry exceeds policy limits.")
        return environment

    def profile(self, name: str) -> dict[str, Any]:
        profiles = self._policy.get("algorithmProfiles", {})
        if name not in profiles:
            raise ServiceError(403, "ALGORITHM_PROFILE_DENIED", "Algorithm profile is not enabled; fallback is forbidden.")
        return profiles[name]

    def certificate_profile(self, name: str) -> dict[str, Any]:
        profiles = self._policy.get("certificateProfiles", {})
        if not isinstance(profiles, dict) or name not in profiles or not isinstance(profiles[name], dict):
            raise ServiceError(403, "CERTIFICATE_PROFILE_DENIED", "Certificate profile is not enabled; fallback is forbidden.")
        return profiles[name]

    def authorize_certificate_create(self, identity: Identity, request: Any) -> dict[str, Any]:
        if identity.kind != "workload" or "certificate-requester" not in identity.roles:
            raise ServiceError(403, "CERTIFICATE_REQUESTER_ROLE_REQUIRED", "Certificate enrollment requires an authorized workload identity.")
        environment = self.environment(request.environment)
        if request.environment not in identity.environments or request.project not in identity.projects:
            raise ServiceError(403, "SCOPE_DENIED", "Workload identity is not authorized for this environment and project.")
        if request.project not in environment.get("allowedProjects", []):
            raise ServiceError(403, "PROJECT_DENIED", "Project is not enabled by policy.")
        return environment

    def validate_provenance(self, request: SigningInput, statement: dict[str, Any]) -> None:
        environment = self.environment(request.environment)
        if statement.get("builder") not in environment.get("trustedBuilders", []):
            raise ServiceError(422, "BUILDER_DENIED", "Provenance builder is not trusted for this environment.")
        if statement.get("project") != request.project:
            raise ServiceError(422, "PROVENANCE_PROJECT_MISMATCH", "Provenance project does not match the request.")
        if statement.get("repository") not in environment.get("allowedRepositories", []):
            raise ServiceError(422, "REPOSITORY_DENIED", "Provenance repository is not allowed.")
        if statement.get("artifactDigest") != request.artifact["digest"]:
            raise ServiceError(422, "PROVENANCE_ARTIFACT_MISMATCH", "Provenance does not bind the requested artifact digest.")
        if parse_time(statement["expiresAt"]) <= parse_time(utc_now()):
            raise ServiceError(422, "PROVENANCE_EXPIRED", "Provenance statement has expired.")

    def assert_unchanged(self, expected_hash: str) -> None:
        self.reload()
        if self.bundle_hash != expected_hash:
            raise ServiceError(409, "POLICY_GENERATION_CHANGED", "Policy changed after request creation; fresh approval is required.")
