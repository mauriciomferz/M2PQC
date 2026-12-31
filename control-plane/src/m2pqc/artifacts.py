from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import ServiceError
from .models import SigningInput, canonical_json, sha256_digest

PROVENANCE_DOMAIN = b"M2PQC-PROVENANCE-V1\0"


class LocalArtifactResolver:
    """Allowlisted local resolver with traversal, symlink, and size controls."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, reference: str) -> Path:
        if not reference.startswith("local://") or "\\" in reference or "\0" in reference:
            raise ServiceError(422, "ARTIFACT_SOURCE_DENIED", "Only local:// references in the configured resolver are allowed.")
        relative = reference.removeprefix("local://")
        candidate_part = Path(relative)
        if not relative or candidate_part.is_absolute() or ".." in candidate_part.parts:
            raise ServiceError(422, "ARTIFACT_SOURCE_DENIED", "Artifact source must remain inside the configured root.")
        candidate = (self.root / candidate_part).resolve()
        if not candidate.is_relative_to(self.root):
            raise ServiceError(422, "ARTIFACT_SOURCE_DENIED", "Artifact source escapes the configured root.")
        return candidate

    def read(self, reference: str, max_bytes: int) -> bytes:
        path = self._path(reference)
        try:
            with path.open("rb") as handle:
                data = handle.read(max_bytes + 1)
        except OSError as exc:
            raise ServiceError(422, "ARTIFACT_UNAVAILABLE", "Referenced content cannot be resolved.") from exc
        if len(data) > max_bytes:
            raise ServiceError(413, "ARTIFACT_TOO_LARGE", "Resolved content exceeds the policy size limit.")
        return data


class ProvenanceVerifier:
    def __init__(self, resolver: LocalArtifactResolver, builder_public_keys: dict[str, bytes]) -> None:
        self.resolver = resolver
        self.builder_public_keys = builder_public_keys

    def verify(self, request: SigningInput) -> dict[str, Any]:
        reference = request.provenance
        if reference.get("format") != "in-toto":
            raise ServiceError(422, "PROVENANCE_FORMAT_DENIED", "The development verifier supports only the declared in-toto-style test envelope.")
        raw = self.resolver.read(reference["uri"], 1024 * 1024)
        if sha256_digest(raw) != reference["digest"]:
            raise ServiceError(422, "PROVENANCE_DIGEST_MISMATCH", "Resolved provenance does not match its declared digest.")
        try:
            envelope = json.loads(raw)
            statement = envelope["statement"]
            signature = envelope["signature"]
            if not isinstance(statement, dict) or not isinstance(signature, str):
                raise ValueError("invalid envelope")
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            raise ServiceError(422, "PROVENANCE_INVALID", "Provenance envelope is malformed.") from exc
        import base64
        try:
            signature_bytes = base64.b64decode(signature, validate=True)
        except Exception as exc:
            raise ServiceError(422, "PROVENANCE_INVALID", "Provenance signature is not valid base64.") from exc
        builder = statement.get("builder")
        if builder not in self.builder_public_keys:
            raise ServiceError(422, "BUILDER_DENIED", "No trusted public key exists for this builder.")
        public = serialization.load_pem_public_key(self.builder_public_keys[builder])
        if not isinstance(public, Ed25519PublicKey):
            raise ServiceError(503, "PROVENANCE_PROVIDER_INVALID", "Development provenance key has the wrong type.")
        try:
            public.verify(signature_bytes, PROVENANCE_DOMAIN + canonical_json(statement))
        except InvalidSignature as exc:
            raise ServiceError(422, "PROVENANCE_SIGNATURE_INVALID", "Provenance signature verification failed.") from exc
        for field in ("sourceRevision", "buildDefinition", "expiresAt"):
            if not isinstance(statement.get(field), str) or not statement[field]:
                raise ServiceError(422, "PROVENANCE_INCOMPLETE", f"Provenance field {field} is required.")
        return statement


def verify_artifact(request: SigningInput, data: bytes) -> None:
    if len(data) != request.artifact["sizeBytes"]:
        raise ServiceError(422, "ARTIFACT_SIZE_MISMATCH", "Resolved artifact size differs from the approved request.")
    actual = hashlib.sha256(data).hexdigest()
    if actual != request.artifact["digest"]["value"]:
        raise ServiceError(422, "ARTIFACT_DIGEST_MISMATCH", "Resolved artifact digest differs from the approved request.")
