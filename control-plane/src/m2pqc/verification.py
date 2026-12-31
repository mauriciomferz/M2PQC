from __future__ import annotations

from typing import Any

from .artifacts import ProvenanceVerifier, verify_artifact
from .errors import ServiceError
from .models import SigningRequest, canonical_json
from .policy import PolicyEngine
from .signature_crypto import verify_public_signature

SIGNING_DOMAIN = b"M2PQC-SIGNING-V1\0"


def signing_message(request: SigningRequest) -> bytes:
    return SIGNING_DOMAIN + canonical_json({
        "requestHash": request.request_hash,
        "artifactDigest": request.input.artifact["digest"],
        "provenanceDigest": request.input.provenance["digest"],
        "environment": request.input.environment,
        "project": request.input.project,
        "purpose": request.input.purpose,
        "algorithmProfile": request.input.algorithm_profile,
        "policyBundleHash": request.policy_bundle_hash,
    })


class IndependentVerifier:
    """Development verification path with public keys only and no signing capability."""

    def __init__(
        self,
        artifact_public_key: bytes,
        provenance: ProvenanceVerifier,
        policy: PolicyEngine,
    ) -> None:
        self.artifact_public_key = artifact_public_key
        self.provenance = provenance
        self.policy = policy

    def verify(self, request: SigningRequest, artifact: bytes, signature: bytes) -> dict[str, bool]:
        verify_artifact(request.input, artifact)
        statement = self.provenance.verify(request.input)
        self.policy.validate_provenance(request.input, statement)
        verify_public_signature(
            self.artifact_public_key, self.policy.profile(request.input.algorithm_profile)["mechanism"],
            signing_message(request), signature,
        )
        return {
            "artifactDigest": True,
            "signature": True,
            "requestBinding": True,
            "provenance": True,
            "policy": True,
            "transparency": False,
        }
