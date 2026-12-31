from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import uuid
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .artifacts import LocalArtifactResolver, ProvenanceVerifier, verify_artifact
from .audit import AuditPublisher
from .errors import ServiceError
from .evidence import EvidenceStore, LocalEvidenceStore
from .hsm import HSM
from .models import Identity, SigningInput, SigningRequest, canonical_json, sha256_digest, utc_now
from .policy import PolicyEngine
from .repository import SQLiteRepository, TERMINAL_STATES
from .transparency import MerkleTransparencyLog
from .verification import IndependentVerifier, signing_message

RECEIPT_DOMAIN = b"M2PQC-RECEIPT-V1\0"


class SigningService:
    def __init__(
        self,
        repository: SQLiteRepository,
        policy: PolicyEngine,
        hsm: HSM,
        resolver: LocalArtifactResolver,
        provenance: ProvenanceVerifier,
        verifier: IndependentVerifier,
        transparency: MerkleTransparencyLog,
        evidence: EvidenceStore | Path,
        identity_lookup: Callable[[str], Identity],
        audit: AuditPublisher | None = None,
        receipt_key_id: str = "dev-receipt",
        receipt_mechanism: str = "Ed25519",
        development_mode: bool = True,
    ) -> None:
        self.repository = repository
        self.policy = policy
        self.hsm = hsm
        self.resolver = resolver
        self.provenance = provenance
        self.verifier = verifier
        self.transparency = transparency
        self.evidence = evidence if isinstance(evidence, EvidenceStore) else LocalEvidenceStore(evidence)
        self.identity_lookup = identity_lookup
        self.audit = audit
        self.receipt_key_id = receipt_key_id
        self.receipt_mechanism = receipt_mechanism
        self.development_mode = development_mode

    def _drain_audit(self) -> None:
        if self.audit is not None:
            self.audit.publish_all()

    def _fail(self, request_id: str, requester: Identity, code: str) -> SigningRequest:
        failed = self.repository.fail(request_id, requester, code)
        if self.audit is not None:
            try:
                self.audit.publish_all()
            except ServiceError:
                # The failed request is terminal and its audit event remains durable
                # in the queue for recovery; do not hide the original failure code.
                pass
        return failed

    def create(self, identity: Identity, body: dict[str, Any], idempotency_key: str) -> SigningRequest:
        request_input = SigningInput.from_dict(body)
        self.policy.authorize_create(identity, request_input)
        timestamp = utc_now()
        request = SigningRequest(
            id=f"sgn_{uuid.uuid4().hex}",
            version=1,
            request_hash=request_input.request_hash(),
            requester_id=identity.actor_id,
            tenant_id=identity.tenant_id,
            input=request_input,
            state="pending-approval",
            policy_bundle_hash=self.policy.bundle_hash,
            approval_count=0,
            created_at=timestamp,
            updated_at=timestamp,
        )
        created = self.repository.create(request, identity, idempotency_key, request.request_hash)
        self._drain_audit()
        return created

    def get(self, identity: Identity, request_id: str) -> SigningRequest:
        return self.repository.get(request_id, identity)

    def decide(
        self, identity: Identity, request_id: str, body: dict[str, Any], idempotency_key: str,
        if_match_version: int,
    ) -> SigningRequest:
        request = self.repository.get(request_id, identity)
        self.policy.assert_unchanged(request.policy_bundle_hash)
        required = self.policy.environment(request.input.environment)["requiredApprovals"]
        allow_self = self.policy.environment(request.input.environment).get("allowSelfApproval", False)
        try:
            expected_hash = body["expectedRequestHash"]
            expected_version = body["expectedVersion"]
            decision = body["decision"]
            reason = body["reason"]
        except KeyError as exc:
            raise ServiceError(400, "MISSING_FIELD", f"Missing required field: {exc.args[0]}.") from exc
        if expected_version != if_match_version:
            raise ServiceError(400, "VERSION_BINDING_MISMATCH", "expectedVersion and If-Match must identify the same version.")
        decision_hash = hashlib.sha256(canonical_json({
            "requestId": request_id, "expectedRequestHash": expected_hash,
            "expectedVersion": expected_version, "decision": decision, "reason": reason,
        })).hexdigest()
        decided = self.repository.decide(
            request_id, identity, expected_hash, expected_version, decision, reason,
            required, allow_self, idempotency_key, decision_hash,
        )
        self._drain_audit()
        return decided

    def cancel(
        self, identity: Identity, request_id: str, body: dict[str, Any], idempotency_key: str,
        if_match_version: int,
    ) -> SigningRequest:
        try:
            expected_hash = body["expectedRequestHash"]
            reason = body["reason"]
        except KeyError as exc:
            raise ServiceError(400, "MISSING_FIELD", f"Missing required field: {exc.args[0]}.") from exc
        cancellation_hash = hashlib.sha256(canonical_json({
            "requestId": request_id, "expectedRequestHash": expected_hash,
            "expectedVersion": if_match_version, "reason": reason,
        })).hexdigest()
        cancelled = self.repository.cancel(
            request_id, identity, expected_hash, if_match_version, reason,
            idempotency_key, cancellation_hash,
        )
        self._drain_audit()
        return cancelled

    def process(self, request_id: str) -> SigningRequest:
        """Run the local workflow synchronously with durable transitions.

        Production replaces this invocation with durable distributed workers and an
        outbox. HSM uncertainty is never retried automatically.
        """
        # This internal lookup is never used by a client endpoint. The original
        # requester is then reconstructed for policy and tenant-bound mutations.
        request = self.repository.get_for_workflow(request_id)
        if request.state in TERMINAL_STATES:
            self._drain_audit()
            return request
        requester = self.identity_lookup(request.requester_id)
        try:
            if request.state != "approved":
                raise ServiceError(409, "INVALID_STATE", "Only an approved request can enter the signing workflow.",
                                   current_state=request.state, current_version=request.version)
            self.policy.assert_unchanged(request.policy_bundle_hash)
            environment = self.policy.authorize_create(requester, request.input)
            request = self.repository.transition(request_id, requester, request.version, "queued")
            request = self.repository.transition(request_id, requester, request.version, "fetching")
            artifact = self.resolver.read(request.input.artifact["sourceRef"], environment["maxArtifactBytes"])
            verify_artifact(request.input, artifact)
            request = self.repository.transition(request_id, requester, request.version, "verifying-provenance")
            statement = self.provenance.verify(request.input)
            self.policy.validate_provenance(request.input, statement)
            request = self.repository.transition(request_id, requester, request.version, "signing")
            profile = self.policy.profile(request.input.algorithm_profile)
            try:
                signature = self.hsm.sign(profile["keyId"], signing_message(request), profile["mechanism"])
            except ServiceError:
                raise
            except Exception as exc:
                raise ServiceError(
                    503, "SIGNING_RECONCILIATION_REQUIRED",
                    "Signing outcome is uncertain; manual reconciliation is required before any retry.",
                    retryable=False,
                ) from exc
            signature_ref = self._write_bytes(f"{request.id}.signature.raw", signature)
            request = self.repository.attach_signature(request_id, requester, request.version, signature_ref)
            independently_read = self.resolver.read(request.input.artifact["sourceRef"], environment["maxArtifactBytes"])
            checks = self.verifier.verify(request, independently_read, signature)
            if self.audit is None:
                raise ServiceError(503, "AUDIT_PIPELINE_REQUIRED", "Witnessed audit publication is required before receipt creation.")
            audit_id = self.repository.enqueue_request_audit(
                request, "signing.output.verified",
                {"type": "service", "id": "local-independent-verifier" if self.development_mode else "remote-independent-verifier"},
                details={
                    "artifactDigest": request.input.artifact["digest"],
                    "signatureDigest": sha256_digest(signature),
                    "checks": checks,
                },
            )
            published = self.audit.publish_until(audit_id)
            checkpoint = published["checkpoint"]
            leaf_hash = published["leafHash"]
            proof = self.transparency.inclusion_proof(leaf_hash, checkpoint["treeSize"])
            if not self.transparency.verify_inclusion(proof, checkpoint["rootHash"]):
                raise ServiceError(503, "TRANSPARENCY_PROOF_INVALID", "Generated inclusion proof failed independent verification.")
            proof_ref = self._write_json(f"{request.id}.inclusion.json", proof)
            checks["transparency"] = True
            receipt_id = f"rcp_{uuid.uuid4().hex}"
            receipt_ref = f"evidence://{request.id}.receipt.json"
            limitations = (
                [
                    "Development Ed25519 profile; not PQC or HSM-backed.",
                    "Local verifier separation is procedural, not a production trust boundary.",
                    f"Development checkpoint witness threshold: {self.transparency.required_witnesses}; witnesses use separate local keys/state, not independent organizations.",
                ]
                if self.development_mode else [
                    "Verification runs in a separately deployed mTLS service; operational independence and artifact-source isolation remain environment qualification gates.",
                    "Transparency proves logged evidence, not artifact safety or key trust on its own.",
                ]
            )
            receipt = {
                "id": receipt_id,
                "requestId": request.id,
                "requestHash": request.request_hash,
                "artifactDigest": request.input.artifact["digest"],
                "signatureDigest": sha256_digest(signature),
                "algorithmProfile": request.input.algorithm_profile,
                "policyBundleHash": request.policy_bundle_hash,
                "keyId": profile["keyId"],
                "verificationResult": "verified",
                "checks": checks,
                "validatedAt": utc_now(),
                "evidenceFreshness": "fresh",
                "transparencyCheckpointId": checkpoint["id"],
                "inclusionProofRef": proof_ref,
                "receiptRef": receipt_ref,
                "limitations": limitations,
            }
            envelope = {
                "receipt": receipt,
                "signature": __import__("base64").b64encode(
                    self.hsm.sign(self.receipt_key_id, RECEIPT_DOMAIN + canonical_json(receipt), self.receipt_mechanism)
                ).decode("ascii"),
            }
            self._write_json(f"{request.id}.receipt.json", envelope)
            request = self.repository.complete(request_id, requester, request.version, receipt_ref)
            self._drain_audit()
            return request
        except ServiceError as exc:
            return self._fail(request_id, requester, exc.code)
        except Exception:
            return self._fail(request_id, requester, "INTERNAL_WORKFLOW_FAILURE")

    def audit_events(
        self, identity: Identity, *, limit: int = 50, offset: int = 0,
        event_type: str | None = None, outcome: str | None = None,
        resource_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if identity.kind != "human" or "audit-reader" not in identity.roles:
            raise ServiceError(403, "AUDIT_READER_ROLE_REQUIRED", "Audit search requires an authorized human identity.")
        return self.repository.list_published_audit(
            identity.tenant_id, limit, offset, event_type, outcome, resource_id, identity.projects,
        )

    def checkpoint(self, identity: Identity, checkpoint_id: str) -> dict[str, Any]:
        # Checkpoints contain hashes and signatures, not event payloads or tenant data.
        return self.transparency.checkpoint(checkpoint_id)

    def latest_checkpoint(self, identity: Identity) -> dict[str, Any]:
        return self.transparency.latest_checkpoint()

    def consistency_proof(self, identity: Identity, from_checkpoint_id: str, to_checkpoint_id: str) -> dict[str, Any]:
        from_checkpoint = self.transparency.checkpoint(from_checkpoint_id)
        to_checkpoint = self.transparency.checkpoint(to_checkpoint_id)
        proof = self.transparency.consistency_proof(from_checkpoint["treeSize"], to_checkpoint["treeSize"])
        if not self.transparency.verify_consistency(proof, from_checkpoint["rootHash"], to_checkpoint["rootHash"]):
            raise ServiceError(503, "TRANSPARENCY_PROOF_INVALID", "Consistency proof does not match its checkpoints.")
        return proof

    def inclusion_proof(self, identity: Identity, leaf_hash: str, checkpoint_id: str) -> dict[str, Any]:
        checkpoint = self.transparency.checkpoint(checkpoint_id)
        proof = self.transparency.inclusion_proof(leaf_hash, checkpoint["treeSize"])
        if not self.transparency.verify_inclusion(proof, checkpoint["rootHash"]):
            raise ServiceError(503, "TRANSPARENCY_PROOF_INVALID", "Inclusion proof does not match its checkpoint.")
        return proof

    def receipt(self, identity: Identity, request_id: str) -> dict[str, Any]:
        request = self.repository.get(request_id, identity)
        if request.state != "completed" or not request.receipt_ref:
            raise ServiceError(409, "RECEIPT_NOT_READY", "Receipt requires a completed, independently verified request.",
                               current_state=request.state, current_version=request.version)
        try:
            envelope = json.loads(self.evidence.get(f"{request.id}.receipt.json").decode("utf-8"))
            receipt = envelope["receipt"]
            import base64
            signature = base64.b64decode(envelope["signature"], validate=True)
            public = serialization.load_pem_public_key(self.hsm.public_key(self.receipt_key_id))
            message = RECEIPT_DOMAIN + canonical_json(receipt)
            if self.receipt_mechanism == "Ed25519" and isinstance(public, Ed25519PublicKey):
                public.verify(signature, message)
            elif self.receipt_mechanism == "RSA-SHA256" and isinstance(public, rsa.RSAPublicKey):
                public.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            elif self.receipt_mechanism == "ECDSA-SHA256" and isinstance(public, ec.EllipticCurvePublicKey):
                public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            else:
                raise ValueError("unsupported receipt verification profile")
            if receipt["requestHash"] != request.request_hash:
                raise ValueError("request binding mismatch")
            return receipt
        except (OSError, ValueError, KeyError, InvalidSignature, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "RECEIPT_EVIDENCE_INVALID", "Receipt evidence is unavailable or fails verification.") from exc

    def _write_bytes(self, name: str, data: bytes) -> str:
        return self.evidence.put(name, data)

    def _write_json(self, name: str, value: dict[str, Any]) -> str:
        return self._write_bytes(name, canonical_json(value))
