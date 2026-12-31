from __future__ import annotations

import base64
import copy
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from m2pqc.errors import ServiceError
from m2pqc.models import Identity, canonical_json, sha256_digest
from m2pqc.service import RECEIPT_DOMAIN

from .helpers import Harness, policy_document


class SigningServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()

    def tearDown(self) -> None:
        self.h.close()

    def assert_error(self, code: str, callable_, *args):
        with self.assertRaises(ServiceError) as caught:
            callable_(*args)
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def test_complete_flow_recomputes_and_verifies_evidence(self):
        request = self.h.create()
        first = self.h.decide(self.h.approver1, request)
        self.assertEqual("pending-approval", first.state)
        second = self.h.decide(self.h.approver2, first)
        self.assertEqual("approved", second.state)
        completed = self.h.service.process(request.id)
        self.assertEqual("completed", completed.state, completed.failure_code)
        self.assertEqual(1, self.h.hsm.sign_operations["dev-artifact-signing"])
        receipt = self.h.service.receipt(self.h.requester, request.id)
        self.assertEqual("verified", receipt["verificationResult"])
        self.assertTrue(all(receipt["checks"].values()))
        self.assertEqual(request.request_hash, receipt["requestHash"])
        proof = json.loads((self.h.root / "evidence" / f"{request.id}.inclusion.json").read_text())
        checkpoint_id = receipt["transparencyCheckpointId"]
        self.assertEqual(f"test-log:{proof['treeSize']}", checkpoint_id)
        self.assertTrue(self.h.transparency.verify_inclusion(proof, self._checkpoint(checkpoint_id)["rootHash"]))
        self._verify_checkpoint(checkpoint_id)

    def test_idempotent_create_returns_original_and_rejects_different_body(self):
        body = self.h.body()
        key = self.h.key("same")
        first = self.h.service.create(self.h.requester, body, key)
        second = self.h.service.create(self.h.requester, copy.deepcopy(body), key)
        self.assertEqual(first.id, second.id)
        changed = copy.deepcopy(body)
        changed["metadata"]["test"] = "different"
        self.assert_error("IDEMPOTENCY_CONFLICT", self.h.service.create, self.h.requester, changed, key)

    def test_duplicate_approver_cannot_satisfy_dual_control(self):
        request = self.h.create()
        first = self.h.decide(self.h.approver1, request)
        body = {
            "expectedRequestHash": request.request_hash,
            "expectedVersion": first.version,
            "decision": "approve",
            "reason": "duplicate approver attempt",
        }
        self.assert_error(
            "DUPLICATE_APPROVER", self.h.service.decide, self.h.approver1,
            request.id, body, self.h.key("duplicate"), first.version,
        )
        self.assertEqual("pending-approval", self.h.service.get(self.h.requester, request.id).state)

    def test_domain_roles_are_enforced_for_request_approval_and_audit(self):
        requester = Identity.workload(
            "ci-without-role", "tenant-1", {"development"}, {"demo-project"}, roles=set(),
        )
        self.assert_error(
            "SIGNING_REQUESTER_ROLE_REQUIRED", self.h.service.create, requester, self.h.body(), self.h.key(),
        )
        request = self.h.create()
        approver = Identity.human(
            "human-without-role", "tenant-1", {"development"}, {"demo-project"}, roles=set(),
        )
        self.assert_error("SIGNING_APPROVER_ROLE_REQUIRED", self.h.decide, approver, request)
        reader = Identity.human(
            "approver-only", "tenant-1", {"development"}, {"demo-project"}, roles={"signing-approver"},
        )
        self.assert_error("AUDIT_READER_ROLE_REQUIRED", self.h.service.audit_events, reader)

    def test_workload_cannot_act_as_human_approver(self):
        request = self.h.create()
        self.assert_error("HUMAN_APPROVER_REQUIRED", self.h.decide, self.h.requester, request)

    def test_stale_version_and_wrong_hash_are_rejected(self):
        request = self.h.create()
        body = {
            "expectedRequestHash": request.request_hash,
            "expectedVersion": 99,
            "decision": "approve",
            "reason": "stale version",
        }
        self.assert_error("VERSION_BINDING_MISMATCH", self.h.service.decide, self.h.approver1, request.id, body, self.h.key(), request.version)
        body["expectedVersion"] = request.version
        body["expectedRequestHash"] = "0" * 64
        self.assert_error("REQUEST_HASH_MISMATCH", self.h.service.decide, self.h.approver1, request.id, body, self.h.key(), request.version)

    def test_cross_environment_project_and_tenant_are_denied(self):
        body = self.h.body()
        body["environment"] = "production"
        self.assert_error("ENVIRONMENT_DENIED", self.h.service.create, self.h.requester, body, self.h.key())
        body = self.h.body()
        body["project"] = "other-project"
        self.assert_error("SCOPE_DENIED", self.h.service.create, self.h.requester, body, self.h.key())
        request = self.h.create()
        outsider = Identity.human("outsider", "tenant-2", {"development"}, {"demo-project"})
        self.assert_error("RESOURCE_NOT_FOUND", self.h.service.get, outsider, request.id)
        wrong_project = Identity.human("other-project-user", "tenant-1", {"development"}, {"other-project"})
        self.assert_error("RESOURCE_NOT_FOUND", self.h.service.get, wrong_project, request.id)

    def test_algorithm_downgrade_and_development_profile_promotion_fail(self):
        body = self.h.body()
        body["algorithmProfile"] = "classical-fallback"
        self.assert_error("ALGORITHM_PROFILE_DENIED", self.h.service.create, self.h.requester, body, self.h.key())
        policy = policy_document()
        policy["environments"]["production"] = copy.deepcopy(policy["environments"]["development"])
        self.h.policy_path.write_text(json.dumps(policy))
        self.h.policy.reload()
        requester = Identity.workload("ci-prod", "tenant-1", {"production"}, {"demo-project"})
        body = self.h.body()
        body["environment"] = "production"
        self.assert_error("DEVELOPMENT_PROFILE_DENIED", self.h.service.create, requester, body, self.h.key())

    def test_artifact_substitution_aborts_before_key_use(self):
        request = self.h.approve(self.h.create())
        (self.h.artifacts / "artifact.bin").write_bytes(b"X" * len(b"test-firmware-image-v1"))
        failed = self.h.service.process(request.id)
        self.assertEqual("failed", failed.state)
        self.assertEqual("ARTIFACT_DIGEST_MISMATCH", failed.failure_code)
        self.assertNotIn("dev-artifact-signing", self.h.hsm.sign_operations)

    def test_provenance_signature_tampering_aborts_before_key_use(self):
        body = self.h.body()
        path = self.h.artifacts / "provenance.json"
        envelope = json.loads(path.read_text())
        envelope["statement"]["sourceRevision"] = "b" * 40
        raw = canonical_json(envelope)
        path.write_bytes(raw)
        body["provenance"]["digest"] = sha256_digest(raw)
        request = self.h.approve(self.h.service.create(self.h.requester, body, self.h.key()))
        failed = self.h.service.process(request.id)
        self.assertEqual("PROVENANCE_SIGNATURE_INVALID", failed.failure_code)
        self.assertNotIn("dev-artifact-signing", self.h.hsm.sign_operations)

    def test_provenance_reference_substitution_aborts_before_key_use(self):
        request = self.h.approve(self.h.create())
        path = self.h.artifacts / "provenance.json"
        envelope = json.loads(path.read_text())
        envelope["statement"]["sourceRevision"] = "b" * 40
        path.write_bytes(canonical_json(envelope))
        failed = self.h.service.process(request.id)
        self.assertEqual("PROVENANCE_DIGEST_MISMATCH", failed.failure_code)
        self.assertNotIn("dev-artifact-signing", self.h.hsm.sign_operations)

    def test_policy_change_after_approval_invalidates_workflow(self):
        request = self.h.approve(self.h.create())
        policy = policy_document()
        policy["bundleVersion"] = "test-v2"
        self.h.policy_path.write_text(json.dumps(policy))
        failed = self.h.service.process(request.id)
        self.assertEqual("POLICY_GENERATION_CHANGED", failed.failure_code)
        self.assertNotIn("dev-artifact-signing", self.h.hsm.sign_operations)

    def test_hsm_uncertainty_requires_reconciliation_and_no_retry(self):
        original = self.h.hsm.sign

        def uncertain(key_id, message, mechanism):
            if key_id == "dev-artifact-signing":
                raise RuntimeError("simulated HSM transport uncertainty")
            return original(key_id, message, mechanism)

        self.h.hsm.sign = uncertain
        request = self.h.approve(self.h.create())
        failed = self.h.service.process(request.id)
        self.assertEqual("SIGNING_RECONCILIATION_REQUIRED", failed.failure_code)
        again = self.h.service.process(request.id)
        self.assertEqual("failed", again.state)

    def test_invalid_signer_output_cannot_get_receipt(self):
        original = self.h.hsm.sign

        def invalid(key_id, message, mechanism):
            if key_id == "dev-artifact-signing":
                return b"invalid-signature"
            return original(key_id, message, mechanism)

        self.h.hsm.sign = invalid
        request = self.h.approve(self.h.create())
        failed = self.h.service.process(request.id)
        self.assertEqual("OUTPUT_SIGNATURE_INVALID", failed.failure_code)
        self.assert_error("RECEIPT_NOT_READY", self.h.service.receipt, self.h.requester, request.id)

    def test_source_traversal_and_oversize_fail_closed(self):
        body = self.h.body()
        body["artifact"]["sourceRef"] = "local://../outside.bin"
        request = self.h.approve(self.h.service.create(self.h.requester, body, self.h.key()))
        failed = self.h.service.process(request.id)
        self.assertEqual("ARTIFACT_SOURCE_DENIED", failed.failure_code)
        body = self.h.body()
        body["artifact"]["sizeBytes"] = 2 * 1024 * 1024
        self.assert_error("ARTIFACT_TOO_LARGE", self.h.service.create, self.h.requester, body, self.h.key())

    def test_cancellation_and_completed_state_are_terminal(self):
        request = self.h.create()
        cancelled = self.h.service.cancel(
            self.h.requester, request.id,
            {"expectedRequestHash": request.request_hash, "reason": "test cancellation"},
            self.h.key("cancel"), request.version,
        )
        self.assertEqual("cancelled", cancelled.state)
        completed = self.h.completed()
        self.assert_error(
            "CANCELLATION_REQUIRES_RECONCILIATION", self.h.service.cancel,
            self.h.requester, completed.id,
            {"expectedRequestHash": completed.request_hash, "reason": "late cancellation"},
            self.h.key("late"), completed.version,
        )

    def test_receipt_tampering_is_detected(self):
        request = self.h.completed()
        path = self.h.root / "evidence" / f"{request.id}.receipt.json"
        envelope = json.loads(path.read_text())
        envelope["receipt"]["evidenceFreshness"] = "stale"
        path.write_bytes(canonical_json(envelope))
        self.assert_error("RECEIPT_EVIDENCE_INVALID", self.h.service.receipt, self.h.requester, request.id)

    def test_inclusion_proof_tampering_is_detected(self):
        request = self.h.completed()
        receipt = self.h.service.receipt(self.h.requester, request.id)
        proof = json.loads((self.h.root / "evidence" / f"{request.id}.inclusion.json").read_text())
        proof["leafHash"] = "0" * 64
        checkpoint = self._checkpoint(receipt["transparencyCheckpointId"])
        self.assertFalse(self.h.transparency.verify_inclusion(proof, checkpoint["rootHash"]))

    def test_multiple_leaves_have_verifiable_proofs(self):
        first = self.h.completed()
        second = self.h.completed()
        for request in (first, second):
            receipt = self.h.service.receipt(self.h.requester, request.id)
            proof = json.loads((self.h.root / "evidence" / f"{request.id}.inclusion.json").read_text())
            checkpoint = self._checkpoint(receipt["transparencyCheckpointId"])
            self.assertTrue(self.h.transparency.verify_inclusion(proof, checkpoint["rootHash"]))

    def _checkpoint(self, checkpoint_id):
        import sqlite3
        tree_size = int(checkpoint_id.rsplit(":", 1)[1])
        with sqlite3.connect(self.h.root / "control-plane.db") as connection:
            row = connection.execute(
                "SELECT checkpoint_json FROM transparency_checkpoints WHERE log_id='test-log' AND tree_size=?",
                (tree_size,),
            ).fetchone()
        return json.loads(row[0])

    def _verify_checkpoint(self, checkpoint_id):
        checkpoint = self._checkpoint(checkpoint_id)
        public = serialization.load_pem_public_key(self.h.hsm.public_key("dev-transparency"))
        self.assertIsInstance(public, Ed25519PublicKey)
        public.verify(
            base64.b64decode(checkpoint["checkpointSignature"]),
            self.h.transparency.checkpoint_payload(checkpoint["treeSize"], checkpoint["rootHash"]),
        )


if __name__ == "__main__":
    unittest.main()
