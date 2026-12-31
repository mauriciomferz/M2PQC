from __future__ import annotations

import base64
import json
import sqlite3
import unittest

from m2pqc.errors import ServiceError
from m2pqc.models import Identity
from m2pqc.transparency import MerkleTransparencyLog
from m2pqc.witness import DevelopmentWitness, verify_witness_record

from .helpers import Harness


class AuditWitnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()

    def tearDown(self) -> None:
        self.h.close()

    def assert_error(self, code: str, callable_, *args):
        with self.assertRaises(ServiceError) as caught:
            callable_(*args)
        self.assertEqual(code, caught.exception.code)
        return caught.exception

    def test_complete_lifecycle_is_witnessed_with_unique_leaves(self):
        request = self.h.completed()
        events = self.h.repository.audit_for_aggregate(request.id)
        self.assertGreaterEqual(len(events), 12)
        self.assertTrue(all(event["state"] == "published" for event in events))
        self.assertEqual(len(events), len({event["eventId"] for event in events}))
        self.assertEqual(len(events), len({event["leafHash"] for event in events}))
        self.assertEqual(len(events), len({event["checkpointId"] for event in events}))

        for event in events:
            checkpoint = self.h.transparency.checkpoint(event["checkpointId"])
            self.assertEqual(2, checkpoint["witnessThreshold"])
            self.assertEqual(2, len(checkpoint["witnesses"]))
            self.assertGreaterEqual(checkpoint["treeSize"], 1)
            for record in checkpoint["witnesses"]:
                witness = next(item for item in self.h.witnesses if item.witness_id == record["witnessId"])
                self.assertTrue(verify_witness_record(record, checkpoint, witness.public_key()))

    def test_receipt_is_anchored_to_published_output_verification(self):
        request = self.h.completed()
        receipt = self.h.service.receipt(self.h.requester, request.id)
        verified = self.h.repository.published_audit_for_aggregate(request.id, "signing.output.verified")
        self.assertIsNotNone(verified)
        assert verified is not None
        self.assertEqual(verified["checkpointId"], receipt["transparencyCheckpointId"])
        checkpoint = self.h.transparency.checkpoint(receipt["transparencyCheckpointId"])
        self.assertEqual(2, len(checkpoint["witnesses"]))
        for record in checkpoint["witnesses"]:
            witness = next(item for item in self.h.witnesses if item.witness_id == record["witnessId"])
            self.assertTrue(verify_witness_record(record, checkpoint, witness.public_key()))
        proof = self.h.transparency.inclusion_proof(verified["leafHash"], checkpoint["treeSize"])
        self.assertTrue(self.h.transparency.verify_inclusion(proof, checkpoint["rootHash"]))

    def test_audit_scope_filters_and_workload_denial(self):
        request = self.h.completed()
        visible = self.h.service.audit_events(self.h.approver1, resource_id=request.id)
        self.assertGreater(len(visible), 0)
        self.assertTrue(all(event["requestId"] == request.id for event in visible))
        self.assertTrue(all("tenantId" not in event for event in visible))

        verified = self.h.service.audit_events(
            self.h.approver1, event_type="signing.output.verified", outcome="success",
        )
        self.assertEqual(1, len(verified))
        self.assertEqual(request.id, verified[0]["requestId"])
        self.assertEqual([], self.h.service.audit_events(self.h.approver1, outcome="failed"))
        self.assertEqual([], self.h.service.audit_events(
            Identity.human("other-tenant", "tenant-2", {"development"}, {"demo-project"}),
        ))
        self.assertEqual([], self.h.service.audit_events(
            Identity.human("other-project", "tenant-1", {"development"}, {"other-project"}),
        ))
        self.assert_error("AUDIT_READER_ROLE_REQUIRED", self.h.service.audit_events, self.h.requester)

    def test_crash_before_publication_mark_recovers_without_duplicate_leaf(self):
        self.h.service.audit = None
        request = self.h.create()
        pending = self.h.repository.audit_for_aggregate(request.id)
        self.assertEqual(1, len(pending))
        event_id = pending[0]["eventId"]
        original_mark = self.h.repository.mark_audit_published

        def interrupted(*args):
            raise ServiceError(503, "SIMULATED_PUBLICATION_CRASH", "Simulated crash after witnessing.")

        self.h.repository.mark_audit_published = interrupted
        self.assert_error("SIMULATED_PUBLICATION_CRASH", self.h.audit.publish_all)
        checkpoint = self.h.transparency.latest_checkpoint()
        self.assertEqual(1, checkpoint["treeSize"])
        self.assertEqual(2, len(checkpoint["witnesses"]))
        self.assertEqual("pending", self.h.repository.get_audit(event_id)["state"])

        self.h.repository.mark_audit_published = original_mark
        published = self.h.audit.publish_all()
        self.assertEqual(1, len(published))
        self.assertEqual(event_id, published[0]["eventId"])
        self.assertEqual("published", published[0]["state"])
        self.assertEqual(checkpoint["id"], published[0]["checkpointId"])
        self.assertEqual(1, self.h.transparency.latest_checkpoint()["treeSize"])
        self.assertEqual([], self.h.repository.pending_audit())

    def test_witness_outage_blocks_publication_then_recovers_idempotently(self):
        self.h.service.audit = None
        request = self.h.create()
        event_id = self.h.repository.audit_for_aggregate(request.id)[0]["eventId"]
        original = self.h.witnesses[1].witness

        def unavailable(*args):
            raise ServiceError(503, "WITNESS_UNAVAILABLE", "Simulated witness outage.")

        self.h.witnesses[1].witness = unavailable
        self.assert_error("WITNESS_UNAVAILABLE", self.h.audit.publish_all)
        self.assertEqual("pending", self.h.repository.get_audit(event_id)["state"])
        checkpoint = self.h.transparency.latest_checkpoint()
        self.assertEqual(1, checkpoint["treeSize"])
        self.assertEqual(1, len(checkpoint["witnesses"]))
        self.assertLess(len(checkpoint["witnesses"]), checkpoint["witnessThreshold"])

        self.h.witnesses[1].witness = original
        published = self.h.audit.publish_all()
        self.assertEqual(1, len(published))
        self.assertEqual(2, len(published[0]["checkpoint"]["witnesses"]))
        self.assertEqual(1, self.h.transparency.latest_checkpoint()["treeSize"])
        self.assertEqual([], self.h.repository.pending_audit())

    def test_witness_rejects_same_size_fork(self):
        signer = lambda payload: self.h.hsm.sign("dev-transparency", payload, "Ed25519")
        left = MerkleTransparencyLog(self.h.root / "fork-left.db", "shared-fork-log")
        right = MerkleTransparencyLog(self.h.root / "fork-right.db", "shared-fork-log")
        witness = DevelopmentWitness(
            "fork-witness", self.h.root / "fork-witness.json", self.h.hsm.public_key("dev-transparency"),
        )
        left_checkpoint = left.append({"event": "left"}, signer)["checkpoint"]
        right_checkpoint = right.append({"event": "right"}, signer)["checkpoint"]
        witness.witness(left, left_checkpoint["id"])
        self.assert_error("TRANSPARENCY_FORK_DETECTED", witness.witness, right, right_checkpoint["id"])

    def test_witness_rejects_rewritten_previously_witnessed_prefix(self):
        signer = lambda payload: self.h.hsm.sign("dev-transparency", payload, "Ed25519")
        original = MerkleTransparencyLog(self.h.root / "prefix-original.db", "shared-prefix-log")
        rewritten = MerkleTransparencyLog(self.h.root / "prefix-rewritten.db", "shared-prefix-log")
        witness = DevelopmentWitness(
            "prefix-witness", self.h.root / "prefix-witness.json", self.h.hsm.public_key("dev-transparency"),
        )
        first = original.append({"event": "original-first"}, signer)["checkpoint"]
        witness.witness(original, first["id"])
        second = original.append({"event": "original-second"}, signer)["checkpoint"]
        witness.witness(original, second["id"])

        rewritten.append({"event": "attacker-first"}, signer)
        rewritten.append({"event": "attacker-second"}, signer)
        conflicting = rewritten.append({"event": "attacker-third"}, signer)["checkpoint"]
        self.assertEqual(3, conflicting["treeSize"])
        self.assert_error("TRANSPARENCY_FORK_DETECTED", witness.witness, rewritten, conflicting["id"])

    def test_tampered_witness_state_and_checkpoint_signature_are_rejected(self):
        self.h.service.audit = None
        self.h.create()
        self.h.audit.publish_all()
        state_path = self.h.witnesses[0].state_path
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["record"]["signature"] = base64.b64encode(b"0" * 64).decode("ascii")
        state_path.write_text(json.dumps(state), encoding="utf-8")
        self.h.create()
        self.assert_error("WITNESS_STATE_INVALID", self.h.audit.publish_all)

        other = Harness()
        try:
            other.service.audit = None
            other.create()
            pending = other.repository.pending_audit()[0]
            logged = other.transparency.append(
                pending["event"],
                lambda payload: other.hsm.sign("dev-transparency", payload, "Ed25519"),
            )
            checkpoint = logged["checkpoint"]
            checkpoint["checkpointSignature"] = base64.b64encode(b"0" * 64).decode("ascii")
            with sqlite3.connect(other.root / "control-plane.db") as connection:
                connection.execute(
                    "UPDATE transparency_checkpoints SET checkpoint_json=? WHERE log_id=? AND tree_size=?",
                    (json.dumps(checkpoint), checkpoint["logId"], checkpoint["treeSize"]),
                )
            self.assert_error("CHECKPOINT_SIGNATURE_INVALID", other.audit.publish_all)
        finally:
            other.close()


if __name__ == "__main__":
    unittest.main()
