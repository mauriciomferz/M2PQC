from __future__ import annotations

import json
import unittest

from m2pqc.errors import ServiceError
from m2pqc.outbox import OutboxWorker

from .helpers import Harness, policy_document


class OutboxWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()

    def tearDown(self) -> None:
        self.h.close()

    def worker(self, service=None, **overrides) -> OutboxWorker:
        selected = service or self.h.service
        options = {"retry_delay_seconds": 0, "max_attempts": 3, **overrides}
        return OutboxWorker(
            selected.repository,
            {"signing.request.approved": lambda event: selected.process(event["aggregateId"])},
            **options,
        )

    def test_approval_atomically_enqueues_and_worker_completes(self):
        request = self.h.approve(self.h.create())
        events = self.h.repository.outbox_for_aggregate(request.id)
        self.assertEqual(1, len(events))
        self.assertEqual("pending", events[0]["state"])
        self.assertEqual(request.request_hash, events[0]["payload"]["requestHash"])
        self.assertNotIn("dev-artifact-signing", self.h.hsm.sign_operations)

        results = self.worker().run_once()
        self.assertEqual("completed", results[0]["state"])
        completed = self.h.service.get(self.h.requester, request.id)
        self.assertEqual("completed", completed.state, completed.failure_code)
        event = self.h.repository.outbox_for_aggregate(request.id)[0]
        self.assertEqual("completed", event["state"])
        self.assertEqual(1, event["attempts"])

    def test_new_service_instance_recovers_persisted_work(self):
        request = self.h.approve(self.h.create())
        restarted = self.h.restarted_service()
        results = self.worker(restarted, owner="restarted-worker").run_once()
        self.assertEqual("completed", results[0]["state"])
        recovered = restarted.get(self.h.requester, request.id)
        self.assertEqual("completed", recovered.state, recovered.failure_code)
        receipt = restarted.receipt(self.h.requester, request.id)
        self.assertEqual(request.request_hash, receipt["requestHash"])

    def test_expired_lease_is_recovered_exactly_once(self):
        request = self.h.approve(self.h.create())
        crashed = self.h.repository.lease_outbox("crashed-worker", lease_seconds=-1)
        self.assertEqual(1, len(crashed))
        self.assertEqual("in_progress", crashed[0]["state"])

        results = self.worker(owner="recovery-worker").run_once()
        self.assertEqual("completed", results[0]["state"])
        self.assertEqual(1, self.h.hsm.sign_operations["dev-artifact-signing"])
        self.assertFalse(self.h.repository.complete_outbox(crashed[0]["eventId"], "crashed-worker"))
        self.assertEqual("completed", self.h.service.process(request.id).state)
        self.assertEqual(1, self.h.hsm.sign_operations["dev-artifact-signing"])

    def test_active_lease_excludes_competing_worker(self):
        request = self.h.approve(self.h.create())
        claimed = self.h.repository.lease_outbox("owner-1", lease_seconds=60)
        self.assertEqual(1, len(claimed))
        self.assertEqual([], self.h.repository.lease_outbox("owner-2", lease_seconds=60))
        self.assertFalse(self.h.repository.complete_outbox(claimed[0]["eventId"], "owner-2"))
        self.assertEqual(1, self.h.repository.outbox_for_aggregate(request.id)[0]["attempts"])

    def test_transient_failure_retries_then_completes(self):
        request = self.h.approve(self.h.create())
        calls = {"count": 0}

        def flaky(event):
            calls["count"] += 1
            if calls["count"] == 1:
                raise ServiceError(503, "TRANSIENT_TEST_FAILURE", "retry expected", retryable=True)

        worker = OutboxWorker(
            self.h.repository, {"signing.request.approved": flaky},
            retry_delay_seconds=0, max_attempts=3,
        )
        first = worker.run_once()
        self.assertEqual("pending", first[0]["state"])
        second = worker.run_once()
        self.assertEqual("completed", second[0]["state"])
        event = self.h.repository.outbox_for_aggregate(request.id)[0]
        self.assertEqual(2, event["attempts"])
        self.assertEqual("approved", self.h.service.get(self.h.requester, request.id).state)

    def test_nonretryable_and_exhausted_events_become_dead(self):
        first = self.h.approve(self.h.create())

        def invalid(event):
            raise ServiceError(422, "PERMANENT_TEST_FAILURE", "do not retry")

        nonretryable = OutboxWorker(
            self.h.repository, {"signing.request.approved": invalid},
            retry_delay_seconds=0, max_attempts=5,
        )
        result = nonretryable.run_once()
        self.assertEqual("dead", result[0]["state"])
        self.assertEqual([], nonretryable.run_once())
        self.assertEqual(1, self.h.repository.outbox_for_aggregate(first.id)[0]["attempts"])

        second = self.h.approve(self.h.create())

        def broken(event):
            raise RuntimeError("details must not leak into outbox")

        exhausted = OutboxWorker(
            self.h.repository, {"signing.request.approved": broken},
            retry_delay_seconds=0, max_attempts=2,
        )
        self.assertEqual("pending", exhausted.run_once()[0]["state"])
        self.assertEqual("dead", exhausted.run_once()[0]["state"])
        event = self.h.repository.outbox_for_aggregate(second.id)[0]
        self.assertEqual(2, event["attempts"])
        self.assertEqual("OUTBOX_HANDLER_FAILED", event["lastError"])
        self.assertNotIn("details must not leak", str(event))

    def test_rejected_request_never_enqueues_signing(self):
        request = self.h.create()
        rejected = self.h.decide(self.h.approver1, request, decision="reject")
        self.assertEqual("rejected", rejected.state)
        self.assertEqual([], self.h.repository.outbox_for_aggregate(request.id))

    def test_outbox_failure_rolls_back_approval(self):
        policy = policy_document()
        policy["environments"]["development"]["requiredApprovals"] = 1
        self.h.policy_path.write_text(json.dumps(policy))
        self.h.policy.reload()
        request = self.h.create()
        original = self.h.repository._enqueue_approved_tx

        def fail_enqueue(connection, approved_request):
            raise RuntimeError("simulated outbox insertion failure")

        self.h.repository._enqueue_approved_tx = fail_enqueue
        with self.assertRaises(RuntimeError):
            self.h.decide(self.h.approver1, request)
        self.h.repository._enqueue_approved_tx = original
        current = self.h.service.get(self.h.requester, request.id)
        self.assertEqual("pending-approval", current.state)
        self.assertEqual(0, current.approval_count)
        self.assertEqual(1, current.version)
        self.assertEqual([], self.h.repository.outbox_for_aggregate(request.id))

    def test_hsm_uncertainty_is_not_retried_by_worker(self):
        original = self.h.hsm.sign

        def uncertain(key_id, message, mechanism):
            if key_id == "dev-artifact-signing":
                raise RuntimeError("simulated uncertain transport")
            return original(key_id, message, mechanism)

        self.h.hsm.sign = uncertain
        request = self.h.approve(self.h.create())
        worker = self.worker()
        self.assertEqual("completed", worker.run_once()[0]["state"])
        failed = self.h.service.get(self.h.requester, request.id)
        self.assertEqual("SIGNING_RECONCILIATION_REQUIRED", failed.failure_code)
        event = self.h.repository.outbox_for_aggregate(request.id)[0]
        self.assertEqual("completed", event["state"])
        self.assertEqual(1, event["attempts"])
        self.assertEqual([], worker.run_once())


if __name__ == "__main__":
    unittest.main()
