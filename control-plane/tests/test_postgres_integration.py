from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import importlib.util
import os
import unittest
import uuid

from m2pqc.errors import ServiceError
from m2pqc.certificate_service import CertificateService
from m2pqc.migrations import apply_postgres_migrations, check_postgres_migrations
from m2pqc.models import Identity
from m2pqc.postgres import PostgresRepository
from m2pqc.postgres_transparency import PostgresTransparencyLog
from m2pqc.token_repository import TokenRecord, token_digest
from m2pqc.x509_ops import CertificateAuthority, create_development_ca

from .helpers import Harness, certificate_body

TEST_DSN = os.environ.get("M2PQC_TEST_POSTGRES_DSN", "")
ALLOW_TEST_DATABASE = os.environ.get("M2PQC_TEST_POSTGRES_ALLOW") == "YES"
RUN_INTEGRATION = bool(TEST_DSN) and ALLOW_TEST_DATABASE and importlib.util.find_spec("psycopg") is not None


@unittest.skipUnless(
    RUN_INTEGRATION,
    "Set M2PQC_TEST_POSTGRES_DSN, M2PQC_TEST_POSTGRES_ALLOW=YES, and install psycopg; uses an isolated disposable schema.",
)
class PostgresLiveIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo

        self.psycopg = psycopg
        self.schema = f"m2pqc_test_{uuid.uuid4().hex}"
        self.admin = psycopg.connect(TEST_DSN, autocommit=True, connect_timeout=5)
        self.admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
        self.dsn = make_conninfo(TEST_DSN, options=f"-csearch_path={self.schema}")
        apply_postgres_migrations(self.dsn)
        check_postgres_migrations(self.dsn)
        self.h = Harness()
        self.repository = PostgresRepository(self.dsn)
        self.h.repository = self.repository
        self.h.service.repository = self.repository
        self.h.audit.repository = self.repository
        self.h.service.audit = None
        self.certificate_requester = Identity.workload(
            "pg-certificate-ci", "tenant-1", {"development"}, {"demo-project"}, roles={"certificate-requester"},
        )
        self.certificate_approvers = [
            Identity.human(
                f"pg-certificate-human-{index}", "tenant-1", {"development"}, {"demo-project"},
                roles={"certificate-approver"},
            ) for index in (1, 2)
        ]
        identities = {
            item.actor_id: item for item in [self.certificate_requester, *self.certificate_approvers]
        }
        authority = CertificateAuthority(
            "dev-ca", "Ed25519", create_development_ca(self.h.hsm, "dev-ca", "PostgreSQL certificate test CA"),
        )
        self.certificate_service = CertificateService(
            self.repository, self.h.policy, self.h.hsm, {"development-ca": authority},
            self.h.root / "certificate-evidence", identities.__getitem__, None,
        )

    def tearDown(self) -> None:
        from psycopg import sql

        if hasattr(self, "h"):
            self.h.close()
        if hasattr(self, "admin"):
            self.admin.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
            self.admin.close()

    def test_migrations_are_idempotent_and_drift_is_detected(self):
        self.assertEqual([], apply_postgres_migrations(self.dsn))
        check_postgres_migrations(self.dsn)
        with self.admin.cursor() as cursor:
            cursor.execute(
                f'UPDATE "{self.schema}".schema_migrations SET sha256=%s WHERE version=%s',
                ("0" * 64, "0001"),
            )
        with self.assertRaises(ServiceError) as caught:
            check_postgres_migrations(self.dsn)
        self.assertEqual("MIGRATION_CHECKSUM_MISMATCH", caught.exception.code)
        with self.assertRaises(ServiceError) as caught:
            apply_postgres_migrations(self.dsn)
        self.assertEqual("MIGRATION_CHECKSUM_MISMATCH", caught.exception.code)

    def test_concurrent_idempotent_create_has_one_relational_effect(self):
        body = self.h.body()
        key = f"pg-create-{uuid.uuid4().hex}"
        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(
                lambda _: self.h.service.create(self.h.requester, copy.deepcopy(body), key), range(8),
            ))
        self.assertEqual(1, len({request.id for request in results}))
        events = self.repository.audit_for_aggregate(results[0].id)
        self.assertEqual(1, len(events))
        with self.repository.connect() as connection:
            count = connection.execute("SELECT COUNT(*) AS count FROM idempotency").fetchone()["count"]
        self.assertEqual(1, count)

        changed = copy.deepcopy(body)
        changed["metadata"]["test"] = "changed-under-same-key"
        with self.assertRaises(ServiceError) as caught:
            self.h.service.create(self.h.requester, changed, key)
        self.assertEqual("IDEMPOTENCY_CONFLICT", caught.exception.code)

    def test_concurrent_approvals_preserve_versions_and_dual_control(self):
        request = self.h.create()

        def decide(approver):
            body = {
                "expectedRequestHash": request.request_hash,
                "expectedVersion": request.version,
                "decision": "approve",
                "reason": "concurrent PostgreSQL approval test",
            }
            try:
                return self.h.service.decide(
                    approver, request.id, body, f"pg-decision-{uuid.uuid4().hex}", request.version,
                )
            except ServiceError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(decide, (self.h.approver1, self.h.approver2)))
        self.assertEqual(1, sum(not isinstance(result, ServiceError) for result in results))
        errors = [result for result in results if isinstance(result, ServiceError)]
        self.assertEqual(["VERSION_CONFLICT"], [error.code for error in errors])

        current = self.repository.get(request.id, self.h.approver2)
        approved = self.h.decide(self.h.approver2, current)
        self.assertEqual("approved", approved.state)
        self.assertEqual(2, approved.approval_count)
        self.assertEqual(1, len(self.repository.outbox_for_aggregate(request.id)))

    def test_approval_outbox_and_audit_roll_back_atomically(self):
        request = self.h.create()
        request = self.h.decide(self.h.approver1, request)
        original = self.repository._enqueue_approved_tx

        def interrupted(*args):
            raise RuntimeError("simulated PostgreSQL outbox failure")

        self.repository._enqueue_approved_tx = interrupted
        try:
            with self.assertRaises(RuntimeError):
                self.h.decide(self.h.approver2, request)
        finally:
            self.repository._enqueue_approved_tx = original
        current = self.repository.get(request.id, self.h.requester)
        self.assertEqual("pending-approval", current.state)
        self.assertEqual(1, current.approval_count)
        self.assertEqual([], self.repository.outbox_for_aggregate(request.id))
        self.assertEqual(2, len(self.repository.audit_for_aggregate(request.id)))
        with self.repository.connect() as connection:
            count = connection.execute("SELECT COUNT(*) AS count FROM approvals").fetchone()["count"]
        self.assertEqual(1, count)

    def test_competing_workers_claim_one_outbox_event(self):
        request = self.h.approve(self.h.create())
        with ThreadPoolExecutor(max_workers=2) as executor:
            claims = list(executor.map(
                lambda owner: self.repository.lease_outbox(owner, limit=10, lease_seconds=30),
                ("pg-worker-a", "pg-worker-b"),
            ))
        flattened = [event for batch in claims for event in batch]
        self.assertEqual(1, len(flattened))
        self.assertEqual(request.id, flattened[0]["aggregateId"])
        self.assertEqual(1, flattened[0]["attempts"])

    def test_postgres_transparency_serializes_concurrent_appends(self):
        log = PostgresTransparencyLog(self.dsn, "postgres-live-log", required_witnesses=0)
        signer = lambda payload: self.h.hsm.sign("dev-transparency", payload, "Ed25519")

        def append(index):
            return log.append({"eventId": f"pg-event-{index}", "index": index}, signer)

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(append, range(8)))
        self.assertEqual(8, len({result["leafHash"] for result in results}))
        self.assertEqual(8, log.latest_checkpoint()["treeSize"])
        original_size = log.latest_checkpoint()["treeSize"]
        append(0)
        self.assertEqual(original_size, log.latest_checkpoint()["treeSize"])
        for size in range(1, original_size + 1):
            old = log.checkpoint_at_size(size)
            latest = log.latest_checkpoint()
            proof = log.consistency_proof(size, original_size)
            self.assertTrue(log.verify_consistency(proof, old["rootHash"], latest["rootHash"]))

    def test_certificate_idempotency_approval_locking_and_crl_sequence(self):
        body, _ = certificate_body()
        key = f"pg-certificate-create-{uuid.uuid4().hex}"
        with ThreadPoolExecutor(max_workers=8) as executor:
            created = list(executor.map(
                lambda _: self.certificate_service.create(
                    self.certificate_requester, copy.deepcopy(body), key,
                ), range(8),
            ))
        self.assertEqual(1, len({request.id for request in created}))
        request = created[0]
        self.assertEqual(1, len(self.repository.audit_for_aggregate(request.id)))

        def decide(approver):
            try:
                return self.certificate_service.decide(approver, request.id, {
                    "expectedRequestHash": request.request_hash, "expectedVersion": request.version,
                    "decision": "approve", "reason": "PostgreSQL certificate concurrency test",
                }, f"pg-certificate-decision-{uuid.uuid4().hex}", request.version)
            except ServiceError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as executor:
            decisions = list(executor.map(decide, self.certificate_approvers))
        self.assertEqual(1, sum(not isinstance(result, ServiceError) for result in decisions))
        self.assertEqual(
            ["VERSION_CONFLICT"],
            [result.code for result in decisions if isinstance(result, ServiceError)],
        )
        with ThreadPoolExecutor(max_workers=8) as executor:
            numbers = list(executor.map(
                lambda _: self.repository.certificate_reserve_crl_number("development-ca"), range(8),
            ))
        self.assertEqual(list(range(1, 9)), sorted(numbers))

    def test_token_consumption_is_atomic_and_tenant_scoped(self):
        raw = "m2pqc1.test-only-never-persisted"
        record = TokenRecord(
            jti=f"m2pqc-{uuid.uuid4().hex}", token_sha256=token_digest(raw), key_id="m2pqc-hybrid-test",
            tenant_id="tenant-1", subject="pg-token-ci", issuer="https://tokens.example.invalid",
            audience="payments-api", issued_at=1_800_000_000, not_before=1_800_000_000,
            expires_at=1_800_000_300, state="active", version=1, created_at=1_800_000_000,
        )
        self.repository.register_token(record, actor_kind="workload")

        def consume(_):
            try:
                return self.repository.consume_token(
                    record.token_sha256, "tenant-1", actor_id="pg-token-verifier",
                    actor_kind="workload", now=1_800_000_001,
                )
            except ServiceError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(consume, range(8)))
        self.assertEqual(1, sum(not isinstance(result, ServiceError) for result in results))
        self.assertEqual(
            ["TOKEN_REPLAYED"] * 7,
            [result.code for result in results if isinstance(result, ServiceError)],
        )
        with self.assertRaises(ServiceError) as caught:
            self.repository.token_by_digest(record.token_sha256, "tenant-2")
        self.assertEqual("TOKEN_NOT_FOUND", caught.exception.code)
        with self.repository.connect() as connection:
            row = connection.execute("SELECT * FROM pqc_tokens").fetchone()
        self.assertNotIn(raw, str(row))

    def test_complete_signing_flow_uses_postgres_repository(self):
        self.h.service.audit = self.h.audit
        request = self.h.completed()
        self.assertEqual("completed", request.state, request.failure_code)
        receipt = self.h.service.receipt(self.h.requester, request.id)
        self.assertEqual("verified", receipt["verificationResult"])
        events = self.repository.audit_for_aggregate(request.id)
        self.assertGreaterEqual(len(events), 12)
        self.assertTrue(all(event["state"] == "published" for event in events))
        self.assertEqual(1, len(self.repository.outbox_for_aggregate(request.id)))


if __name__ == "__main__":
    unittest.main()
