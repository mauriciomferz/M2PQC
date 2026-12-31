from __future__ import annotations

import importlib.util
import unittest

from m2pqc.errors import ServiceError
from m2pqc.migrations import load_postgres_migrations
from m2pqc.models import Identity
from m2pqc.postgres import PostgresRepository


class _FakeConnection:
    def __init__(self) -> None:
        self.calls = []

    def execute(self, sql, parameters):
        self.calls.append((sql, parameters))
        return self


class PostgresContractTests(unittest.TestCase):
    def test_qmark_translation_and_advisory_lock_contract(self):
        repository = PostgresRepository.__new__(PostgresRepository)
        connection = _FakeConnection()
        repository._execute(connection, "SELECT * FROM signing_requests WHERE id=?", ("sgn_test",))
        self.assertEqual("SELECT * FROM signing_requests WHERE id=%s", connection.calls[0][0])
        identity = Identity.workload("ci", "tenant", {"development"}, {"project"})
        repository._lock_idempotency(connection, identity, "create", "key-with-16-characters")
        self.assertIn("pg_advisory_xact_lock", connection.calls[1][0])
        self.assertEqual(("ci\0create\0key-with-16-characters",), connection.calls[1][1])

    def test_packaged_migrations_are_deterministic_and_checksummed(self):
        migrations = load_postgres_migrations()
        self.assertEqual(["0001", "0002", "0003", "0004"], [migration.version for migration in migrations])
        self.assertEqual(64, len(migrations[0].sha256))
        self.assertEqual(migrations[0].sha256, load_postgres_migrations()[0].sha256)
        for table in ("signing_requests", "approvals", "idempotency", "outbox_events", "audit_queue"):
            self.assertIn(f"CREATE TABLE {table}", migrations[0].sql)
        for table in ("transparency_leaves", "transparency_checkpoints"):
            self.assertIn(f"CREATE TABLE {table}", migrations[1].sql)
        for table in (
            "certificate_requests", "certificate_approvals", "certificate_revocations",
            "certificate_crl_state", "certificate_crl_publications",
        ):
            self.assertIn(f"CREATE TABLE {table}", migrations[2].sql)
        self.assertIn("CREATE TABLE pqc_tokens", migrations[3].sql)
        self.assertIn("token_sha256 TEXT NOT NULL UNIQUE", migrations[3].sql)
        self.assertNotIn("token TEXT", migrations[3].sql)

    @unittest.skipIf(importlib.util.find_spec("psycopg") is not None, "Only tests missing-driver behavior")
    def test_missing_driver_fails_closed(self):
        repository = PostgresRepository("postgresql://127.0.0.1:1/unreachable")
        with self.assertRaises(ServiceError) as caught:
            with repository.connect():
                pass
        self.assertEqual("POSTGRES_DRIVER_UNAVAILABLE", caught.exception.code)


if __name__ == "__main__":
    unittest.main()
