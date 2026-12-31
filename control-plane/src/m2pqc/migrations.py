from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from importlib import resources
import os
import re
from typing import Any

from .errors import ServiceError

MIGRATION_LOCK_ID = 741852963
MIGRATION_NAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


@dataclass(frozen=True)
class Migration:
    version: str
    name: str
    sql: str
    sha256: str


def load_postgres_migrations() -> list[Migration]:
    root = resources.files("m2pqc").joinpath("migrations/postgresql")
    migrations: list[Migration] = []
    for item in sorted(root.iterdir(), key=lambda entry: entry.name):
        if not item.is_file() or item.name == "__init__.py":
            continue
        match = MIGRATION_NAME.fullmatch(item.name)
        if match is None:
            raise ServiceError(500, "MIGRATION_NAME_INVALID", "A PostgreSQL migration filename is invalid.")
        raw = item.read_bytes()
        migrations.append(Migration(match.group(1), match.group(2), raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()))
    if not migrations or len({item.version for item in migrations}) != len(migrations):
        raise ServiceError(500, "MIGRATION_SET_INVALID", "PostgreSQL migrations are missing or have duplicate versions.")
    return migrations


def _driver():
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise ServiceError(
            503, "POSTGRES_DRIVER_UNAVAILABLE",
            "PostgreSQL migrations require the optional psycopg 3 dependency.", retryable=True,
        ) from exc
    return psycopg, dict_row


def _connect(dsn: str):
    psycopg, dict_row = _driver()
    try:
        return psycopg.connect(dsn, row_factory=dict_row, autocommit=False, connect_timeout=5)
    except Exception as exc:
        raise ServiceError(503, "DATABASE_UNAVAILABLE", "PostgreSQL connection failed.", retryable=True) from exc


def _statements(script: str) -> list[str]:
    # Packaged migrations intentionally contain plain SQL only: no PL/pgSQL bodies,
    # transaction control, or semicolons inside literals/comments.
    statements = [statement.strip() for statement in script.split(";") if statement.strip()]
    if not statements:
        raise ServiceError(500, "MIGRATION_EMPTY", "A PostgreSQL migration contains no statements.")
    return statements


def _ensure_table(connection: Any) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )


def _verify_applied(row: Any, migration: Migration) -> None:
    if row is not None and (row["sha256"] != migration.sha256 or row["name"] != migration.name):
        raise ServiceError(
            409, "MIGRATION_CHECKSUM_MISMATCH",
            f"Applied PostgreSQL migration {migration.version} does not match the release artifact.",
        )


def apply_postgres_migrations(dsn: str) -> list[str]:
    applied_now: list[str] = []
    connection = _connect(dsn)
    try:
        for migration in load_postgres_migrations():
            try:
                connection.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK_ID,))
                _ensure_table(connection)
                row = connection.execute(
                    "SELECT version,name,sha256 FROM schema_migrations WHERE version=%s", (migration.version,),
                ).fetchone()
                _verify_applied(row, migration)
                if row is None:
                    for statement in _statements(migration.sql):
                        connection.execute(statement)
                    connection.execute(
                        "INSERT INTO schema_migrations(version,name,sha256) VALUES(%s,%s,%s)",
                        (migration.version, migration.name, migration.sha256),
                    )
                    applied_now.append(migration.version)
                connection.commit()
            except ServiceError:
                connection.rollback()
                raise
            except Exception as exc:
                connection.rollback()
                raise ServiceError(
                    503, "DATABASE_MIGRATION_FAILED",
                    f"PostgreSQL migration {migration.version} failed; the transaction was rolled back.", retryable=True,
                ) from exc
        return applied_now
    finally:
        connection.close()


def check_postgres_migrations(dsn: str) -> None:
    connection = _connect(dsn)
    try:
        try:
            exists = connection.execute("SELECT to_regclass('schema_migrations')").fetchone()
            if exists is None or exists["to_regclass"] is None:
                raise ServiceError(503, "DATABASE_MIGRATIONS_PENDING", "PostgreSQL schema migrations have not been applied.")
            for migration in load_postgres_migrations():
                row = connection.execute(
                    "SELECT version,name,sha256 FROM schema_migrations WHERE version=%s", (migration.version,),
                ).fetchone()
                if row is None:
                    raise ServiceError(503, "DATABASE_MIGRATIONS_PENDING", "A required PostgreSQL migration has not been applied.")
                _verify_applied(row, migration)
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "DATABASE_UNAVAILABLE", "PostgreSQL migration status could not be checked.", retryable=True) from exc
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply or verify packaged M2PQC PostgreSQL migrations")
    parser.add_argument("--check", action="store_true", help="Verify that all packaged migrations are current without changing the database")
    arguments = parser.parse_args()
    dsn = os.environ.get("M2PQC_DATABASE_DSN", "")
    if not dsn:
        raise SystemExit("M2PQC_DATABASE_DSN is required; inject it through the approved secret mechanism.")
    if arguments.check:
        check_postgres_migrations(dsn)
        print("PostgreSQL migrations are current and checksums match.")
    else:
        applied = apply_postgres_migrations(dsn)
        print("Applied PostgreSQL migrations: " + (", ".join(applied) if applied else "none"))


if __name__ == "__main__":
    main()
