from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from .certificate_models import CertificateRequest
from .errors import ServiceError
from .models import Identity, SigningRequest
from .repository import SQLiteRepository


class PostgresRepository(SQLiteRepository):
    """PostgreSQL adapter using psycopg 3, row locks, and idempotency advisory locks.

    This adapter requires the packaged, checksummed migrations to be applied by a
    separate identity before startup. It never performs implicit production DDL.
    """

    def __init__(self, dsn: str) -> None:
        if not dsn:
            raise ServiceError(503, "DATABASE_NOT_CONFIGURED", "A PostgreSQL DSN is required.")
        self.dsn = dsn

    @contextmanager
    def connect(self) -> Iterator[Any]:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise ServiceError(
                503, "POSTGRES_DRIVER_UNAVAILABLE",
                "PostgreSQL support requires the optional psycopg 3 dependency.",
                retryable=True,
            ) from exc
        try:
            connection = psycopg.connect(
                self.dsn, row_factory=dict_row, autocommit=False, connect_timeout=5,
            )
        except Exception as exc:
            raise ServiceError(
                503, "DATABASE_UNAVAILABLE", "PostgreSQL connection failed.", retryable=True,
            ) from exc
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        with self.connect() as connection:
            try:
                yield connection
            except Exception:
                connection.rollback()
                raise
            else:
                connection.commit()

    def _execute(self, connection: Any, sql: str, parameters: tuple[Any, ...] = ()) -> Any:
        # All internal SQL uses qmark placeholders and contains no literal question marks.
        return connection.execute(sql.replace("?", "%s"), parameters)

    def _is_integrity_error(self, error: Exception) -> bool:
        try:
            import psycopg
        except ImportError:
            return False
        return isinstance(error, psycopg.IntegrityError)

    def _lock_idempotency(self, connection: Any, identity: Identity, operation: str, key: str) -> None:
        lock_material = f"{identity.actor_id}\0{operation}\0{key}"
        self._execute(
            connection,
            "SELECT pg_advisory_xact_lock(hashtext(?)::bigint)",
            (lock_material,),
        )

    def _get_tx(self, connection: Any, request_id: str, tenant_id: str) -> SigningRequest:
        row = self._execute(
            connection,
            "SELECT * FROM signing_requests WHERE id=? AND tenant_id=? FOR UPDATE",
            (request_id, tenant_id),
        ).fetchone()
        if row is None:
            raise ServiceError(404, "RESOURCE_NOT_FOUND", "Signing request was not found.")
        return self._deserialize(row)

    def _certificate_tx(self, connection: Any, request_id: str, tenant_id: str) -> CertificateRequest:
        row = self._execute(
            connection,
            "SELECT * FROM certificate_requests WHERE id=? AND tenant_id=? FOR UPDATE",
            (request_id, tenant_id),
        ).fetchone()
        if row is None:
            raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate request was not found.")
        return self._deserialize_certificate(row)
