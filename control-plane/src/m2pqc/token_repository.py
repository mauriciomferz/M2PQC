from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
from typing import Any

from .errors import ServiceError


TOKEN_STATES = {"active", "consumed", "revoked"}
TOKEN_DIGEST = re.compile(r"^[a-f0-9]{64}$")
TOKEN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$")

TOKEN_RELATIONAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS pqc_tokens (
    jti TEXT PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    key_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    not_before INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    consumed_at INTEGER,
    consumed_by TEXT,
    revoked_at INTEGER,
    revoked_by TEXT,
    revocation_reason TEXT
);
CREATE INDEX IF NOT EXISTS pqc_token_tenant_state
    ON pqc_tokens(tenant_id, state, expires_at);
"""


def token_digest(token: str) -> str:
    import hashlib

    if not isinstance(token, str) or not token.isascii():
        raise ServiceError(422, "TOKEN_INVALID", "The hybrid token is invalid.")
    return hashlib.sha256(b"M2PQC-TOKEN-DIGEST-V1\x00" + token.encode("ascii")).hexdigest()


def _rfc3339(value: int) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class TokenRecord:
    jti: str
    token_sha256: str
    key_id: str
    tenant_id: str
    subject: str
    issuer: str
    audience: str
    issued_at: int
    not_before: int
    expires_at: int
    state: str
    version: int
    created_at: int
    consumed_at: int | None = None
    consumed_by: str | None = None
    revoked_at: int | None = None
    revoked_by: str | None = None
    revocation_reason: str | None = None

    @classmethod
    def from_row(cls, row: Any) -> "TokenRecord":
        try:
            record = cls(**{name: row[name] for name in cls.__dataclass_fields__})
        except (KeyError, TypeError, ValueError) as exc:
            raise ServiceError(503, "TOKEN_STATE_INVALID", "Persisted token lifecycle state is invalid.") from exc
        if (
            not TOKEN_ID.fullmatch(record.jti)
            or not TOKEN_DIGEST.fullmatch(record.token_sha256)
            or record.state not in TOKEN_STATES
            or isinstance(record.version, bool)
            or not isinstance(record.version, int)
            or record.version < 1
            or not record.issued_at <= record.not_before < record.expires_at
            or any(not isinstance(getattr(record, name), str) or not getattr(record, name)
                   for name in ("key_id", "tenant_id", "subject", "issuer", "audience"))
        ):
            raise ServiceError(503, "TOKEN_STATE_INVALID", "Persisted token lifecycle state is invalid.")
        if record.state == "consumed" and (record.consumed_at is None or not record.consumed_by):
            raise ServiceError(503, "TOKEN_STATE_INVALID", "Consumed token lifecycle evidence is incomplete.")
        if record.state == "revoked" and (
            record.revoked_at is None or not record.revoked_by or not record.revocation_reason
        ):
            raise ServiceError(503, "TOKEN_STATE_INVALID", "Revoked token lifecycle evidence is incomplete.")
        return record

    def to_dict(self, *, now: int | None = None) -> dict[str, Any]:
        effective_state = self.state
        if effective_state == "active" and now is not None:
            if now >= self.expires_at:
                effective_state = "expired"
            elif now < self.not_before:
                effective_state = "not-yet-valid"
        result: dict[str, Any] = {
            "jti": self.jti,
            "keyId": self.key_id,
            "subject": self.subject,
            "issuer": self.issuer,
            "audience": self.audience,
            "issuedAt": _rfc3339(self.issued_at),
            "notBefore": _rfc3339(self.not_before),
            "expiresAt": _rfc3339(self.expires_at),
            "state": effective_state,
            "version": self.version,
            "mode": "hybrid",
        }
        if self.consumed_at is not None:
            result["consumedAt"] = _rfc3339(self.consumed_at)
        if self.revoked_at is not None:
            result["revokedAt"] = _rfc3339(self.revoked_at)
            result["revocationReason"] = self.revocation_reason
        return result


class TokenRepositoryMixin:
    """Portable SQLite/PostgreSQL token lifecycle operations.

    Implementations provide transaction(), connect(), _execute(), and
    _is_integrity_error(). Raw bearer tokens are never accepted or persisted here.
    """

    @staticmethod
    def _token_not_found() -> ServiceError:
        return ServiceError(404, "TOKEN_NOT_FOUND", "The token was not found in this tenant.")

    @staticmethod
    def _token_state_error(record: TokenRecord) -> ServiceError:
        if record.state == "consumed":
            return ServiceError(
                409, "TOKEN_REPLAYED", "The token has already been consumed; introspect it for reconciliation.",
                current_state=record.state, current_version=record.version,
            )
        if record.state == "revoked":
            return ServiceError(
                409, "TOKEN_REVOKED", "The token has been revoked.",
                current_state=record.state, current_version=record.version,
            )
        return ServiceError(503, "TOKEN_STATE_INVALID", "Persisted token lifecycle state is invalid.")

    def _token_by_digest_tx(self, connection: Any, digest: str, tenant_id: str) -> TokenRecord:
        row = self._execute(
            connection,
            "SELECT * FROM pqc_tokens WHERE token_sha256=? AND tenant_id=?",
            (digest, tenant_id),
        ).fetchone()
        if row is None:
            raise self._token_not_found()
        return TokenRecord.from_row(row)

    def _token_by_jti_tx(self, connection: Any, jti: str, tenant_id: str) -> TokenRecord:
        row = self._execute(
            connection,
            "SELECT * FROM pqc_tokens WHERE jti=? AND tenant_id=?",
            (jti, tenant_id),
        ).fetchone()
        if row is None:
            raise self._token_not_found()
        return TokenRecord.from_row(row)

    def _enqueue_token_audit_tx(
        self, connection: Any, action: str, record: TokenRecord,
        actor_id: str, actor_kind: str,
    ) -> None:
        import uuid

        timestamp = _rfc3339(record.created_at)
        if action == "token.consumed" and record.consumed_at is not None:
            timestamp = _rfc3339(record.consumed_at)
        elif action == "token.revoked" and record.revoked_at is not None:
            timestamp = _rfc3339(record.revoked_at)
        event_id = f"aud_{uuid.uuid4().hex}"
        event = {
            "id": event_id,
            "occurredAt": timestamp,
            "eventType": action,
            "action": action,
            "outcome": "success",
            "actor": {"type": actor_kind, "id": actor_id},
            "resource": {"type": "pqc-token", "id": record.jti},
            "requestId": record.jti,
            "tenantId": record.tenant_id,
            "details": {
                "state": record.state,
                "version": record.version,
                "keyId": record.key_id,
                "subject": record.subject,
                "issuer": record.issuer,
                "audience": record.audience,
            },
        }
        self._execute(
            connection,
            "INSERT INTO audit_queue "
            "(event_id,tenant_id,aggregate_id,event_type,outcome,project,environment,payload_json,state,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                event_id, record.tenant_id, record.jti, action, "success", None, None,
                json.dumps(event, sort_keys=True, separators=(",", ":")), "pending", timestamp,
            ),
        )

    def register_token(self, record: TokenRecord, *, actor_kind: str) -> TokenRecord:
        if record.state != "active" or record.version != 1:
            raise ValueError("new token records must be active version 1")
        try:
            with self.transaction() as connection:
                self._execute(
                    connection,
                    "INSERT INTO pqc_tokens "
                    "(jti,token_sha256,key_id,tenant_id,subject,issuer,audience,issued_at,not_before,expires_at,"
                    "state,version,created_at,consumed_at,consumed_by,revoked_at,revoked_by,revocation_reason) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        record.jti, record.token_sha256, record.key_id, record.tenant_id, record.subject,
                        record.issuer, record.audience, record.issued_at, record.not_before, record.expires_at,
                        record.state, record.version, record.created_at, record.consumed_at, record.consumed_by,
                        record.revoked_at, record.revoked_by, record.revocation_reason,
                    ),
                )
                self._enqueue_token_audit_tx(connection, "token.issued", record, record.subject, actor_kind)
                return record
        except Exception as exc:
            if self._is_integrity_error(exc):
                raise ServiceError(
                    409, "TOKEN_ALREADY_REGISTERED", "The token identifier or digest is already registered; issue a new token.",
                ) from exc
            raise

    def token_by_digest(self, digest: str, tenant_id: str, *, now: int | None = None) -> TokenRecord:
        with self.connect() as connection:
            return self._token_by_digest_tx(connection, digest, tenant_id)

    def token_by_jti(self, jti: str, tenant_id: str) -> TokenRecord:
        with self.connect() as connection:
            return self._token_by_jti_tx(connection, jti, tenant_id)

    def consume_token(
        self, digest: str, tenant_id: str, *, actor_id: str, actor_kind: str, now: int,
    ) -> TokenRecord:
        with self.transaction() as connection:
            record = self._token_by_digest_tx(connection, digest, tenant_id)
            if record.state != "active":
                raise self._token_state_error(record)
            cursor = self._execute(
                connection,
                "UPDATE pqc_tokens SET state='consumed',version=version+1,consumed_at=?,consumed_by=? "
                "WHERE token_sha256=? AND tenant_id=? AND state='active'",
                (now, actor_id, digest, tenant_id),
            )
            if cursor.rowcount != 1:
                current = self._token_by_digest_tx(connection, digest, tenant_id)
                raise self._token_state_error(current)
            consumed = self._token_by_digest_tx(connection, digest, tenant_id)
            self._enqueue_token_audit_tx(connection, "token.consumed", consumed, actor_id, actor_kind)
            return consumed

    def revoke_token(
        self, jti: str, tenant_id: str, *, expected_version: int,
        actor_id: str, actor_kind: str, reason: str, now: int,
    ) -> TokenRecord:
        with self.transaction() as connection:
            record = self._token_by_jti_tx(connection, jti, tenant_id)
            if record.version != expected_version:
                raise ServiceError(
                    412, "VERSION_CONFLICT", "The expected token version is stale; introspect the token before revocation.",
                    current_state=record.state, current_version=record.version,
                )
            if record.state != "active":
                raise self._token_state_error(record)
            cursor = self._execute(
                connection,
                "UPDATE pqc_tokens SET state='revoked',version=version+1,revoked_at=?,revoked_by=?,"
                "revocation_reason=? WHERE jti=? AND tenant_id=? AND state='active' AND version=?",
                (now, actor_id, reason, jti, tenant_id, expected_version),
            )
            if cursor.rowcount != 1:
                current = self._token_by_jti_tx(connection, jti, tenant_id)
                if current.version != expected_version:
                    raise ServiceError(
                        412, "VERSION_CONFLICT", "The expected token version is stale; introspect the token before revocation.",
                        current_state=current.state, current_version=current.version,
                    )
                raise self._token_state_error(current)
            revoked = self._token_by_jti_tx(connection, jti, tenant_id)
            self._enqueue_token_audit_tx(connection, "token.revoked", revoked, actor_id, actor_kind)
            return revoked
