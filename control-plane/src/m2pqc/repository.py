from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator
import uuid

from .certificate_repository import CERTIFICATE_RELATIONAL_SCHEMA, CertificateRepositoryMixin
from .errors import ServiceError
from .models import Identity, SigningRequest, canonical_json, utc_now
from .token_repository import TOKEN_RELATIONAL_SCHEMA, TokenRepositoryMixin

TERMINAL_STATES = {"completed", "rejected", "cancelled", "expired", "failed"}
TRANSITIONS = {
    "pending-approval": {"approved", "rejected", "cancelled", "expired", "failed"},
    "approved": {"queued", "cancelled", "expired", "failed"},
    "queued": {"fetching", "cancelled", "failed"},
    "fetching": {"verifying-provenance", "cancelled", "failed"},
    "verifying-provenance": {"signing", "cancelled", "failed"},
    "signing": {"verifying", "failed"},
    "verifying": {"completed", "failed"},
}

RELATIONAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS signing_requests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL,
    request_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS signing_request_scope
    ON signing_requests(tenant_id, requester_id);
CREATE TABLE IF NOT EXISTS approvals (
    request_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    request_version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(request_id, actor_id)
);
CREATE TABLE IF NOT EXISTS idempotency (
    actor_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    key TEXT NOT NULL,
    canonical_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(actor_id, operation, key)
);
CREATE TABLE IF NOT EXISTS outbox_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    available_at TEXT NOT NULL,
    lease_owner TEXT,
    lease_expires_at TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    last_error TEXT,
    UNIQUE(aggregate_id, event_type)
);
CREATE INDEX IF NOT EXISTS outbox_claim
    ON outbox_events(state, available_at, lease_expires_at);
CREATE INDEX IF NOT EXISTS outbox_aggregate
    ON outbox_events(aggregate_id, event_type);
CREATE TABLE IF NOT EXISTS audit_queue (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    aggregate_id TEXT,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    project TEXT,
    environment TEXT,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    published_at TEXT,
    leaf_hash TEXT,
    checkpoint_id TEXT
);
CREATE INDEX IF NOT EXISTS audit_pending
    ON audit_queue(state, created_at, event_id);
CREATE INDEX IF NOT EXISTS audit_scope
    ON audit_queue(tenant_id, created_at, event_id);
""" + CERTIFICATE_RELATIONAL_SCHEMA + TOKEN_RELATIONAL_SCHEMA


class SQLiteRepository(CertificateRepositoryMixin, TokenRepositoryMixin):
    """SQLite development persistence with serializable write transactions.

    The repository interface and optimistic versions are intended to survive a
    PostgreSQL adapter migration; SQLite is not represented as production HA.
    """

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript("PRAGMA journal_mode=WAL;" + RELATIONAL_SCHEMA)

    def _is_integrity_error(self, error: Exception) -> bool:
        return isinstance(error, sqlite3.IntegrityError)

    def _lock_idempotency(self, connection: Any, identity: Identity, operation: str, key: str) -> None:
        return None

    def _execute(self, connection: Any, sql: str, parameters: tuple[Any, ...] = ()) -> Any:
        return connection.execute(sql, parameters)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database_path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        self._execute(connection, "PRAGMA foreign_keys=ON")
        self._execute(connection, "PRAGMA busy_timeout=5000")
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self.connect() as connection:
            self._execute(connection, "BEGIN IMMEDIATE")
            try:
                yield connection
            except Exception:
                connection.rollback()
                raise
            else:
                connection.commit()

    @staticmethod
    def _serialize(request: SigningRequest) -> str:
        payload = request.to_dict()
        payload["requesterId"] = request.requester_id
        payload["tenantId"] = request.tenant_id
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _deserialize(row: sqlite3.Row) -> SigningRequest:
        return SigningRequest.from_dict(json.loads(row["payload_json"]))

    def _get_snapshot(self, connection: sqlite3.Connection, request_id: str, tenant_id: str) -> SigningRequest:
        row = self._execute(
            connection, "SELECT * FROM signing_requests WHERE id=? AND tenant_id=?",
            (request_id, tenant_id),
        ).fetchone()
        if row is None:
            raise ServiceError(404, "RESOURCE_NOT_FOUND", "Signing request was not found.")
        return self._deserialize(row)

    def _get_tx(self, connection: sqlite3.Connection, request_id: str, tenant_id: str) -> SigningRequest:
        return self._get_snapshot(connection, request_id, tenant_id)

    def get(self, request_id: str, identity: Identity) -> SigningRequest:
        with self.connect() as connection:
            request = self._get_snapshot(connection, request_id, identity.tenant_id)
        if identity.kind == "human":
            if (
                request.input.environment not in identity.environments
                or request.input.project not in identity.projects
            ):
                raise ServiceError(404, "RESOURCE_NOT_FOUND", "Signing request was not found.")
        elif identity.kind != "service" and request.requester_id != identity.actor_id:
            raise ServiceError(404, "RESOURCE_NOT_FOUND", "Signing request was not found.")
        return request

    def get_for_workflow(self, request_id: str) -> SigningRequest:
        """Internal workflow lookup; never exposed as a client authorization path."""
        with self.connect() as connection:
            row = self._execute(connection, "SELECT * FROM signing_requests WHERE id=?", (request_id,)).fetchone()
            if row is None:
                raise ServiceError(404, "RESOURCE_NOT_FOUND", "Signing request was not found.")
            return self._deserialize(row)

    def _idempotent_response(
        self, connection: sqlite3.Connection, identity: Identity, operation: str, key: str, canonical_hash: str
    ) -> dict[str, Any] | None:
        if not isinstance(key, str) or not 16 <= len(key) <= 128:
            raise ServiceError(400, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key must contain 16 to 128 characters.")
        row = self._execute(connection, 
            "SELECT * FROM idempotency WHERE actor_id=? AND operation=? AND key=?",
            (identity.actor_id, operation, key),
        ).fetchone()
        if row is None:
            return None
        if row["canonical_hash"] != canonical_hash:
            raise ServiceError(409, "IDEMPOTENCY_CONFLICT", "Idempotency key was already used with a different request.")
        return json.loads(row["response_json"])

    def _save_idempotent(
        self, connection: sqlite3.Connection, identity: Identity, operation: str, key: str,
        canonical_hash: str, response: dict[str, Any]
    ) -> None:
        self._execute(connection, 
            "INSERT INTO idempotency VALUES (?,?,?,?,?,?)",
            (identity.actor_id, operation, key, canonical_hash,
             json.dumps(response, sort_keys=True, separators=(",", ":")), utc_now()),
        )

    def _enqueue_audit_request_tx(
        self, connection: Any, action: str, request: SigningRequest,
        actor: Identity | dict[str, str], outcome: str = "success",
        details: dict[str, Any] | None = None,
    ) -> str:
        if isinstance(actor, Identity):
            actor_value = {"type": actor.kind, "id": actor.actor_id}
        else:
            actor_value = actor
        event_id = f"aud_{uuid.uuid4().hex}"
        event = {
            "id": event_id,
            "occurredAt": utc_now(),
            "eventType": action,
            "action": action,
            "outcome": outcome,
            "actor": actor_value,
            "resource": {"type": "signing-request", "id": request.id},
            "requestId": request.id,
            "requestHash": request.request_hash,
            "policyBundleHash": request.policy_bundle_hash,
            "tenantId": request.tenant_id,
            "details": {
                "state": request.state, "version": request.version,
                "project": request.input.project, "environment": request.input.environment,
                **(details or {}),
            },
        }
        self._execute(
            connection,
            "INSERT INTO audit_queue "
            "(event_id,tenant_id,aggregate_id,event_type,outcome,project,environment,payload_json,state,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                event_id, request.tenant_id, request.id, action, outcome,
                request.input.project, request.input.environment,
                json.dumps(event, sort_keys=True, separators=(",", ":")),
                "pending", event["occurredAt"],
            ),
        )
        return event_id

    def enqueue_request_audit(
        self, request: SigningRequest, action: str, actor: Identity | dict[str, str],
        outcome: str = "success", details: dict[str, Any] | None = None,
    ) -> str:
        with self.transaction() as connection:
            return self._enqueue_audit_request_tx(connection, action, request, actor, outcome, details)

    def enqueue_security_audit(
        self, identity: Identity | None, action: str, outcome: str, code: str,
        correlation_id: str, method: str, route: str, resource_id: str | None = None,
        resource_type: str = "signing-request",
    ) -> str:
        """Persist a redacted API security outcome without request bodies or credentials."""
        if outcome not in {"denied", "failed"}:
            raise ValueError("security audit outcome must be denied or failed")
        tenant_id = identity.tenant_id if identity is not None else "_unauthenticated"
        actor = (
            {"type": identity.kind, "id": identity.actor_id}
            if identity is not None else {"type": "system", "id": "anonymous"}
        )
        event_id = f"aud_{uuid.uuid4().hex}"
        timestamp = utc_now()
        resource = (
            {"type": resource_type, "id": resource_id}
            if resource_id else {"type": "api-operation", "id": correlation_id}
        )
        event = {
            "id": event_id, "occurredAt": timestamp,
            "eventType": action, "action": action, "outcome": outcome,
            "actor": actor, "resource": resource, "requestId": correlation_id,
            "tenantId": tenant_id,
            "details": {
                "reasonCode": code[:64], "method": method[:8], "route": route[:160],
            },
        }
        with self.transaction() as connection:
            self._execute(
                connection,
                "INSERT INTO audit_queue "
                "(event_id,tenant_id,aggregate_id,event_type,outcome,project,environment,payload_json,state,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    event_id, tenant_id, resource_id, action, outcome, None, None,
                    json.dumps(event, sort_keys=True, separators=(",", ":")),
                    "pending", timestamp,
                ),
            )
        return event_id

    def _enqueue_approved_tx(self, connection: Any, request: SigningRequest) -> None:
        if request.state != "approved":
            return
        timestamp = utc_now()
        payload = {
            "requestId": request.id,
            "requestHash": request.request_hash,
            "version": request.version,
            "tenantId": request.tenant_id,
        }
        self._execute(
            connection,
            "INSERT INTO outbox_events "
            "(event_id,event_type,aggregate_id,payload_json,state,attempts,available_at,created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                f"evt_{uuid.uuid4().hex}", "signing.request.approved", request.id,
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                "pending", 0, timestamp, timestamp,
            ),
        )

    def create(self, request: SigningRequest, identity: Identity, key: str, canonical_hash: str) -> SigningRequest:
        operation = "create-signing-request"
        with self.transaction() as connection:
            self._lock_idempotency(connection, identity, operation, key)
            previous = self._idempotent_response(connection, identity, operation, key, canonical_hash)
            if previous is not None:
                return SigningRequest.from_dict(previous)
            self._execute(connection, 
                "INSERT INTO signing_requests VALUES (?,?,?,?,?,?,?,?)",
                (request.id, request.tenant_id, request.requester_id, request.state, request.version,
                 request.request_hash, self._serialize(request), request.updated_at),
            )
            self._enqueue_audit_request_tx(connection, "signing.request.created", request, identity)
            response = request.to_dict()
            response["requesterId"] = request.requester_id
            response["tenantId"] = request.tenant_id
            self._save_idempotent(connection, identity, operation, key, canonical_hash, response)
            return request

    def decide(
        self, request_id: str, identity: Identity, expected_hash: str, expected_version: int,
        decision: str, reason: str, required_approvals: int, allow_self: bool,
        idempotency_key: str, canonical_hash: str
    ) -> SigningRequest:
        if identity.kind != "human":
            raise ServiceError(403, "HUMAN_APPROVER_REQUIRED", "Approval requires a human identity.")
        if "signing-approver" not in identity.roles:
            raise ServiceError(403, "SIGNING_APPROVER_ROLE_REQUIRED", "Human identity lacks the signing-approver role.")
        operation = f"decide-signing-request:{request_id}"
        with self.transaction() as connection:
            self._lock_idempotency(connection, identity, operation, idempotency_key)
            previous = self._idempotent_response(connection, identity, operation, idempotency_key, canonical_hash)
            if previous is not None:
                return SigningRequest.from_dict(previous)
            request = self._get_tx(connection, request_id, identity.tenant_id)
            if request.state != "pending-approval":
                raise ServiceError(409, "INVALID_STATE", "Only pending-approval requests can be decided.",
                                   current_state=request.state, current_version=request.version)
            if request.version != expected_version:
                raise ServiceError(412, "VERSION_CONFLICT", "The expected request version is stale.",
                                   current_state=request.state, current_version=request.version)
            if request.request_hash != expected_hash:
                raise ServiceError(409, "REQUEST_HASH_MISMATCH", "Approval does not match the immutable request hash.")
            if request.requester_id == identity.actor_id and not allow_self:
                raise ServiceError(403, "SELF_APPROVAL_DENIED", "Requester cannot approve this request.")
            if decision not in {"approve", "reject"} or not isinstance(reason, str) or not 3 <= len(reason) <= 1024:
                raise ServiceError(400, "INVALID_DECISION", "Decision or reason is invalid.")
            try:
                self._execute(connection, 
                    "INSERT INTO approvals VALUES (?,?,?,?,?,?,?)",
                    (request_id, identity.actor_id, decision, reason, expected_hash, expected_version, utc_now()),
                )
            except Exception as exc:
                if not self._is_integrity_error(exc):
                    raise
                raise ServiceError(409, "DUPLICATE_APPROVER", "This approver has already decided the request.") from exc
            if decision == "reject":
                request.state = "rejected"
            else:
                request.approval_count += 1
                if request.approval_count >= required_approvals:
                    request.state = "approved"
            request.version += 1
            request.updated_at = utc_now()
            self._execute(connection, 
                "UPDATE signing_requests SET state=?, version=?, payload_json=?, updated_at=? WHERE id=? AND version=?",
                (request.state, request.version, self._serialize(request), request.updated_at,
                 request_id, expected_version),
            )
            self._enqueue_approved_tx(connection, request)
            self._enqueue_audit_request_tx(
                connection, "signing.request.decided", request, identity,
                details={"decision": decision},
            )
            response = request.to_dict()
            response["requesterId"] = request.requester_id
            response["tenantId"] = request.tenant_id
            self._save_idempotent(connection, identity, operation, idempotency_key, canonical_hash, response)
            return request

    def cancel(
        self, request_id: str, identity: Identity, expected_hash: str, expected_version: int,
        reason: str, idempotency_key: str, canonical_hash: str
    ) -> SigningRequest:
        operation = f"cancel-signing-request:{request_id}"
        with self.transaction() as connection:
            self._lock_idempotency(connection, identity, operation, idempotency_key)
            previous = self._idempotent_response(connection, identity, operation, idempotency_key, canonical_hash)
            if previous is not None:
                return SigningRequest.from_dict(previous)
            request = self._get_tx(connection, request_id, identity.tenant_id)
            if request.requester_id != identity.actor_id:
                raise ServiceError(403, "CANCELLATION_DENIED", "Only the requester can cancel this request.")
            if request.state not in {"pending-approval", "approved", "queued", "fetching", "verifying-provenance"}:
                raise ServiceError(409, "CANCELLATION_REQUIRES_RECONCILIATION", "Request cannot be cancelled in its current state.",
                                   current_state=request.state, current_version=request.version)
            if request.version != expected_version:
                raise ServiceError(412, "VERSION_CONFLICT", "The expected request version is stale.",
                                   current_state=request.state, current_version=request.version)
            if request.request_hash != expected_hash or not isinstance(reason, str) or not 3 <= len(reason) <= 1024:
                raise ServiceError(409, "REQUEST_HASH_MISMATCH", "Cancellation does not match the request or reason.")
            request.state = "cancelled"
            request.version += 1
            request.updated_at = utc_now()
            self._execute(connection, 
                "UPDATE signing_requests SET state=?, version=?, payload_json=?, updated_at=? WHERE id=? AND version=?",
                (request.state, request.version, self._serialize(request), request.updated_at, request_id, expected_version),
            )
            self._enqueue_audit_request_tx(
                connection, "signing.request.cancelled", request, identity,
            )
            response = request.to_dict()
            response["requesterId"] = request.requester_id
            response["tenantId"] = request.tenant_id
            self._save_idempotent(connection, identity, operation, idempotency_key, canonical_hash, response)
            return request

    def transition(self, request_id: str, identity: Identity, expected_version: int, target: str) -> SigningRequest:
        with self.transaction() as connection:
            request = self._get_tx(connection, request_id, identity.tenant_id)
            if request.version != expected_version:
                raise ServiceError(409, "WORKFLOW_VERSION_CONFLICT", "Another workflow advanced the request.",
                                   current_state=request.state, current_version=request.version)
            if target not in TRANSITIONS.get(request.state, set()):
                raise ServiceError(409, "INVALID_STATE_TRANSITION", f"Cannot transition {request.state} to {target}.",
                                   current_state=request.state, current_version=request.version)
            request.state = target
            request.version += 1
            request.updated_at = utc_now()
            self._execute(connection, 
                "UPDATE signing_requests SET state=?, version=?, payload_json=?, updated_at=? WHERE id=? AND version=?",
                (request.state, request.version, self._serialize(request), request.updated_at, request_id, expected_version),
            )
            self._enqueue_audit_request_tx(
                connection, "signing.request.state_changed", request,
                {"type": "service", "id": "local-signing-workflow"},
                details={"targetState": target},
            )
            return request

    def attach_signature(self, request_id: str, identity: Identity, expected_version: int, signature_ref: str) -> SigningRequest:
        request = self.transition(request_id, identity, expected_version, "verifying")
        request.signature_ref = signature_ref
        with self.transaction() as connection:
            current = self._get_tx(connection, request_id, identity.tenant_id)
            if current.version != request.version or current.state != "verifying":
                raise ServiceError(409, "WORKFLOW_VERSION_CONFLICT", "Signature attachment raced another workflow.")
            current.signature_ref = signature_ref
            self._execute(connection, 
                "UPDATE signing_requests SET payload_json=? WHERE id=?",
                (self._serialize(current), request_id),
            )
            self._enqueue_audit_request_tx(
                connection, "signing.signature.attached", current,
                {"type": "service", "id": "local-signing-workflow"},
                details={"signatureRef": signature_ref},
            )
            return current

    def complete(self, request_id: str, identity: Identity, expected_version: int, receipt_ref: str) -> SigningRequest:
        request = self.transition(request_id, identity, expected_version, "completed")
        request.receipt_ref = receipt_ref
        with self.transaction() as connection:
            current = self._get_tx(connection, request_id, identity.tenant_id)
            current.receipt_ref = receipt_ref
            self._execute(connection, "UPDATE signing_requests SET payload_json=? WHERE id=?", (self._serialize(current), request_id))
            self._enqueue_audit_request_tx(
                connection, "signing.receipt.attached", current,
                {"type": "service", "id": "local-signing-workflow"},
                details={"receiptRef": receipt_ref},
            )
            return current

    def fail(self, request_id: str, identity: Identity, code: str) -> SigningRequest:
        with self.transaction() as connection:
            request = self._get_tx(connection, request_id, identity.tenant_id)
            if request.state in TERMINAL_STATES:
                return request
            request.state = "failed"
            request.failure_code = code
            request.version += 1
            request.updated_at = utc_now()
            self._execute(connection, 
                "UPDATE signing_requests SET state=?, version=?, payload_json=?, updated_at=? WHERE id=?",
                (request.state, request.version, self._serialize(request), request.updated_at, request_id),
            )
            self._enqueue_audit_request_tx(
                connection, "signing.request.failed", request,
                {"type": "service", "id": "local-signing-workflow"},
                outcome="failed", details={"failureCode": code},
            )
            return request

    @staticmethod
    def _time_after(seconds: float) -> str:
        value = datetime.now(timezone.utc) + timedelta(seconds=seconds)
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    @staticmethod
    def _outbox_dict(row: Any) -> dict[str, Any]:
        return {
            "eventId": row["event_id"],
            "eventType": row["event_type"],
            "aggregateId": row["aggregate_id"],
            "payload": json.loads(row["payload_json"]),
            "state": row["state"],
            "attempts": row["attempts"],
            "availableAt": row["available_at"],
            "leaseOwner": row["lease_owner"],
            "leaseExpiresAt": row["lease_expires_at"],
            "lastError": row["last_error"],
        }

    def lease_outbox(self, owner: str, limit: int = 10, lease_seconds: float = 60) -> list[dict[str, Any]]:
        """Atomically claim pending or expired work; attempts increment at lease time."""
        now = utc_now()
        lease_expiry = self._time_after(lease_seconds)
        claimed: list[dict[str, Any]] = []
        with self.transaction() as connection:
            rows = self._execute(
                connection,
                "SELECT * FROM outbox_events WHERE "
                "(state='pending' AND available_at<=?) OR "
                "(state='in_progress' AND lease_expires_at<=?) "
                "ORDER BY created_at LIMIT ?",
                (now, now, max(1, min(limit, 100))),
            ).fetchall()
            for row in rows:
                cursor = self._execute(
                    connection,
                    "UPDATE outbox_events SET state='in_progress', attempts=attempts+1, "
                    "lease_owner=?, lease_expires_at=? WHERE event_id=? AND "
                    "((state='pending' AND available_at<=?) OR "
                    "(state='in_progress' AND lease_expires_at<=?))",
                    (owner, lease_expiry, row["event_id"], now, now),
                )
                if cursor.rowcount == 1:
                    current = self._execute(
                        connection, "SELECT * FROM outbox_events WHERE event_id=?", (row["event_id"],)
                    ).fetchone()
                    claimed.append(self._outbox_dict(current))
        return claimed

    def complete_outbox(self, event_id: str, owner: str) -> bool:
        with self.transaction() as connection:
            cursor = self._execute(
                connection,
                "UPDATE outbox_events SET state='completed', completed_at=?, "
                "lease_owner=NULL, lease_expires_at=NULL WHERE event_id=? "
                "AND state='in_progress' AND lease_owner=?",
                (utc_now(), event_id, owner),
            )
            return cursor.rowcount == 1

    def retry_outbox(
        self, event_id: str, owner: str, error_code: str,
        max_attempts: int, delay_seconds: float,
    ) -> str:
        with self.transaction() as connection:
            row = self._execute(
                connection,
                "SELECT attempts FROM outbox_events WHERE event_id=? AND state='in_progress' AND lease_owner=?",
                (event_id, owner),
            ).fetchone()
            if row is None:
                return "lost"
            state = "dead" if row["attempts"] >= max_attempts else "pending"
            self._execute(
                connection,
                "UPDATE outbox_events SET state=?, available_at=?, last_error=?, "
                "lease_owner=NULL, lease_expires_at=NULL WHERE event_id=? AND lease_owner=?",
                (state, self._time_after(delay_seconds), error_code[:128], event_id, owner),
            )
            return state

    def outbox_for_aggregate(self, aggregate_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = self._execute(
                connection,
                "SELECT * FROM outbox_events WHERE aggregate_id=? ORDER BY created_at",
                (aggregate_id,),
            ).fetchall()
            return [self._outbox_dict(row) for row in rows]

    @staticmethod
    def _audit_row(row: Any) -> dict[str, Any]:
        event = json.loads(row["payload_json"])
        return {
            "eventId": row["event_id"],
            "tenantId": row["tenant_id"],
            "aggregateId": row["aggregate_id"],
            "eventType": row["event_type"],
            "event": event,
            "state": row["state"],
            "createdAt": row["created_at"],
            "publishedAt": row["published_at"],
            "leafHash": row["leaf_hash"],
            "checkpointId": row["checkpoint_id"],
        }

    def pending_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = self._execute(
                connection,
                "SELECT * FROM audit_queue WHERE state='pending' "
                "ORDER BY created_at,event_id LIMIT ?",
                (max(1, min(limit, 1000)),),
            ).fetchall()
            return [self._audit_row(row) for row in rows]

    def mark_audit_published(self, event_id: str, leaf_hash: str, checkpoint_id: str) -> bool:
        with self.transaction() as connection:
            cursor = self._execute(
                connection,
                "UPDATE audit_queue SET state='published', published_at=?, leaf_hash=?, "
                "checkpoint_id=? WHERE event_id=? AND state='pending'",
                (utc_now(), leaf_hash, checkpoint_id, event_id),
            )
            return cursor.rowcount == 1

    def audit_for_aggregate(self, aggregate_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = self._execute(
                connection,
                "SELECT * FROM audit_queue WHERE aggregate_id=? ORDER BY created_at,event_id",
                (aggregate_id,),
            ).fetchall()
            return [self._audit_row(row) for row in rows]

    def get_audit(self, event_id: str) -> dict[str, Any]:
        with self.connect() as connection:
            row = self._execute(
                connection, "SELECT * FROM audit_queue WHERE event_id=?", (event_id,),
            ).fetchone()
            if row is None:
                raise ServiceError(404, "AUDIT_EVENT_NOT_FOUND", "Audit event was not found.")
            return self._audit_row(row)

    def published_audit_for_aggregate(self, aggregate_id: str, event_type: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = self._execute(
                connection,
                "SELECT * FROM audit_queue WHERE aggregate_id=? AND event_type=? "
                "AND state='published' ORDER BY created_at DESC,event_id DESC LIMIT 1",
                (aggregate_id, event_type),
            ).fetchone()
            return self._audit_row(row) if row is not None else None

    def list_published_audit(
        self, tenant_id: str, limit: int = 50, offset: int = 0,
        event_type: str | None = None, outcome: str | None = None,
        resource_id: str | None = None, projects: frozenset[str] | None = None,
    ) -> list[dict[str, Any]]:
        if projects is not None and not projects:
            return []
        clauses = ["tenant_id=?", "state='published'"]
        parameters: list[Any] = [tenant_id]
        if projects is not None:
            placeholders = ",".join("?" for _ in projects)
            clauses.append("(project IS NULL OR project IN (" + placeholders + "))")
            parameters.extend(sorted(projects))
        if event_type:
            clauses.append("event_type=?")
            parameters.append(event_type)
        if outcome:
            clauses.append("outcome=?")
            parameters.append(outcome)
        if resource_id:
            clauses.append("aggregate_id=?")
            parameters.append(resource_id)
        parameters.extend([max(1, min(limit, 200)), max(0, offset)])
        with self.connect() as connection:
            rows = self._execute(
                connection,
                "SELECT * FROM audit_queue WHERE " + " AND ".join(clauses) +
                " ORDER BY created_at,event_id LIMIT ? OFFSET ?",
                tuple(parameters),
            ).fetchall()
            result = []
            for row in rows:
                item = self._audit_row(row)
                event = dict(item["event"])
                event.pop("tenantId", None)
                event["leafHash"] = item["leafHash"]
                event["checkpointId"] = item["checkpointId"]
                result.append(event)
            return result
