from __future__ import annotations

import json
from typing import Any
import uuid

from .certificate_models import CertificateRequest
from .errors import ServiceError
from .models import Identity, canonical_json, utc_now
from .x509_ops import REVOCATION_REASONS

CERTIFICATE_TERMINAL_STATES = {"issued", "rejected", "cancelled", "expired", "failed", "revoked"}
CERTIFICATE_TRANSITIONS = {
    "pending-approval": {"approved", "rejected", "cancelled", "expired", "failed"},
    "approved": {"queued", "cancelled", "expired", "failed"},
    "queued": {"issuing", "failed"},
    "issuing": {"issued", "failed"},
}
CERTIFICATE_RELATIONAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS certificate_requests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL,
    request_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    serial_number TEXT UNIQUE,
    predecessor_id TEXT
);
CREATE INDEX IF NOT EXISTS certificate_request_scope ON certificate_requests(tenant_id,requester_id);
CREATE TABLE IF NOT EXISTS certificate_approvals (
    request_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    request_version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(request_id,actor_id)
);
CREATE TABLE IF NOT EXISTS certificate_revocations (
    serial_number TEXT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    authority_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    state TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS certificate_revocation_authority ON certificate_revocations(authority_id,state);
CREATE TABLE IF NOT EXISTS certificate_crl_state (
    authority_id TEXT PRIMARY KEY,
    next_number INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS certificate_crl_publications (
    authority_id TEXT NOT NULL,
    crl_number INTEGER NOT NULL,
    der_ref TEXT NOT NULL,
    metadata_ref TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    next_update TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(authority_id,crl_number)
);
CREATE INDEX IF NOT EXISTS certificate_crl_latest ON certificate_crl_publications(authority_id,crl_number DESC);
"""


class CertificateRepositoryMixin:
    @staticmethod
    def _serialize_certificate(request: CertificateRequest) -> str:
        payload = request.to_dict()
        payload.update({"requesterId": request.requester_id, "tenantId": request.tenant_id})
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _deserialize_certificate(row: Any) -> CertificateRequest:
        return CertificateRequest.from_dict(json.loads(row["payload_json"]))

    def _certificate_snapshot(self, connection: Any, request_id: str, tenant_id: str) -> CertificateRequest:
        row = self._execute(
            connection, "SELECT * FROM certificate_requests WHERE id=? AND tenant_id=?", (request_id, tenant_id),
        ).fetchone()
        if row is None:
            raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate request was not found.")
        return self._deserialize_certificate(row)

    def _certificate_tx(self, connection: Any, request_id: str, tenant_id: str) -> CertificateRequest:
        return self._certificate_snapshot(connection, request_id, tenant_id)

    def certificate_get(self, request_id: str, identity: Identity) -> CertificateRequest:
        with self.connect() as connection:
            request = self._certificate_snapshot(connection, request_id, identity.tenant_id)
        if identity.kind == "human":
            if request.input.environment not in identity.environments or request.input.project not in identity.projects:
                raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate request was not found.")
        elif request.requester_id != identity.actor_id:
            raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate request was not found.")
        return request

    def certificate_get_for_workflow(self, request_id: str) -> CertificateRequest:
        with self.connect() as connection:
            row = self._execute(connection, "SELECT * FROM certificate_requests WHERE id=?", (request_id,)).fetchone()
            if row is None:
                raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate request was not found.")
            return self._deserialize_certificate(row)

    def _enqueue_certificate_audit_tx(
        self, connection: Any, action: str, request: CertificateRequest,
        actor: Identity | dict[str, str], outcome: str = "success", details: dict[str, Any] | None = None,
    ) -> str:
        actor_value = {"type": actor.kind, "id": actor.actor_id} if isinstance(actor, Identity) else actor
        event_id = f"aud_{uuid.uuid4().hex}"
        event = {
            "id": event_id, "occurredAt": utc_now(), "eventType": action, "action": action, "outcome": outcome,
            "actor": actor_value, "resource": {"type": "certificate-request", "id": request.id},
            "requestId": request.id, "requestHash": request.request_hash,
            "policyBundleHash": request.policy_bundle_hash, "tenantId": request.tenant_id,
            "details": {
                "state": request.state, "version": request.version, "project": request.input.project,
                "environment": request.input.environment, **(details or {}),
            },
        }
        self._execute(
            connection,
            "INSERT INTO audit_queue (event_id,tenant_id,aggregate_id,event_type,outcome,project,environment,payload_json,state,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (event_id, request.tenant_id, request.id, action, outcome, request.input.project, request.input.environment,
             json.dumps(event, sort_keys=True, separators=(",", ":")), "pending", event["occurredAt"]),
        )
        return event_id

    def enqueue_certificate_audit(
        self, request: CertificateRequest, action: str, actor: Identity | dict[str, str],
        outcome: str = "success", details: dict[str, Any] | None = None,
    ) -> str:
        with self.transaction() as connection:
            return self._enqueue_certificate_audit_tx(connection, action, request, actor, outcome, details)

    def _enqueue_certificate_outbox_tx(self, connection: Any, request: CertificateRequest, event_type: str) -> None:
        timestamp = utc_now()
        payload = {"requestId": request.id, "requestHash": request.request_hash, "version": request.version, "tenantId": request.tenant_id}
        self._execute(
            connection,
            "INSERT INTO outbox_events (event_id,event_type,aggregate_id,payload_json,state,attempts,available_at,created_at) VALUES (?,?,?,?,?,?,?,?)",
            (f"evt_{uuid.uuid4().hex}", event_type, request.id, json.dumps(payload), "pending", 0, timestamp, timestamp),
        )

    def certificate_create(self, request: CertificateRequest, identity: Identity, key: str, canonical_hash: str) -> CertificateRequest:
        operation = "create-certificate-request"
        with self.transaction() as connection:
            self._lock_idempotency(connection, identity, operation, key)
            previous = self._idempotent_response(connection, identity, operation, key, canonical_hash)
            if previous is not None:
                return CertificateRequest.from_dict(previous)
            self._execute(
                connection,
                "INSERT INTO certificate_requests (id,tenant_id,requester_id,state,version,request_hash,payload_json,updated_at,serial_number,predecessor_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (request.id, request.tenant_id, request.requester_id, request.state, request.version,
                 request.request_hash, self._serialize_certificate(request), request.updated_at,
                 request.serial_number, request.predecessor_id),
            )
            self._enqueue_certificate_audit_tx(connection, "certificate.request.created", request, identity)
            response = request.to_dict()
            response.update({"requesterId": request.requester_id, "tenantId": request.tenant_id})
            self._save_idempotent(connection, identity, operation, key, canonical_hash, response)
            return request

    def certificate_decide(
        self, request_id: str, identity: Identity, expected_hash: str, expected_version: int,
        decision: str, reason: str, required_approvals: int, allow_self: bool,
        idempotency_key: str, canonical_hash: str,
    ) -> CertificateRequest:
        if identity.kind != "human":
            raise ServiceError(403, "HUMAN_APPROVER_REQUIRED", "Certificate approval requires a human identity.")
        if "certificate-approver" not in identity.roles:
            raise ServiceError(403, "CERTIFICATE_APPROVER_ROLE_REQUIRED", "Human identity lacks certificate-approver role.")
        operation = f"decide-certificate-request:{request_id}"
        with self.transaction() as connection:
            self._lock_idempotency(connection, identity, operation, idempotency_key)
            previous = self._idempotent_response(connection, identity, operation, idempotency_key, canonical_hash)
            if previous is not None:
                return CertificateRequest.from_dict(previous)
            request = self._certificate_tx(connection, request_id, identity.tenant_id)
            if request.state != "pending-approval":
                raise ServiceError(409, "INVALID_STATE", "Only pending certificate requests can be decided.")
            if request.version != expected_version:
                raise ServiceError(412, "VERSION_CONFLICT", "Expected certificate request version is stale.")
            if request.request_hash != expected_hash:
                raise ServiceError(409, "REQUEST_HASH_MISMATCH", "Approval does not match the certificate request.")
            if request.requester_id == identity.actor_id and not allow_self:
                raise ServiceError(403, "SELF_APPROVAL_DENIED", "Requester cannot approve this certificate request.")
            if decision not in {"approve", "reject"} or not isinstance(reason, str) or not 3 <= len(reason) <= 1024:
                raise ServiceError(400, "INVALID_DECISION", "Decision or reason is invalid.")
            try:
                self._execute(
                    connection, "INSERT INTO certificate_approvals VALUES (?,?,?,?,?,?,?)",
                    (request_id, identity.actor_id, decision, reason, expected_hash, expected_version, utc_now()),
                )
            except Exception as exc:
                if not self._is_integrity_error(exc):
                    raise
                raise ServiceError(409, "DUPLICATE_APPROVER", "This approver has already decided the certificate request.") from exc
            if decision == "reject":
                request.state = "rejected"
            else:
                request.approval_count += 1
                if request.approval_count >= required_approvals:
                    request.state = "approved"
            request.version += 1
            request.updated_at = utc_now()
            self._execute(
                connection,
                "UPDATE certificate_requests SET state=?,version=?,payload_json=?,updated_at=? WHERE id=? AND version=?",
                (request.state, request.version, self._serialize_certificate(request), request.updated_at, request_id, expected_version),
            )
            if request.state == "approved":
                self._enqueue_certificate_outbox_tx(connection, request, "certificate.request.approved")
            self._enqueue_certificate_audit_tx(connection, "certificate.request.decided", request, identity, details={"decision": decision})
            response = request.to_dict()
            response.update({"requesterId": request.requester_id, "tenantId": request.tenant_id})
            self._save_idempotent(connection, identity, operation, idempotency_key, canonical_hash, response)
            return request

    def certificate_transition(self, request_id: str, identity: Identity, expected_version: int, target: str) -> CertificateRequest:
        with self.transaction() as connection:
            request = self._certificate_tx(connection, request_id, identity.tenant_id)
            if request.version != expected_version:
                raise ServiceError(409, "WORKFLOW_VERSION_CONFLICT", "Another certificate workflow advanced the request.")
            if target not in CERTIFICATE_TRANSITIONS.get(request.state, set()):
                raise ServiceError(409, "INVALID_STATE_TRANSITION", f"Cannot transition {request.state} to {target}.")
            request.state = target
            request.version += 1
            request.updated_at = utc_now()
            self._execute(
                connection,
                "UPDATE certificate_requests SET state=?,version=?,payload_json=?,updated_at=? WHERE id=? AND version=?",
                (request.state, request.version, self._serialize_certificate(request), request.updated_at, request_id, expected_version),
            )
            self._enqueue_certificate_audit_tx(
                connection, "certificate.request.state_changed", request,
                {"type": "service", "id": "certificate-workflow"}, details={"targetState": target},
            )
            return request

    def certificate_issued(
        self, request_id: str, identity: Identity, expected_version: int, *, serial_number: str,
        not_before: str, not_after: str, certificate_ref: str, chain_ref: str,
    ) -> CertificateRequest:
        with self.transaction() as connection:
            request = self._certificate_tx(connection, request_id, identity.tenant_id)
            if request.state != "issuing" or request.version != expected_version:
                raise ServiceError(409, "WORKFLOW_VERSION_CONFLICT", "Certificate issuance state or version is stale.")
            request.state = "issued"
            request.version += 1
            request.updated_at = utc_now()
            request.serial_number = serial_number
            request.not_before = not_before
            request.not_after = not_after
            request.certificate_ref = certificate_ref
            request.chain_ref = chain_ref
            self._execute(
                connection,
                "UPDATE certificate_requests SET state=?,version=?,payload_json=?,updated_at=?,serial_number=? WHERE id=? AND version=?",
                (request.state, request.version, self._serialize_certificate(request), request.updated_at,
                 serial_number, request_id, expected_version),
            )
            self._enqueue_certificate_audit_tx(
                connection, "certificate.issued", request, {"type": "service", "id": "certificate-workflow"},
                details={"serialNumber": serial_number, "certificateRef": certificate_ref, "chainRef": chain_ref},
            )
            return request

    def certificate_fail(self, request_id: str, identity: Identity, code: str) -> CertificateRequest:
        with self.transaction() as connection:
            request = self._certificate_tx(connection, request_id, identity.tenant_id)
            if request.state in CERTIFICATE_TERMINAL_STATES:
                return request
            request.state = "failed"
            request.failure_code = code
            request.version += 1
            request.updated_at = utc_now()
            self._execute(
                connection, "UPDATE certificate_requests SET state=?,version=?,payload_json=?,updated_at=? WHERE id=?",
                (request.state, request.version, self._serialize_certificate(request), request.updated_at, request_id),
            )
            self._enqueue_certificate_audit_tx(
                connection, "certificate.request.failed", request, {"type": "service", "id": "certificate-workflow"},
                outcome="failed", details={"failureCode": code},
            )
            return request

    def certificate_request_revocation(
        self, request_id: str, identity: Identity, expected_hash: str, expected_version: int,
        reason: str, detail: str, authority_id: str, idempotency_key: str, canonical_hash: str,
    ) -> CertificateRequest:
        if identity.kind != "human" or "certificate-revoker" not in identity.roles:
            raise ServiceError(403, "CERTIFICATE_REVOKER_ROLE_REQUIRED", "Revocation requires an authorized human identity.")
        if reason not in REVOCATION_REASONS or not isinstance(detail, str) or not 3 <= len(detail) <= 1024:
            raise ServiceError(400, "REVOCATION_REQUEST_INVALID", "Revocation reason or detail is invalid.")
        operation = f"revoke-certificate:{request_id}"
        with self.transaction() as connection:
            self._lock_idempotency(connection, identity, operation, idempotency_key)
            previous = self._idempotent_response(connection, identity, operation, idempotency_key, canonical_hash)
            if previous is not None:
                return CertificateRequest.from_dict(previous)
            request = self._certificate_tx(connection, request_id, identity.tenant_id)
            if request.state != "issued" or request.revocation is not None:
                raise ServiceError(409, "INVALID_STATE", "Only an issued, non-revoked certificate can enter revocation.")
            if request.version != expected_version:
                raise ServiceError(412, "VERSION_CONFLICT", "Expected certificate version is stale.")
            if request.request_hash != expected_hash or not request.serial_number:
                raise ServiceError(409, "REQUEST_HASH_MISMATCH", "Revocation does not match the certificate request.")
            timestamp = utc_now()
            request.revocation = {"reason": reason, "requestedAt": timestamp, "state": "publishing"}
            request.version += 1
            request.updated_at = timestamp
            self._execute(
                connection,
                "INSERT INTO certificate_revocations (serial_number,request_id,authority_id,reason,revoked_at,state) VALUES (?,?,?,?,?,?)",
                (request.serial_number, request.id, authority_id, reason, timestamp, "publishing"),
            )
            self._execute(
                connection, "UPDATE certificate_requests SET version=?,payload_json=?,updated_at=? WHERE id=? AND version=?",
                (request.version, self._serialize_certificate(request), request.updated_at, request_id, expected_version),
            )
            self._enqueue_certificate_outbox_tx(connection, request, "certificate.revocation.requested")
            self._enqueue_certificate_audit_tx(
                connection, "certificate.revocation.requested", request, identity,
                details={"reason": reason, "detailSha256": __import__("hashlib").sha256(detail.encode()).hexdigest()},
            )
            response = request.to_dict()
            response.update({"requesterId": request.requester_id, "tenantId": request.tenant_id})
            self._save_idempotent(connection, identity, operation, idempotency_key, canonical_hash, response)
            return request

    def certificate_reserve_crl_number(self, authority_id: str) -> int:
        with self.transaction() as connection:
            row = self._execute(
                connection,
                "INSERT INTO certificate_crl_state (authority_id,next_number) VALUES (?,2) "
                "ON CONFLICT(authority_id) DO UPDATE SET next_number=certificate_crl_state.next_number+1 "
                "RETURNING next_number",
                (authority_id,),
            ).fetchone()
            return int(row["next_number"]) - 1

    def certificate_record_crl(
        self, authority_id: str, number: int, der_ref: str, metadata_ref: str, digest: str, next_update: str,
    ) -> None:
        with self.transaction() as connection:
            self._execute(
                connection,
                "INSERT INTO certificate_crl_publications "
                "(authority_id,crl_number,der_ref,metadata_ref,sha256,next_update,created_at) VALUES (?,?,?,?,?,?,?)",
                (authority_id, number, der_ref, metadata_ref, digest, next_update, utc_now()),
            )

    def certificate_latest_crl(self, authority_id: str) -> dict[str, Any]:
        with self.connect() as connection:
            row = self._execute(
                connection,
                "SELECT * FROM certificate_crl_publications WHERE authority_id=? ORDER BY crl_number DESC LIMIT 1",
                (authority_id,),
            ).fetchone()
            if row is None:
                raise ServiceError(503, "CRL_UNAVAILABLE", "No verified CRL has been published for this authority.", retryable=True)
            return {
                "authorityId": row["authority_id"], "crlNumber": row["crl_number"],
                "derRef": row["der_ref"], "metadataRef": row["metadata_ref"],
                "sha256": row["sha256"], "nextUpdate": row["next_update"],
            }

    def certificate_revocations(self, authority_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = self._execute(
                connection, "SELECT * FROM certificate_revocations WHERE authority_id=? ORDER BY revoked_at,serial_number", (authority_id,),
            ).fetchall()
            return [
                {"serialNumber": row["serial_number"], "requestId": row["request_id"], "authorityId": row["authority_id"],
                 "reason": row["reason"], "revokedAt": row["revoked_at"], "state": row["state"]}
                for row in rows
            ]

    def certificate_complete_revocation(self, request_id: str, expected_version: int) -> CertificateRequest:
        with self.transaction() as connection:
            row = self._execute(connection, "SELECT * FROM certificate_requests WHERE id=?", (request_id,)).fetchone()
            if row is None:
                raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate request was not found.")
            request = self._deserialize_certificate(row)
            if request.version != expected_version or request.state != "issued" or not request.revocation or request.revocation.get("state") != "publishing":
                if request.state == "revoked" and request.revocation and request.revocation.get("state") == "published":
                    return request
                raise ServiceError(409, "REVOCATION_STATE_CONFLICT", "Revocation publication state is stale.")
            request.state = "revoked"
            request.revocation["state"] = "published"
            request.version += 1
            request.updated_at = utc_now()
            self._execute(
                connection, "UPDATE certificate_revocations SET state='published' WHERE request_id=?", (request_id,),
            )
            self._execute(
                connection, "UPDATE certificate_requests SET state=?,version=?,payload_json=?,updated_at=? WHERE id=? AND version=?",
                (request.state, request.version, self._serialize_certificate(request), request.updated_at, request_id, expected_version),
            )
            self._enqueue_certificate_audit_tx(
                connection, "certificate.revoked", request, {"type": "service", "id": "revocation-publisher"},
                details={"serialNumber": request.serial_number, "reason": request.revocation["reason"]},
            )
            return request

    def certificate_fail_revocation(self, request_id: str, expected_version: int, code: str) -> CertificateRequest:
        with self.transaction() as connection:
            row = self._execute(connection, "SELECT * FROM certificate_requests WHERE id=?", (request_id,)).fetchone()
            if row is None:
                raise ServiceError(404, "RESOURCE_NOT_FOUND", "Certificate request was not found.")
            request = self._deserialize_certificate(row)
            if request.version != expected_version or not request.revocation:
                raise ServiceError(409, "REVOCATION_STATE_CONFLICT", "Revocation failure state is stale.")
            request.revocation["state"] = "failed"
            request.version += 1
            request.updated_at = utc_now()
            self._execute(connection, "UPDATE certificate_revocations SET state='failed' WHERE request_id=?", (request_id,))
            self._execute(
                connection, "UPDATE certificate_requests SET version=?,payload_json=?,updated_at=? WHERE id=?",
                (request.version, self._serialize_certificate(request), request.updated_at, request_id),
            )
            self._enqueue_certificate_audit_tx(
                connection, "certificate.revocation.failed", request, {"type": "service", "id": "revocation-publisher"},
                outcome="failed", details={"failureCode": code},
            )
            return request
