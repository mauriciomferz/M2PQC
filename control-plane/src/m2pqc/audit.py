from __future__ import annotations

from typing import Any, Callable, Iterable

from .errors import ServiceError
from .repository import SQLiteRepository
from .transparency import MerkleTransparencyLog
from .witness import DevelopmentWitness, verify_witness_record


class AuditPublisher:
    """Publishes queued audit events idempotently with witnessed checkpoints."""

    def __init__(
        self,
        repository: SQLiteRepository,
        log: MerkleTransparencyLog,
        checkpoint_signer: Callable[[bytes], bytes],
        witnesses: Iterable[DevelopmentWitness] = (),
    ) -> None:
        self.repository = repository
        self.log = log
        self.checkpoint_signer = checkpoint_signer
        self.witnesses = list(witnesses)
        self.witness_keys = {witness.witness_id: witness.public_key() for witness in self.witnesses}
        if self.log.required_witnesses > len(self.witnesses):
            raise ServiceError(503, "WITNESS_QUORUM_UNAVAILABLE", "Configured witness threshold cannot be reached.")

    def _witness_checkpoint(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        current = checkpoint
        for witness in self.witnesses:
            record = witness.witness(self.log, current["id"])
            if not verify_witness_record(record, current, self.witness_keys[witness.witness_id]):
                raise ServiceError(503, "WITNESS_SIGNATURE_INVALID", "Witness countersignature failed verification.")
            current = self.log.attach_witness(current["id"], record)
        valid_ids = {
            record["witnessId"] for record in current.get("witnesses", [])
            if record.get("witnessId") in self.witness_keys
            and verify_witness_record(record, current, self.witness_keys[record["witnessId"]])
        }
        if len(valid_ids) < self.log.required_witnesses:
            raise ServiceError(503, "WITNESS_QUORUM_UNAVAILABLE", "Checkpoint lacks the required independent countersignatures.")
        return current

    def publish_batch(self, limit: int = 100) -> list[dict[str, Any]]:
        published = []
        for item in self.repository.pending_audit(limit):
            logged = self.log.append(item["event"], self.checkpoint_signer)
            checkpoint = self._witness_checkpoint(logged["checkpoint"])
            self.repository.mark_audit_published(item["eventId"], logged["leafHash"], checkpoint["id"])
            current = self.repository.get_audit(item["eventId"])
            current["checkpoint"] = checkpoint
            published.append(current)
        return published

    def publish_all(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for _ in range(100):
            batch = self.publish_batch(100)
            results.extend(batch)
            if len(batch) < 100:
                return results
        raise ServiceError(503, "AUDIT_BACKLOG_LIMIT", "Audit publication backlog exceeds the local batch limit.")

    def publish_until(self, event_id: str) -> dict[str, Any]:
        for _ in range(100):
            current = self.repository.get_audit(event_id)
            if current["state"] == "published":
                current["checkpoint"] = self.log.checkpoint(current["checkpointId"])
                return current
            batch = self.publish_batch(100)
            if not batch:
                break
        raise ServiceError(503, "AUDIT_PUBLICATION_FAILED", "Required audit event was not published.")
