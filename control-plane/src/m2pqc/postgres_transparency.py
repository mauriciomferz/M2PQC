from __future__ import annotations

import base64
import json
from typing import Any, Callable

from .errors import ServiceError
from .models import utc_now
from .transparency import MerkleTransparencyLog

LOG_LOCK_NAMESPACE = 918273645


class PostgresTransparencyLog(MerkleTransparencyLog):
    """PostgreSQL-backed Merkle log using serialized per-log append transactions."""

    def __init__(self, dsn: str, log_id: str, required_witnesses: int) -> None:
        if not dsn or not log_id:
            raise ServiceError(503, "TRANSPARENCY_NOT_CONFIGURED", "PostgreSQL transparency storage requires a DSN and log identity.")
        self.dsn = dsn
        self.log_id = log_id
        self.required_witnesses = required_witnesses

    def _connect(self):
        try:
            import psycopg
        except ImportError as exc:
            raise ServiceError(503, "POSTGRES_DRIVER_UNAVAILABLE", "PostgreSQL transparency requires psycopg 3.", retryable=True) from exc
        try:
            return psycopg.connect(self.dsn, autocommit=False, connect_timeout=5)
        except Exception as exc:
            raise ServiceError(503, "DATABASE_UNAVAILABLE", "PostgreSQL transparency connection failed.", retryable=True) from exc

    @staticmethod
    def _lock(connection: Any, log_id: str) -> None:
        connection.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,%s))", (log_id, LOG_LOCK_NAMESPACE))

    def append(self, event: dict[str, Any], sign_checkpoint: Callable[[bytes], bytes]) -> dict[str, Any]:
        from .models import canonical_json
        from .transparency import LEAF_DOMAIN
        import hashlib

        leaf = hashlib.sha256(LEAF_DOMAIN + canonical_json(event)).digest()
        connection = self._connect()
        try:
            try:
                self._lock(connection, self.log_id)
                existing = connection.execute(
                    "SELECT leaf_index FROM transparency_leaves WHERE log_id=%s AND leaf_hash=%s",
                    (self.log_id, leaf.hex()),
                ).fetchone()
                if existing is not None:
                    row = connection.execute(
                        "SELECT checkpoint_json FROM transparency_checkpoints WHERE log_id=%s AND tree_size=%s",
                        (self.log_id, existing[0] + 1),
                    ).fetchone()
                    if row is None:
                        raise ServiceError(503, "TRANSPARENCY_RECOVERY_REQUIRED", "Existing leaf has no original checkpoint.")
                    checkpoint = json.loads(row[0])
                    connection.commit()
                    return {"leafHash": leaf.hex(), "checkpoint": checkpoint}
                row = connection.execute(
                    "SELECT COALESCE(MAX(leaf_index),-1)+1 FROM transparency_leaves WHERE log_id=%s", (self.log_id,),
                ).fetchone()
                index = row[0]
                connection.execute(
                    "INSERT INTO transparency_leaves VALUES(%s,%s,%s,%s)",
                    (self.log_id, index, leaf.hex(), json.dumps(event, sort_keys=True, separators=(",", ":"))),
                )
                rows = connection.execute(
                    "SELECT leaf_hash FROM transparency_leaves WHERE log_id=%s ORDER BY leaf_index", (self.log_id,),
                ).fetchall()
                root = self.compute_root([bytes.fromhex(item[0]) for item in rows])
                checkpoint = {
                    "id": f"{self.log_id}:{index + 1}", "logId": self.log_id,
                    "treeSize": index + 1, "rootHash": root.hex(), "signedAt": utc_now(),
                    "witnessThreshold": self.required_witnesses, "witnesses": [],
                }
                signature = sign_checkpoint(self.checkpoint_payload(index + 1, root.hex()))
                checkpoint["checkpointSignature"] = base64.b64encode(signature).decode("ascii")
                connection.execute(
                    "INSERT INTO transparency_checkpoints VALUES(%s,%s,%s,%s)",
                    (
                        self.log_id, index + 1, root.hex(),
                        json.dumps(checkpoint, sort_keys=True, separators=(",", ":")),
                    ),
                )
                connection.commit()
                return {"leafHash": leaf.hex(), "checkpoint": checkpoint}
            except ServiceError:
                connection.rollback()
                raise
            except Exception as exc:
                connection.rollback()
                raise ServiceError(503, "TRANSPARENCY_UNAVAILABLE", "PostgreSQL transparency append failed.", retryable=True) from exc
        finally:
            connection.close()

    def checkpoint_at_size(self, tree_size: int) -> dict[str, Any]:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT checkpoint_json FROM transparency_checkpoints WHERE log_id=%s AND tree_size=%s",
                (self.log_id, tree_size),
            ).fetchone()
            if row is None:
                raise ServiceError(404, "CHECKPOINT_NOT_FOUND", "Transparency checkpoint was not found.")
            return json.loads(row[0])
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "TRANSPARENCY_UNAVAILABLE", "Transparency checkpoint lookup failed.", retryable=True) from exc
        finally:
            connection.close()

    def latest_checkpoint(self) -> dict[str, Any]:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT tree_size FROM transparency_checkpoints WHERE log_id=%s ORDER BY tree_size DESC LIMIT 1", (self.log_id,),
            ).fetchone()
            if row is None:
                raise ServiceError(404, "CHECKPOINT_NOT_FOUND", "No transparency checkpoint exists.")
            return self.checkpoint_at_size(row[0])
        except ServiceError:
            raise
        except Exception as exc:
            raise ServiceError(503, "TRANSPARENCY_UNAVAILABLE", "Latest transparency checkpoint lookup failed.", retryable=True) from exc
        finally:
            connection.close()

    def leaf_hashes(self, tree_size: int | None = None) -> list[bytes]:
        connection = self._connect()
        try:
            if tree_size is None:
                rows = connection.execute(
                    "SELECT leaf_hash FROM transparency_leaves WHERE log_id=%s ORDER BY leaf_index", (self.log_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT leaf_hash FROM transparency_leaves WHERE log_id=%s AND leaf_index<%s ORDER BY leaf_index",
                    (self.log_id, tree_size),
                ).fetchall()
            return [bytes.fromhex(row[0]) for row in rows]
        except Exception as exc:
            raise ServiceError(503, "TRANSPARENCY_UNAVAILABLE", "Transparency history lookup failed.", retryable=True) from exc
        finally:
            connection.close()

    def attach_witness(self, checkpoint_id: str, record: dict[str, Any]) -> dict[str, Any]:
        checkpoint = self.checkpoint(checkpoint_id)
        connection = self._connect()
        try:
            try:
                self._lock(connection, self.log_id)
                row = connection.execute(
                    "SELECT checkpoint_json FROM transparency_checkpoints WHERE log_id=%s AND tree_size=%s FOR UPDATE",
                    (self.log_id, checkpoint["treeSize"]),
                ).fetchone()
                if row is None:
                    raise ServiceError(404, "CHECKPOINT_NOT_FOUND", "Transparency checkpoint was not found.")
                checkpoint = json.loads(row[0])
                witnesses = [item for item in checkpoint.get("witnesses", []) if item.get("witnessId") != record["witnessId"]]
                witnesses.append(record)
                witnesses.sort(key=lambda item: item["witnessId"])
                checkpoint["witnesses"] = witnesses
                connection.execute(
                    "UPDATE transparency_checkpoints SET checkpoint_json=%s WHERE log_id=%s AND tree_size=%s",
                    (json.dumps(checkpoint, sort_keys=True, separators=(",", ":")), self.log_id, checkpoint["treeSize"]),
                )
                connection.commit()
                return checkpoint
            except ServiceError:
                connection.rollback()
                raise
            except Exception as exc:
                connection.rollback()
                raise ServiceError(503, "TRANSPARENCY_UNAVAILABLE", "Witness attachment failed.", retryable=True) from exc
        finally:
            connection.close()

    def inclusion_proof(self, leaf_hash: str, tree_size: int) -> dict[str, Any]:
        connection = self._connect()
        try:
            leaf_row = connection.execute(
                "SELECT leaf_index FROM transparency_leaves WHERE log_id=%s AND leaf_hash=%s", (self.log_id, leaf_hash),
            ).fetchone()
            checkpoint_row = connection.execute(
                "SELECT root_hash FROM transparency_checkpoints WHERE log_id=%s AND tree_size=%s", (self.log_id, tree_size),
            ).fetchone()
            rows = connection.execute(
                "SELECT leaf_hash FROM transparency_leaves WHERE log_id=%s AND leaf_index<%s ORDER BY leaf_index",
                (self.log_id, tree_size),
            ).fetchall()
        except Exception as exc:
            raise ServiceError(503, "TRANSPARENCY_UNAVAILABLE", "Inclusion-proof lookup failed.", retryable=True) from exc
        finally:
            connection.close()
        if leaf_row is None or checkpoint_row is None or len(rows) != tree_size:
            raise ServiceError(404, "PROOF_NOT_FOUND", "Leaf or checkpoint is unavailable.")
        hashes = [bytes.fromhex(row[0]) for row in rows]
        index = leaf_row[0]
        if index >= tree_size:
            raise ServiceError(409, "LEAF_OUTSIDE_CHECKPOINT", "Leaf is not included in the requested checkpoint.")
        path = []
        level = hashes
        position = index
        from .transparency import _node
        while len(level) > 1:
            sibling = position ^ 1
            sibling_hash = level[sibling] if sibling < len(level) else level[position]
            path.append({"position": "left" if sibling < position else "right", "hash": sibling_hash.hex()})
            next_level = []
            for offset in range(0, len(level), 2):
                left = level[offset]
                right = level[offset + 1] if offset + 1 < len(level) else left
                next_level.append(_node(left, right))
            position //= 2
            level = next_level
        return {
            "logId": self.log_id, "checkpointId": f"{self.log_id}:{tree_size}",
            "leafIndex": index, "leafHash": leaf_hash, "treeSize": tree_size, "path": path,
        }
