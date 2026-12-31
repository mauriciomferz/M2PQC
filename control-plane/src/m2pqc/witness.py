from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .errors import ServiceError
from .models import canonical_json
from .transparency import CHECKPOINT_DOMAIN, MerkleTransparencyLog

WITNESS_DOMAIN = b"M2PQC-WITNESS-V1\0"


def witness_payload(log_id: str, tree_size: int, root_hash: str, witness_id: str) -> bytes:
    return WITNESS_DOMAIN + canonical_json({
        "logId": log_id, "treeSize": tree_size, "rootHash": root_hash, "witnessId": witness_id,
    })


def verify_witness_record(record: dict[str, Any], checkpoint: dict[str, Any], public_key_pem: bytes) -> bool:
    try:
        public = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(public, Ed25519PublicKey):
            return False
        public.verify(
            base64.b64decode(record["signature"], validate=True),
            witness_payload(
                checkpoint["logId"], checkpoint["treeSize"], checkpoint["rootHash"], record["witnessId"],
            ),
        )
        return record.get("status") == "countersigned" and record.get("checkpointId") == checkpoint["id"]
    except (KeyError, ValueError, InvalidSignature):
        return False


class DevelopmentWitness:
    """Separate development key/state that replays history before countersigning.

    This is not an independent production organization or process. It verifies the
    complete local history rather than claiming an optimized consistency-proof API.
    """

    def __init__(self, witness_id: str, state_path: Path, log_public_key: bytes) -> None:
        self.witness_id = witness_id
        self.state_path = state_path
        self.log_public_key = log_public_key
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        key_path = self.state_path.with_suffix(".key.pem")
        if key_path.exists():
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ServiceError(503, "WITNESS_KEY_INVALID", "Development witness key has the wrong type.")
        else:
            key = Ed25519PrivateKey.generate()
            data = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
        self._key = key

    def public_key(self) -> bytes:
        return self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {}
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "WITNESS_STATE_INVALID", "Witness state cannot be read.") from exc

    def _save_state(self, value: dict[str, Any]) -> None:
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_bytes(canonical_json(value))
        os.replace(temporary, self.state_path)

    def _verify_checkpoint_signature(self, log_id: str, checkpoint: dict[str, Any]) -> None:
        try:
            public = serialization.load_pem_public_key(self.log_public_key)
            if not isinstance(public, Ed25519PublicKey):
                raise ValueError("wrong key type")
            public.verify(
                base64.b64decode(checkpoint["checkpointSignature"], validate=True),
                CHECKPOINT_DOMAIN + canonical_json({
                    "logId": log_id, "treeSize": checkpoint["treeSize"], "rootHash": checkpoint["rootHash"],
                }),
            )
        except (KeyError, ValueError, InvalidSignature) as exc:
            raise ServiceError(409, "CHECKPOINT_SIGNATURE_INVALID", "Checkpoint signature is invalid.") from exc

    def state_view(self) -> dict[str, Any]:
        """Return public witnessed state for consistency-proof construction."""
        return self._load_state()

    def countersign(self, checkpoint: dict[str, Any], consistency_proof: dict[str, Any] | None = None) -> dict[str, Any]:
        """Remote witness boundary: validate signed checkpoint and supplied consistency proof."""
        if checkpoint.get("id") != f"{checkpoint.get('logId')}:{checkpoint.get('treeSize')}":
            raise ServiceError(400, "CHECKPOINT_ID_INVALID", "Checkpoint identity does not match its log and size.")
        self._verify_checkpoint_signature(checkpoint["logId"], checkpoint)
        return self._countersign_verified(checkpoint, consistency_proof)

    def _countersign_verified(
        self, checkpoint: dict[str, Any], consistency_proof: dict[str, Any] | None,
    ) -> dict[str, Any]:
        state = self._load_state()
        if state:
            try:
                previous = state["checkpoint"]
                previous_record = state["record"]
            except (KeyError, TypeError) as exc:
                raise ServiceError(503, "WITNESS_STATE_INVALID", "Witness state is incomplete.") from exc
            if not verify_witness_record(previous_record, previous, self.public_key()):
                raise ServiceError(503, "WITNESS_STATE_INVALID", "Previous witness state fails its own signature check.")
            if previous["logId"] != checkpoint["logId"]:
                raise ServiceError(409, "TRANSPARENCY_FORK_DETECTED", "Witness observed a different log identity.")
            if checkpoint["treeSize"] < previous["treeSize"]:
                raise ServiceError(409, "TRANSPARENCY_FORK_DETECTED", "Checkpoint tree size moved backwards.")
            if checkpoint["treeSize"] == previous["treeSize"] and checkpoint["rootHash"] != previous["rootHash"]:
                raise ServiceError(409, "TRANSPARENCY_FORK_DETECTED", "Witness observed conflicting same-size checkpoints.")
            if consistency_proof is None or any([
                consistency_proof.get("logId") != checkpoint["logId"],
                consistency_proof.get("fromCheckpointId") != previous["id"],
                consistency_proof.get("toCheckpointId") != checkpoint["id"],
                consistency_proof.get("fromTreeSize") != previous["treeSize"],
                consistency_proof.get("toTreeSize") != checkpoint["treeSize"],
            ]):
                raise ServiceError(409, "TRANSPARENCY_CONSISTENCY_INVALID", "Checkpoint lacks a bound consistency proof.")
            if not MerkleTransparencyLog.verify_consistency(
                consistency_proof, previous["rootHash"], checkpoint["rootHash"],
            ):
                raise ServiceError(409, "TRANSPARENCY_FORK_DETECTED", "Previously witnessed history is not preserved.")

        record = {
            "witnessId": self.witness_id,
            "checkpointId": checkpoint["id"],
            "status": "countersigned",
        }
        record["signature"] = base64.b64encode(self._key.sign(
            witness_payload(checkpoint["logId"], checkpoint["treeSize"], checkpoint["rootHash"], self.witness_id)
        )).decode("ascii")
        minimal_checkpoint = {
            "id": checkpoint["id"], "logId": checkpoint["logId"],
            "treeSize": checkpoint["treeSize"], "rootHash": checkpoint["rootHash"],
        }
        self._save_state({"checkpoint": minimal_checkpoint, "record": record})
        return record

    def witness(self, log: MerkleTransparencyLog, checkpoint_id: str) -> dict[str, Any]:
        checkpoint = log.checkpoint(checkpoint_id)
        if checkpoint["logId"] != log.log_id:
            raise ServiceError(409, "TRANSPARENCY_FORK_DETECTED", "Checkpoint log identity changed.")
        self._verify_checkpoint_signature(log.log_id, checkpoint)
        leaves = log.leaf_hashes(checkpoint["treeSize"])
        if len(leaves) != checkpoint["treeSize"]:
            raise ServiceError(409, "TRANSPARENCY_HISTORY_INVALID", "Checkpoint does not match available leaves.")
        actual_root = log.compute_root(leaves).hex()
        if actual_root != checkpoint["rootHash"]:
            raise ServiceError(409, "TRANSPARENCY_HISTORY_INVALID", "Checkpoint root does not match leaf history.")

        state = self._load_state()
        consistency_proof = None
        if state:
            try:
                previous_size = state["checkpoint"]["treeSize"]
            except (KeyError, TypeError) as exc:
                raise ServiceError(503, "WITNESS_STATE_INVALID", "Witness state is incomplete.") from exc
            if previous_size <= checkpoint["treeSize"]:
                consistency_proof = log.consistency_proof(previous_size, checkpoint["treeSize"])
        return self._countersign_verified(checkpoint, consistency_proof)
