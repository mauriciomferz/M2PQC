from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Callable

from .errors import ServiceError
from .models import canonical_json, utc_now

LEAF_DOMAIN = b"M2PQC-LEAF-V1\0"
NODE_DOMAIN = b"M2PQC-NODE-V1\0"
CHECKPOINT_DOMAIN = b"M2PQC-CHECKPOINT-V1\0"


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_DOMAIN + left + right).digest()


class MerkleTransparencyLog:
    """Local append-only Merkle log with idempotent append and witness records."""

    def __init__(
        self, database_path: Path, log_id: str = "development-log", required_witnesses: int = 0,
    ) -> None:
        self.database_path = database_path
        self.log_id = log_id
        self.required_witnesses = required_witnesses
        with sqlite3.connect(database_path) as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS transparency_leaves (
                    log_id TEXT NOT NULL,
                    leaf_index INTEGER NOT NULL,
                    leaf_hash TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    PRIMARY KEY(log_id, leaf_index),
                    UNIQUE(log_id, leaf_hash)
                );
                CREATE TABLE IF NOT EXISTS transparency_checkpoints (
                    log_id TEXT NOT NULL,
                    tree_size INTEGER NOT NULL,
                    root_hash TEXT NOT NULL,
                    checkpoint_json TEXT NOT NULL,
                    PRIMARY KEY(log_id, tree_size)
                );
                """
            )

    @staticmethod
    def compute_root(hashes: list[bytes]) -> bytes:
        if not hashes:
            return hashlib.sha256(b"M2PQC-EMPTY-TREE-V1\0").digest()
        level = hashes
        while len(level) > 1:
            next_level = []
            for index in range(0, len(level), 2):
                left = level[index]
                right = level[index + 1] if index + 1 < len(level) else left
                next_level.append(_node(left, right))
            level = next_level
        return level[0]

    _root = compute_root

    def append(self, event: dict[str, Any], sign_checkpoint: Callable[[bytes], bytes]) -> dict[str, Any]:
        leaf = hashlib.sha256(LEAF_DOMAIN + canonical_json(event)).digest()
        with sqlite3.connect(self.database_path, isolation_level=None) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT leaf_index FROM transparency_leaves WHERE log_id=? AND leaf_hash=?",
                (self.log_id, leaf.hex()),
            ).fetchone()
            if existing is not None:
                checkpoint_row = connection.execute(
                    "SELECT checkpoint_json FROM transparency_checkpoints WHERE log_id=? AND tree_size=?",
                    (self.log_id, existing[0] + 1),
                ).fetchone()
                if checkpoint_row is None:
                    raise ServiceError(503, "TRANSPARENCY_RECOVERY_REQUIRED", "Existing leaf has no original checkpoint.")
                checkpoint = json.loads(checkpoint_row[0])
                connection.commit()
                return {"leafHash": leaf.hex(), "checkpoint": checkpoint}
            row = connection.execute(
                "SELECT COALESCE(MAX(leaf_index), -1) + 1 AS next_index FROM transparency_leaves WHERE log_id=?",
                (self.log_id,),
            ).fetchone()
            index = row[0]
            connection.execute(
                "INSERT INTO transparency_leaves VALUES (?,?,?,?)",
                (self.log_id, index, leaf.hex(), json.dumps(event, sort_keys=True, separators=(",", ":"))),
            )
            rows = connection.execute(
                "SELECT leaf_hash FROM transparency_leaves WHERE log_id=? ORDER BY leaf_index", (self.log_id,)
            ).fetchall()
            root = self.compute_root([bytes.fromhex(row[0]) for row in rows])
            checkpoint = {
                "id": f"{self.log_id}:{index + 1}",
                "logId": self.log_id,
                "treeSize": index + 1,
                "rootHash": root.hex(),
                "signedAt": utc_now(),
                "witnessThreshold": self.required_witnesses,
                "witnesses": [],
            }
            checkpoint_signature = sign_checkpoint(self.checkpoint_payload(index + 1, root.hex()))
            checkpoint["checkpointSignature"] = base64.b64encode(checkpoint_signature).decode("ascii")
            connection.execute(
                "INSERT INTO transparency_checkpoints VALUES (?,?,?,?)",
                (self.log_id, index + 1, root.hex(), json.dumps(checkpoint, sort_keys=True, separators=(",", ":"))),
            )
            connection.commit()
        return {"leafHash": leaf.hex(), "checkpoint": checkpoint}

    def checkpoint_payload(self, tree_size: int, root_hash: str) -> bytes:
        return CHECKPOINT_DOMAIN + canonical_json({
            "logId": self.log_id, "treeSize": tree_size, "rootHash": root_hash
        })

    def checkpoint_at_size(self, tree_size: int) -> dict[str, Any]:
        with sqlite3.connect(self.database_path) as connection:
            row = connection.execute(
                "SELECT checkpoint_json FROM transparency_checkpoints WHERE log_id=? AND tree_size=?",
                (self.log_id, tree_size),
            ).fetchone()
        if row is None:
            raise ServiceError(404, "CHECKPOINT_NOT_FOUND", "Transparency checkpoint was not found.")
        return json.loads(row[0])

    def checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        prefix, separator, size = checkpoint_id.rpartition(":")
        if not separator or prefix != self.log_id:
            raise ServiceError(404, "CHECKPOINT_NOT_FOUND", "Transparency checkpoint was not found.")
        try:
            return self.checkpoint_at_size(int(size))
        except ValueError as exc:
            raise ServiceError(400, "CHECKPOINT_ID_INVALID", "Transparency checkpoint identifier is invalid.") from exc

    def latest_checkpoint(self) -> dict[str, Any]:
        with sqlite3.connect(self.database_path) as connection:
            row = connection.execute(
                "SELECT MAX(tree_size) FROM transparency_checkpoints WHERE log_id=?", (self.log_id,)
            ).fetchone()
        if row is None or row[0] is None:
            raise ServiceError(404, "CHECKPOINT_NOT_FOUND", "No transparency checkpoint exists.")
        return self.checkpoint_at_size(row[0])

    def leaf_hashes(self, tree_size: int | None = None) -> list[bytes]:
        query = "SELECT leaf_hash FROM transparency_leaves WHERE log_id=?"
        parameters: tuple[Any, ...] = (self.log_id,)
        if tree_size is not None:
            query += " AND leaf_index<?"
            parameters = (self.log_id, tree_size)
        query += " ORDER BY leaf_index"
        with sqlite3.connect(self.database_path) as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [bytes.fromhex(row[0]) for row in rows]

    def attach_witness(self, checkpoint_id: str, record: dict[str, Any]) -> dict[str, Any]:
        with sqlite3.connect(self.database_path, isolation_level=None) as connection:
            connection.execute("BEGIN IMMEDIATE")
            checkpoint = self.checkpoint(checkpoint_id)
            witnesses = [item for item in checkpoint.get("witnesses", []) if item.get("witnessId") != record["witnessId"]]
            witnesses.append(record)
            witnesses.sort(key=lambda item: item["witnessId"])
            checkpoint["witnesses"] = witnesses
            connection.execute(
                "UPDATE transparency_checkpoints SET checkpoint_json=? WHERE log_id=? AND tree_size=?",
                (json.dumps(checkpoint, sort_keys=True, separators=(",", ":")), self.log_id, checkpoint["treeSize"]),
            )
            connection.commit()
            return checkpoint

    @staticmethod
    def _tree_levels(hashes: list[bytes]) -> list[list[bytes]]:
        if not hashes:
            raise ValueError("empty tree")
        levels = [hashes]
        while len(levels[-1]) > 1:
            level = levels[-1]
            next_level = []
            for offset in range(0, len(level), 2):
                left = level[offset]
                right = level[offset + 1] if offset + 1 < len(level) else left
                next_level.append(_node(left, right))
            levels.append(next_level)
        return levels

    @staticmethod
    def _range_frontier(levels: list[list[bytes]], start: int, end: int) -> list[dict[str, Any]]:
        nodes = []
        position = start
        while position < end:
            remaining = end - position
            largest = 1 << (remaining.bit_length() - 1)
            alignment = position & -position if position else largest
            size = min(largest, alignment)
            level = size.bit_length() - 1
            index = position // size
            nodes.append({
                "level": level, "index": index, "hash": levels[level][index].hex(),
            })
            position += size
        return nodes

    @staticmethod
    def _reconstruct_frontier_root(tree_size: int, nodes: list[dict[str, Any]]) -> bytes:
        if tree_size < 1:
            raise ValueError("invalid tree size")
        root_level = (tree_size - 1).bit_length()
        by_level: dict[int, dict[int, bytes]] = {}
        position = 0
        for node in sorted(nodes, key=lambda item: (item["index"] * (1 << item["level"]), item["level"])):
            level = node["level"]
            index = node["index"]
            if isinstance(level, bool) or isinstance(index, bool) or not isinstance(level, int) or not isinstance(index, int):
                raise ValueError("invalid node coordinates")
            if level < 0 or level > root_level or index < 0:
                raise ValueError("node outside tree")
            size = 1 << level
            if index * size != position or position + size > tree_size:
                raise ValueError("non-canonical or incomplete frontier")
            level_count = (tree_size + size - 1) // size
            if index >= level_count:
                raise ValueError("node index outside level")
            by_level.setdefault(level, {})[index] = bytes.fromhex(node["hash"])
            position += size
        if position != tree_size:
            raise ValueError("frontier does not cover tree")

        for level in range(root_level):
            current = by_level.get(level, {})
            size = 1 << level
            count = (tree_size + size - 1) // size
            following = by_level.setdefault(level + 1, {})
            for index in sorted(current):
                value = current[index]
                if len(value) != 32 or index < 0 or index >= count:
                    raise ValueError("invalid node")
                if index % 2 == 1:
                    if index - 1 not in current:
                        raise ValueError("left sibling missing")
                    continue
                if index + 1 in current:
                    parent = _node(value, current[index + 1])
                elif index == count - 1:
                    parent = _node(value, value)
                else:
                    raise ValueError("right sibling missing")
                parent_index = index // 2
                previous = following.get(parent_index)
                if previous is not None and previous != parent:
                    raise ValueError("conflicting frontier nodes")
                following[parent_index] = parent
        root = by_level.get(root_level, {})
        if set(root) != {0} or len(root[0]) != 32:
            raise ValueError("invalid reconstructed root")
        return root[0]

    def consistency_proof(self, from_tree_size: int, to_tree_size: int) -> dict[str, Any]:
        if not 1 <= from_tree_size <= to_tree_size:
            raise ServiceError(400, "CONSISTENCY_RANGE_INVALID", "Consistency checkpoint sizes are invalid.")
        from_checkpoint = self.checkpoint_at_size(from_tree_size)
        to_checkpoint = self.checkpoint_at_size(to_tree_size)
        hashes = self.leaf_hashes(to_tree_size)
        if len(hashes) != to_tree_size:
            raise ServiceError(409, "TRANSPARENCY_HISTORY_INVALID", "Complete checkpoint history is unavailable.")
        if from_tree_size == to_tree_size:
            path = []
        else:
            levels = self._tree_levels(hashes)
            prefix = self._range_frontier(levels, 0, from_tree_size)
            suffix = self._range_frontier(levels, from_tree_size, to_tree_size)
            path = [{"part": "prefix", **node} for node in prefix]
            path.extend({"part": "suffix", **node} for node in suffix)
        proof = {
            "logId": self.log_id,
            "fromCheckpointId": from_checkpoint["id"],
            "toCheckpointId": to_checkpoint["id"],
            "fromTreeSize": from_tree_size,
            "toTreeSize": to_tree_size,
            "path": path,
        }
        if not self.verify_consistency(proof, from_checkpoint["rootHash"], to_checkpoint["rootHash"]):
            raise ServiceError(503, "TRANSPARENCY_PROOF_INVALID", "Generated consistency proof failed verification.")
        return proof

    @staticmethod
    def verify_consistency(proof: dict[str, Any], expected_from_root: str, expected_to_root: str) -> bool:
        try:
            from_size = proof["fromTreeSize"]
            to_size = proof["toTreeSize"]
            if isinstance(from_size, bool) or isinstance(to_size, bool) or not isinstance(from_size, int) or not isinstance(to_size, int):
                return False
            if not 1 <= from_size <= to_size:
                return False
            path = proof["path"]
            if not isinstance(path, list) or len(path) > 256:
                return False
            if from_size == to_size:
                return not path and expected_from_root == expected_to_root
            prefix = []
            suffix = []
            for node in path:
                if node.get("part") == "prefix":
                    prefix.append(node)
                elif node.get("part") == "suffix":
                    suffix.append(node)
                else:
                    return False
            from_root = MerkleTransparencyLog._reconstruct_frontier_root(from_size, prefix)
            to_root = MerkleTransparencyLog._reconstruct_frontier_root(to_size, prefix + suffix)
            return from_root.hex() == expected_from_root and to_root.hex() == expected_to_root
        except (KeyError, TypeError, ValueError, IndexError):
            return False

    def inclusion_proof(self, leaf_hash: str, tree_size: int) -> dict[str, Any]:
        with sqlite3.connect(self.database_path) as connection:
            leaf_row = connection.execute(
                "SELECT leaf_index FROM transparency_leaves WHERE log_id=? AND leaf_hash=?",
                (self.log_id, leaf_hash),
            ).fetchone()
            checkpoint_row = connection.execute(
                "SELECT root_hash FROM transparency_checkpoints WHERE log_id=? AND tree_size=?",
                (self.log_id, tree_size),
            ).fetchone()
            rows = connection.execute(
                "SELECT leaf_hash FROM transparency_leaves WHERE log_id=? AND leaf_index<? ORDER BY leaf_index",
                (self.log_id, tree_size),
            ).fetchall()
        if leaf_row is None or checkpoint_row is None or len(rows) != tree_size:
            raise ServiceError(404, "PROOF_NOT_FOUND", "Leaf or checkpoint is unavailable.")
        hashes = [bytes.fromhex(row[0]) for row in rows]
        index = leaf_row[0]
        if index >= tree_size:
            raise ServiceError(409, "LEAF_OUTSIDE_CHECKPOINT", "Leaf is not included in the requested checkpoint.")
        path = []
        level = hashes
        position = index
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

    @staticmethod
    def verify_inclusion(proof: dict[str, Any], expected_root: str) -> bool:
        try:
            current = bytes.fromhex(proof["leafHash"])
            for node in proof["path"]:
                sibling = bytes.fromhex(node["hash"])
                if node["position"] == "left":
                    current = _node(sibling, current)
                elif node["position"] == "right":
                    current = _node(current, sibling)
                else:
                    return False
            return current.hex() == expected_root
        except (KeyError, ValueError, TypeError):
            return False
