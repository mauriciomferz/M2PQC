from __future__ import annotations

import base64
import binascii
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from .errors import ServiceError
from .models import canonical_json


PQC_CONTEXT = b"m2pqc.token.pqc.v1"
MAX_MESSAGE_BYTES = 16 * 1024


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _decode_b64(value: Any, expected: int | None = None) -> bytes:
    if not isinstance(value, str) or len(value) > 32_768:
        raise ServiceError(422, "PQC_PROVIDER_RESPONSE_INVALID", "The PQC provider response is invalid.")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ServiceError(422, "PQC_PROVIDER_RESPONSE_INVALID", "The PQC provider response is invalid.") from exc
    if _b64(raw) != value or (expected is not None and len(raw) != expected):
        raise ServiceError(422, "PQC_PROVIDER_RESPONSE_INVALID", "The PQC provider response is invalid.")
    return raw


class NodeMLDSA65:
    """One-operation-per-process ML-DSA-65 bridge using the qualified toolkit helpers.

    Seeds are sent only over bounded stdin. stdout contains public keys, signatures,
    or booleans. Provider errors are deliberately sanitized so they cannot echo key material.
    """

    def __init__(self, node: str | None = None, bridge: Path | None = None, timeout: float = 15.0) -> None:
        workspace = Path(__file__).resolve().parents[3]
        local_node = workspace / ".runtime" / "node-v26.15.1-darwin-arm64" / "bin" / "node"
        selected_node = node or os.environ.get("M2PQC_NODE") or (
            str(local_node) if local_node.is_file() else shutil.which("node")
        )
        self.node = selected_node or ""
        self.bridge = bridge or Path(
            os.environ.get("M2PQC_PQC_BRIDGE", str(workspace / "toolkit" / "dist" / "token_bridge.js"))
        )
        self.timeout = timeout

    def _run(self, request: dict[str, Any]) -> dict[str, Any]:
        if not self.node or not Path(self.node).is_file() or not self.bridge.is_file():
            raise ServiceError(503, "PQC_PROVIDER_UNAVAILABLE", "The configured Node.js ML-DSA bridge is unavailable.", retryable=True)
        payload = canonical_json(request)
        if len(payload) > 64 * 1024:
            raise ServiceError(400, "PQC_MESSAGE_INVALID", "The PQC bridge request exceeds its size limit.")
        try:
            result = subprocess.run(
                [self.node, str(self.bridge)], input=payload, capture_output=True,
                timeout=self.timeout, check=False, shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ServiceError(503, "PQC_PROVIDER_FAILED", "The ML-DSA operation failed without a fallback.", retryable=False) from exc
        if result.returncode != 0 or len(result.stdout) > 32 * 1024 or len(result.stderr) > 4096:
            raise ServiceError(503, "PQC_PROVIDER_FAILED", "The ML-DSA operation failed without a fallback.", retryable=False)
        try:
            value = json.loads(result.stdout.decode("utf-8"))
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError(503, "PQC_PROVIDER_RESPONSE_INVALID", "The ML-DSA provider returned an invalid response.") from exc
        if not isinstance(value, dict):
            raise ServiceError(503, "PQC_PROVIDER_RESPONSE_INVALID", "The ML-DSA provider returned an invalid response.")
        return value

    @staticmethod
    def _seed(seed: bytes) -> None:
        if not isinstance(seed, bytes) or len(seed) != 32:
            raise ServiceError(400, "PQC_SEED_INVALID", "ML-DSA-65 requires exactly 32 seed bytes.")

    @staticmethod
    def _message(message: bytes) -> None:
        if not isinstance(message, bytes) or len(message) > MAX_MESSAGE_BYTES:
            raise ServiceError(400, "PQC_MESSAGE_INVALID", "The ML-DSA message must be bounded bytes.")

    def public_key(self, seed: bytes) -> bytes:
        self._seed(seed)
        value = self._run({"operation": "public", "seed": _b64(seed)})
        if set(value) != {"publicKey"}:
            raise ServiceError(503, "PQC_PROVIDER_RESPONSE_INVALID", "The ML-DSA provider returned an invalid response.")
        return _decode_b64(value["publicKey"], 1974)

    def sign(self, seed: bytes, message: bytes) -> tuple[bytes, bytes]:
        self._seed(seed)
        self._message(message)
        value = self._run({
            "operation": "sign", "seed": _b64(seed), "message": _b64(message), "context": _b64(PQC_CONTEXT),
        })
        if set(value) != {"publicKey", "signature"}:
            raise ServiceError(503, "PQC_PROVIDER_RESPONSE_INVALID", "The ML-DSA provider returned an invalid response.")
        return _decode_b64(value["signature"], 3309), _decode_b64(value["publicKey"], 1974)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        self._message(message)
        if not isinstance(public_key, bytes) or len(public_key) != 1974:
            raise ServiceError(422, "TOKEN_KEY_INVALID", "The ML-DSA public key is invalid.")
        if not isinstance(signature, bytes) or len(signature) != 3309:
            raise ServiceError(422, "TOKEN_SIGNATURE_INVALID", "The hybrid token signature is invalid.")
        value = self._run({
            "operation": "verify", "publicKey": _b64(public_key), "message": _b64(message),
            "signature": _b64(signature), "context": _b64(PQC_CONTEXT),
        })
        if set(value) != {"valid"} or not isinstance(value["valid"], bool):
            raise ServiceError(503, "PQC_PROVIDER_RESPONSE_INVALID", "The ML-DSA provider returned an invalid response.")
        return value["valid"]
